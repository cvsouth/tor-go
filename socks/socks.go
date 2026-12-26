// Package socks implements a proxy that sends connections through Tor. It speaks SOCKS5,
// SOCKS4 and SOCKS4a, and is also an HTTP proxy. The example is a complete program that
// uses one.
//
// The commands of SOCKS are CONNECT and RESOLVE, Tor's extension that looks up a name.
// There is no authentication: with an Assigner, usernames and passwords, or the user IDs
// of SOCKS4, choose which connections may share a circuit.
//
// For applications that look names up themselves, there is also a DNS server.
package socks

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/internal/warnlimit"
	"github.com/cvsouth/tor-go/onion"
)

// maxConns is how many connections the server handles at once. One that waits for data
// takes about 100 kB, and one whose upload has to wait up to 90 kB more. While all places are
// taken, all together can take another 64 MB (maxFurther).
var maxConns = 1024 // Changed by tests

// requestTimeout is how long it can take to receive a request and to connect to its
// destination, not counting WaitReady.
const requestTimeout = 2 * time.Minute

// lingerTimeout is how long an application gets to close its side after the
// destination has closed.
const lingerTimeout = 5 * time.Second

// Commands in a request.
const (
	cmdConnect = 0x01
	cmdResolve = 0xF0 // Tor's extension: look up the address of a name
)

// Types of addresses.
const (
	addrIPv4 = 0x01
	addrName = 0x03
	addrIPv6 = 0x04
)

// Replies to a request (RFC 1928, section 6).
const (
	replySuccess         = 0x00
	replyFailure         = 0x01 // general failure
	replyNotAllowed      = 0x02
	replyHostUnreachable = 0x04
	replyRefused         = 0x05
	replyExpired         = 0x06 // TTL expired; stands for a timeout
	replyBadCommand      = 0x07
)

// OnionHandler is called when a .onion address is requested. It should
// establish the full onion service connection and return a ReadWriteCloser
// for bidirectional data relay.
type OnionHandler func(onionAddr string, port uint16) (io.ReadWriteCloser, error)

// Server is a SOCKS and HTTP proxy server that routes traffic through Tor circuits. It can
// be a DNS server too.
type Server struct {
	Addr string

	// Assigner chooses the circuit for each connection. Applications can then use
	// usernames and passwords to have connections kept apart, and a connection that
	// one exit does not make is tried through another.
	Assigner *circpool.Assigner

	// GetCirc is called to get a circuit for each connection if there is no
	// Assigner. SOCKS5 credentials are not supported then, and SOCKS4 user IDs and
	// credentials for an HTTP proxy have no effect.
	GetCirc func(target string) (*circuit.Circuit, error)

	OnionHandler OnionHandler // Optional handler for .onion addresses

	// OnionDialer, if set, is used instead of OnionHandler. It can keep connections
	// apart by the request's Isolation, which stays empty without an Assigner.
	OnionDialer func(req circpool.Request) (io.ReadWriteCloser, error)

	// OnionDialContext, if set, is used instead of OnionDialer. ctx is done when the
	// application has closed its connection, and the function should return then: until it
	// does, the connection counts as one of those that the server handles at once.
	OnionDialContext func(ctx context.Context, req circpool.Request) (io.ReadWriteCloser, error)

	// ExtendedErrors makes the server reply with 0xF4 if an onion service needs a client
	// key and there is none (onion.ErrNeedsClientKey), and with 0xF5 if the service does
	// not accept it (onion.ErrWrongClientKey). Otherwise both are general failures.
	ExtendedErrors bool

	// WaitReady, if set, is called for each request before the server acts on it. It can
	// hold the request while Tor cannot be used yet. If it returns an error, the
	// application is told that the request has timed out.
	WaitReady func() error

	// WaitReadyContext, if set, is used instead of WaitReady. ctx is done when the application
	// has closed its connection, and the function should return then: until it does, the
	// connection counts as one of those that the server handles at once.
	WaitReadyContext func(ctx context.Context) error

	Logger *slog.Logger

	refusals warnlimit.Limit
	lookedUp lookedUp

	mu        sync.Mutex             // guards what follows, except further
	open      map[io.Closer]struct{} // the listeners and connections, which Close closes
	closed    bool
	done      chan struct{}          // closed by Close; made for the first listener
	asking    map[net.Conn]time.Time // when the connections without a complete request began
	uploads   map[*upload]struct{}   // what is read from those with one
	further   atomic.Int64           // see upload
	nextCheck time.Time              // when findClosed can ask the system again
}

// ListenAndServe starts the SOCKS5 server.
func (s *Server) ListenAndServe() error {
	// Validate the address is a loopback address to prevent accidental exposure.
	host, port, err := net.SplitHostPort(s.Addr)
	if err != nil {
		return fmt.Errorf("parse listen address: %w", err)
	}
	if host == "localhost" {
		host = "127.0.0.1" // The system could ask a DNS server for it
	}
	if ip := net.ParseIP(host); !ip.IsLoopback() {
		return fmt.Errorf("SOCKS5 server must bind to loopback address, got %s", host)
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer func() { _ = ln.Close() }()
	return s.Serve(ln)
}

// Serve accepts connections on the given listener. Unlike ListenAndServe,
// this allows the caller to create the listener first and know the exact
// address before serving begins.
//
// It always returns an error, which wraps net.ErrClosed after Close.
func (s *Server) Serve(ln net.Listener) error {
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok && !tcpAddr.IP.IsLoopback() {
		return fmt.Errorf("SOCKS5 server must bind to loopback address, got %s", tcpAddr.IP)
	}
	if !s.track(ln) {
		return errServerClosed
	}
	defer s.untrack(ln)
	s.Logger.Info("SOCKS5 server listening", "addr", ln.Addr().String())

	slots := make(chan struct{}, maxConns)
	for {
		conn, err := s.accept(ln)
		if err != nil {
			return fmt.Errorf("accept: %w", err)
		}
		if !s.waitForSlot(slots) || !s.track(conn) {
			_ = conn.Close()
			return errServerClosed
		}
		go func() {
			defer func() { <-slots }()
			defer s.untrack(conn)
			s.handleConn(conn)
		}()
	}
}

// Close stops the SOCKS5 server and closes its connections. A server that has been
// closed cannot be used again.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.done != nil {
		close(s.done)
	}
	var errs []error
	for c := range s.open {
		if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

var errServerClosed = fmt.Errorf("SOCKS5 server is closed: %w", net.ErrClosed)

// track makes Close apply to c. It returns false if the server is closed already.
func (s *Server) track(c io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.open == nil { // the first listener
		s.open = make(map[io.Closer]struct{})
		s.done = make(chan struct{})
		if s.Logger == nil {
			s.Logger = slog.Default()
		}
	}
	s.open[c] = struct{}{}
	return true
}

func (s *Server) untrack(c io.Closer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, c)
}

// accept returns the next connection. It goes on after errors that can pass, such as
// too many open files, with a growing wait like that of net/http.
func (s *Server) accept(ln net.Listener) (net.Conn, error) {
	var wait time.Duration
	for {
		conn, err := ln.Accept()
		if err == nil || !canPass(err) {
			return conn, err
		}
		wait = min(max(2*wait, 5*time.Millisecond), time.Second)
		s.Logger.Warn("cannot accept connections, trying again", "error", err, "retry_in", wait)
		select {
		case <-time.After(wait):
		case <-s.done:
			return nil, net.ErrClosed
		}
	}
}

// canPass reports whether a listener can work again after an error. That is so for all errors
// of the system, as nothing can be wrong with a listener that is not closed.
func canPass(err error) bool {
	var ofSystem syscall.Errno
	var other interface{ Temporary() bool }
	return errors.As(err, &ofSystem) || errors.As(err, &other) && other.Temporary()
}

func (s *Server) handleConn(rawConn net.Conn) {
	conn := newAppConn(rawConn)
	defer func() { _ = conn.Close() }()

	// Set initial deadline for handshake + connect
	_ = conn.SetDeadline(time.Now().Add(requestTimeout))

	s.setAsking(rawConn, true)
	cmd, target, isolation, err := s.receive(conn)
	s.setAsking(rawConn, false)
	if err != nil {
		s.logNoRequest("request failed", err)
		return
	}
	host, port := splitHostPort(target)
	req := circpool.Request{Host: host, Isolation: isolation}
	if cmd == cmdConnect {
		req.Port = port
	}
	isOnion := onion.IsOnionAddress(host)
	if isOnion {
		req.Host = strings.TrimRight(host, ".")
	}

	up := s.startReading(conn, req)
	defer s.untrackUpload(up)
	err = s.waitReady(up.gone)
	_ = conn.SetWriteDeadline(time.Now().Add(requestTimeout)) // it may have taken that long
	if err != nil {
		up.stop()
		s.Logger.Debug("request not served", "error", err)
		sendReply(conn, replyExpired)
		return
	}
	switch {
	case cmd == cmdResolve:
		s.handleResolve(up, req)
	case isOnion: // It must never reach an exit relay, which would learn the name
		s.handleOnion(up, req)
	default:
		s.handleConnect(up, req, target)
	}
}

// waitReady waits until the server can act on a request. ctx is done when the application is
// gone.
func (s *Server) waitReady(ctx context.Context) (err error) {
	switch {
	case s.WaitReadyContext != nil:
		err = s.WaitReadyContext(ctx)
	case s.WaitReady != nil:
		err = s.WaitReady()
	}
	if ctx.Err() != nil {
		return errAppGone
	}
	return err
}

func (s *Server) handleConnect(up *upload, req circpool.Request, target string) {
	s.Logger.Debug("CONNECT")

	conn := up.conn
	torStream, reply, err := s.openStream(up.gone, req, target)
	if err != nil {
		up.stop()
		s.logFailure("connect failed", reply, err)
		sendReply(conn, reply)
		return
	}

	// Send success reply
	sendReply(conn, replySuccess)

	// Clear deadline for data relay phase (streams have their own timeouts)
	_ = conn.SetDeadline(time.Time{})

	s.logEnd(s.relay(torStream, up))
}

// relay copies data in both directions until one side closes, then passes the
// close on to the other. up has read from the application since its request. relay closes
// remote; the caller closes the application's connection. The error is what reading from
// remote ended with, or nil at the end of the data.
func (s *Server) relay(remote io.ReadWriteCloser, up *upload) error {
	conn := up.conn
	if c, ok := conn.(*appConn); ok && c.fromSite != nil {
		remote = c.fromSite(remote)
	}
	up.start(remote)

	fromRemote := &stickyReader{r: remote}
	_, _ = io.Copy(conn, fromRemote)
	if fromRemote.err == nil {
		// The application is gone, but an upload may still be on its way. Keep reading,
		// and so keep the stream open, until it has been sent.
		up.setGone()
		_, _ = io.Copy(io.Discard, fromRemote)
	}
	if !up.ended.Load() {
		up.closeStream()
	}

	// The destination closed. Closing conn while the application is still
	// sending would reset it, which can destroy the last bytes of the response
	// before they are read. So signal EOF, then wait for the application.
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
		_ = conn.SetReadDeadline(time.Now().Add(lingerTimeout))
		<-up.allRead
	}
	if fromRemote.err == io.EOF {
		return nil
	}
	return fromRemote.err
}

func (s *Server) trackUpload(u *upload) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.uploads == nil {
		s.uploads = make(map[*upload]struct{})
	}
	s.uploads[u] = struct{}{}
}

func (s *Server) untrackUpload(u *upload) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.uploads, u)
}

// setAsking notes that conn has no complete request yet, or that this has changed.
func (s *Server) setAsking(conn net.Conn, asking bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !asking {
		delete(s.asking, conn)
		return
	}
	if s.asking == nil {
		s.asking = make(map[net.Conn]time.Time)
	}
	s.asking[conn] = time.Now()
}

// logEnd logs why a stream ended, if data may be missing.
func (s *Server) logEnd(err error) {
	if errors.Is(err, io.ErrUnexpectedEOF) {
		s.Logger.Debug("stream ended early", "error", err)
	}
}

// stickyReader does not read on after an error.
type stickyReader struct {
	r   io.Reader
	err error
}

func (s *stickyReader) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.r.Read(p)
	s.err = err
	return n, err
}

// doHandshake negotiates the authentication method. If the client sends
// credentials, it returns the isolation token for them.
func (s *Server) doHandshake(conn net.Conn) (isolation string, err error) {
	// Read: VER(1) NMETHODS(1) METHODS(NMETHODS)
	var buf [258]byte
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return "", fmt.Errorf("read version: %w", err)
	}
	if buf[0] != 0x05 {
		return "", fmt.Errorf("SOCKS version %d: %w", buf[0], errProtocol)
	}
	methods := buf[:buf[1]]
	if len(methods) == 0 {
		return "", fmt.Errorf("no methods offered: %w", errProtocol)
	}
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", fmt.Errorf("read methods: %w", err)
	}

	// Send: VER(1) METHOD(1). A client that offers credentials has a reason to,
	// so prefer them to no authentication, as C Tor does.
	switch {
	case s.Assigner != nil && bytes.IndexByte(methods, methodUserPass) >= 0:
		if _, err := conn.Write([]byte{0x05, methodUserPass}); err != nil {
			return "", err
		}
		return readCredentials(conn)
	case bytes.IndexByte(methods, methodNone) >= 0:
		_, err := conn.Write([]byte{0x05, methodNone})
		return "", err
	default:
		_, _ = conn.Write([]byte{0x05, methodUnacceptable})
		return "", errNoMethod
	}
}

func (s *Server) readRequest(conn net.Conn) (cmd byte, target string, err error) {
	// Read: VER(1) CMD(1) RSV(1) ATYP(1)
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, "", fmt.Errorf("read request header: %w", err)
	}
	if hdr[0] != 0x05 {
		return 0, "", fmt.Errorf("version %d: %w", hdr[0], errProtocol)
	}
	var host string
	switch hdr[3] {
	case addrIPv4:
		var addr [4]byte
		if _, err := io.ReadFull(conn, addr[:]); err != nil {
			return 0, "", err
		}
		host = net.IP(addr[:]).String()
	case addrName:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return 0, "", err
		}
		domain := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			return 0, "", err
		}
		host = string(domain)
	case addrIPv6:
		var addr [16]byte
		if _, err := io.ReadFull(conn, addr[:]); err != nil {
			return 0, "", err
		}
		host = netip.AddrFrom16(addr).String()
	default:
		return 0, "", fmt.Errorf("address type %d: %w", hdr[3], errProtocol)
	}

	// Read port (2 bytes, big endian)
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return 0, "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	// Only now, because closing a connection with unread data can destroy the reply.
	if cmd = hdr[1]; cmd != cmdConnect && cmd != cmdResolve {
		sendReply(conn, replyBadCommand)
		return 0, "", fmt.Errorf("command %d: %w", cmd, errCommand)
	}
	host, err = s.checkTarget(cmd, host, hdr[3] == addrName)
	if err != nil {
		sendReply(conn, replyFailure) // as C Tor answers
		return 0, "", err
	}

	return cmd, fmt.Sprintf("%s:%d", host, port), nil
}

func (s *Server) handleOnion(up *upload, req circpool.Request) {
	s.Logger.Debug(".onion CONNECT")

	conn := up.conn
	dial := s.OnionDialContext
	switch {
	case dial != nil:
	case s.OnionDialer != nil:
		dial = func(_ context.Context, req circpool.Request) (io.ReadWriteCloser, error) { return s.OnionDialer(req) }
	case s.OnionHandler != nil:
		dial = func(_ context.Context, req circpool.Request) (io.ReadWriteCloser, error) {
			return s.OnionHandler(req.Host, req.Port)
		}
	default:
		up.stop()
		s.logFailure("onion connect failed", replyHostUnreachable, errors.New("no handler for .onion addresses"))
		sendReply(conn, replyHostUnreachable)
		return
	}
	rwc, err := dial(up.gone, req)
	if err != nil {
		up.stop()
		if up.gone.Err() != nil {
			err = errAppGone
		}
		reply := s.onionReply(err)
		s.logFailure("onion connect failed", reply, err)
		sendReply(conn, reply)
		return
	}

	sendReply(conn, replySuccess)

	// Clear deadline for data relay phase
	_ = conn.SetDeadline(time.Time{})

	s.logEnd(s.relay(rwc, up))
}

func splitHostPort(target string) (string, uint16) {
	idx := strings.LastIndex(target, ":")
	if idx < 0 {
		return target, 0
	}
	host := target[:idx]
	var port uint16
	_, _ = fmt.Sscanf(target[idx+1:], "%d", &port)
	return host, port
}

func sendReply(conn net.Conn, rep byte) { answer(conn, rep, netip.Addr{}) }
