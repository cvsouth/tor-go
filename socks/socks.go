package socks

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/onion"
)

const maxConns = 256

// lingerTimeout is how long an application gets to close its side after the
// destination has closed.
const lingerTimeout = 5 * time.Second

// OnionHandler is called when a .onion address is requested. It should
// establish the full onion service connection and return a ReadWriteCloser
// for bidirectional data relay.
type OnionHandler func(onionAddr string, port uint16) (io.ReadWriteCloser, error)

// Server is a SOCKS5 proxy server that routes traffic through Tor circuits.
type Server struct {
	Addr string

	// Assigner chooses the circuit for each connection. Applications can then use
	// SOCKS usernames and passwords to have connections kept apart, and a
	// connection that one exit does not make is tried through another.
	Assigner *circpool.Assigner

	// GetCirc is called to get a circuit for each connection if there is no
	// Assigner. SOCKS credentials are not supported then.
	GetCirc func(target string) (*circuit.Circuit, error)

	OnionHandler OnionHandler // Optional handler for .onion addresses
	Logger       *slog.Logger
	ln           net.Listener
	sem          chan struct{}
}

// ListenAndServe starts the SOCKS5 server.
func (s *Server) ListenAndServe() error {
	if s.Logger == nil {
		s.Logger = slog.Default()
	}

	// Validate the address is a loopback address to prevent accidental exposure.
	host, _, err := net.SplitHostPort(s.Addr)
	if err != nil {
		return fmt.Errorf("parse listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if ip != nil && !ip.IsLoopback() {
		return fmt.Errorf("SOCKS5 server must bind to loopback address, got %s", host)
	}
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("SOCKS5 server must bind to loopback address, got %s", host)
	}

	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	s.ln = ln
	s.sem = make(chan struct{}, maxConns)
	s.Logger.Info("SOCKS5 server listening", "addr", s.Addr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("accept: %w", err)
		}
		s.sem <- struct{}{}
		go func() {
			defer func() { <-s.sem }()
			s.handleConn(conn)
		}()
	}
}

// Serve accepts connections on the given listener. Unlike ListenAndServe,
// this allows the caller to create the listener first and know the exact
// address before serving begins.
func (s *Server) Serve(ln net.Listener) error {
	if s.Logger == nil {
		s.Logger = slog.Default()
	}
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok && !tcpAddr.IP.IsLoopback() {
		return fmt.Errorf("SOCKS5 server must bind to loopback address, got %s", tcpAddr.IP)
	}
	s.ln = ln
	s.sem = make(chan struct{}, maxConns)
	s.Logger.Info("SOCKS5 server listening", "addr", ln.Addr().String())

	for {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("accept: %w", err)
		}
		s.sem <- struct{}{}
		go func() {
			defer func() { <-s.sem }()
			s.handleConn(conn)
		}()
	}
}

// Close stops the SOCKS5 server.
func (s *Server) Close() error {
	if s.ln != nil {
		return s.ln.Close()
	}
	return nil
}

func (s *Server) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	// Set initial deadline for handshake + connect (2 minutes)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))

	// SOCKS5 version handshake
	isolation, err := s.doHandshake(conn)
	if err != nil {
		s.Logger.Debug("handshake failed", "error", err)
		return
	}

	// SOCKS5 CONNECT request
	target, err := s.readConnect(conn)
	if err != nil {
		s.Logger.Debug("connect request failed", "error", err)
		return
	}

	s.Logger.Info("SOCKS5 CONNECT")

	// A .onion address must never reach an exit relay, which would learn the name.
	host, port := splitHostPort(target)
	if onion.IsOnionAddress(host) {
		s.handleOnion(conn, strings.TrimRight(host, "."), port)
		return
	}

	torStream, reply, err := s.openStream(circpool.Request{Host: host, Port: port, Isolation: isolation}, target)
	if err != nil {
		s.Logger.Error("connect failed", "error", err)
		sendReply(conn, reply)
		return
	}

	// Send success reply
	sendReply(conn, 0x00)

	// Clear deadline for data relay phase (streams have their own timeouts)
	_ = conn.SetDeadline(time.Time{})

	s.logEnd(relay(conn, torStream))
}

// relay copies data in both directions until one side closes, then passes the
// close on to the other. It closes remote; the caller closes conn. The error is what
// reading from remote ended with, or nil at the end of the data.
func relay(conn net.Conn, remote io.ReadWriteCloser) error {
	closeRemote := sync.OnceFunc(func() { _ = remote.Close() })

	go func() {
		if _, err := io.Copy(remote, conn); errors.Is(err, io.ErrClosedPipe) {
			// The relay has ended the stream, but the end of the response may still
			// be waiting to be read, and closing the stream would discard it. Leave
			// that to the code below, which sees the end too. Until then, take what
			// the application sends: it may not read before it has sent everything.
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		// The application closed, and all it sent has been passed on. Tor
		// streams have no half-close, so end the stream, as C Tor does.
		closeRemote()
	}()

	fromRemote := &stickyReader{r: remote}
	_, _ = io.Copy(conn, fromRemote)
	// If that stopped because the application is gone, an upload may still be
	// on its way. Keep reading, and so keep the stream open, until the goroutine
	// above has sent it all.
	_, _ = io.Copy(io.Discard, fromRemote)
	closeRemote()

	// The destination closed. Closing conn while the application is still
	// sending would reset it, which can destroy the last bytes of the response
	// before they are read. So signal EOF, then wait for the application.
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
		_ = conn.SetReadDeadline(time.Now().Add(lingerTimeout))
		_, _ = io.Copy(io.Discard, conn)
	}
	if fromRemote.err == io.EOF {
		return nil
	}
	return fromRemote.err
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
		return "", fmt.Errorf("unsupported SOCKS version: %d", buf[0])
	}
	methods := buf[:buf[1]]
	if len(methods) == 0 {
		return "", fmt.Errorf("no methods offered")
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
		return "", fmt.Errorf("client offers no supported authentication method")
	}
}

func (s *Server) readConnect(conn net.Conn) (string, error) {
	// Read: VER(1) CMD(1) RSV(1) ATYP(1)
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return "", fmt.Errorf("read request header: %w", err)
	}
	if hdr[0] != 0x05 {
		return "", fmt.Errorf("bad version: %d", hdr[0])
	}
	if hdr[1] != 0x01 { // CONNECT
		sendReply(conn, 0x07) // Command not supported
		return "", fmt.Errorf("unsupported command: %d", hdr[1])
	}

	var host string
	switch hdr[3] {
	case 0x01: // IPv4
		var addr [4]byte
		if _, err := io.ReadFull(conn, addr[:]); err != nil {
			return "", err
		}
		host = net.IP(addr[:]).String()
	case 0x03: // Domain name
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return "", err
		}
		domain := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			return "", err
		}
		host = string(domain)
		if host == "" {
			return "", fmt.Errorf("empty domain name")
		}
	case 0x04: // IPv6
		sendReply(conn, 0x08) // Address type not supported
		return "", fmt.Errorf("IPv6 not supported")
	default:
		return "", fmt.Errorf("unknown address type: %d", hdr[3])
	}

	// Read port (2 bytes, big endian)
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	host, err := checkHost(host)
	if err != nil {
		sendReply(conn, 0x01) // General failure, as C Tor answers
		return "", err
	}

	return fmt.Sprintf("%s:%d", host, port), nil
}

func (s *Server) handleOnion(conn net.Conn, onionAddr string, port uint16) {
	s.Logger.Info("SOCKS5 .onion CONNECT")

	if s.OnionHandler == nil {
		s.Logger.Error("no handler for .onion addresses")
		sendReply(conn, 0x04) // Host unreachable
		return
	}
	rwc, err := s.OnionHandler(onionAddr, port)
	if err != nil {
		s.Logger.Error("onion connect failed", "error", err)
		sendReply(conn, 0x04) // Host unreachable
		return
	}

	sendReply(conn, 0x00)

	// Clear deadline for data relay phase
	_ = conn.SetDeadline(time.Time{})

	s.logEnd(relay(conn, rwc))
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

func sendReply(conn net.Conn, rep byte) {
	// VER(1) REP(1) RSV(1) ATYP(1) BND.ADDR(4) BND.PORT(2)
	reply := []byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	_, _ = conn.Write(reply)
}
