package socks

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/stream"
)

func TestDoHandshakeValid(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	s := &Server{}
	errCh := make(chan error, 1)

	go func() {
		_, err := s.doHandshake(server)
		errCh <- err
	}()

	// Send valid SOCKS5 handshake: version 5, 1 method, no-auth
	_, _ = client.Write([]byte{0x05, 0x01, 0x00})

	// Read server response
	buf := make([]byte, 2)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		t.Fatalf("unexpected response: %x", buf)
	}

	if err := <-errCh; err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
}

func TestDoHandshakeNoAuthNotOffered(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	s := &Server{}
	errCh := make(chan error, 1)

	go func() {
		_, err := s.doHandshake(server)
		errCh <- err
	}()

	// Send SOCKS5 handshake with only username/password auth (0x02)
	_, _ = client.Write([]byte{0x05, 0x01, 0x02})

	// Server should send 0xFF rejection
	buf := make([]byte, 2)
	_, _ = io.ReadFull(client, buf)
	if buf[1] != 0xFF {
		t.Fatalf("expected 0xFF rejection, got %x", buf[1])
	}

	err := <-errCh
	if err == nil {
		t.Fatal("expected error for missing no-auth method")
	}
}

func TestDoHandshakeWrongVersion(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	s := &Server{}
	errCh := make(chan error, 1)

	go func() {
		_, err := s.doHandshake(server)
		errCh <- err
	}()

	// Write in goroutine since server may close before reading all bytes
	go func() {
		_, _ = client.Write([]byte{0x04, 0x01, 0x00}) // SOCKS4
	}()

	if err := <-errCh; err == nil {
		t.Fatal("expected error for SOCKS4")
	}
}

func TestReadConnectDomain(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	s := &Server{}
	type result struct {
		target string
		err    error
	}
	ch := make(chan result, 1)

	go func() {
		_, target, err := s.readRequest(server)
		ch <- result{target, err}
	}()

	domain := []byte("example.com")
	msg := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	msg = append(msg, domain...)
	msg = append(msg, 0x00, 0x50) // port 80
	_, _ = client.Write(msg)

	r := <-ch
	if r.err != nil {
		t.Fatalf("readRequest failed: %v", r.err)
	}
	if r.target != "example.com:80" {
		t.Fatalf("got target %q, want example.com:80", r.target)
	}
}

func TestReadConnectIPv4(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	s := &Server{Logger: slog.New(slog.DiscardHandler)}
	type result struct {
		target string
		err    error
	}
	ch := make(chan result, 1)

	go func() {
		_, target, err := s.readRequest(server)
		ch <- result{target, err}
	}()

	msg := []byte{0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x01, 0xBB}
	_, _ = client.Write(msg)

	r := <-ch
	if r.err != nil {
		t.Fatalf("readRequest failed: %v", r.err)
	}
	if r.target != "1.2.3.4:443" {
		t.Fatalf("got target %q, want 1.2.3.4:443", r.target)
	}
}

func TestReadConnectIPv6(t *testing.T) {
	for _, tt := range []struct {
		addr   string
		target string // empty if the request must be refused
	}{
		{"2001:db8::1", "[2001:db8::1]:443"},
		{"::ffff:192.0.2.1", "192.0.2.1:443"},
		{"::", ""},
		{"::1", ""},
		{"fd00::1", ""},
		{"::ffff:127.0.0.1", ""},
	} {
		t.Run(tt.addr, func(t *testing.T) {
			client, server := net.Pipe()
			defer func() { _ = client.Close() }()
			_ = server.SetDeadline(time.Now().Add(5 * time.Second))
			reply := make(chan []byte, 1)
			go func() {
				addr := netip.MustParseAddr(tt.addr).As16()
				_, _ = client.Write(append(append([]byte{5, 1, 0, 4}, addr[:]...), 0x01, 0xbb))
				b, _ := io.ReadAll(client)
				reply <- b
			}()

			_, target, err := (&Server{Logger: slog.New(slog.DiscardHandler)}).readRequest(server)
			_ = server.Close()
			if target != tt.target || (err != nil) != (tt.target == "") {
				t.Errorf("readRequest = %q, %v; want %q", target, err, tt.target)
			}
			if got := <-reply; err != nil && (len(got) != 10 || got[1] != 0x01) {
				t.Errorf("reply % x, want general failure", got)
			}
		})
	}
}

func TestReadConnectUnsupportedCommand(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	s := &Server{}
	type result struct {
		target string
		err    error
	}
	ch := make(chan result, 1)

	go func() {
		_, target, err := s.readRequest(server)
		ch <- result{target, err}
	}()

	go func() {
		// BIND command (0x02)
		msg := []byte{0x05, 0x02, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50}
		_, _ = client.Write(msg)
	}()

	buf := make([]byte, 10)
	_, _ = io.ReadFull(client, buf)
	if buf[1] != 0x07 {
		t.Fatalf("expected reply 0x07, got %x", buf[1])
	}

	r := <-ch
	if r.err == nil {
		t.Fatal("expected error for BIND command")
	}
}

func TestSendReply(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	go sendReply(server, 0x00)

	buf := make([]byte, 10)
	n, _ := io.ReadFull(client, buf)
	if n != 10 {
		t.Fatalf("expected 10 bytes, got %d", n)
	}
	expected := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(buf, expected) {
		t.Fatalf("got %x, want %x", buf, expected)
	}
}

func TestSplitHostPort(t *testing.T) {
	tests := []struct {
		input    string
		wantHost string
		wantPort uint16
	}{
		{"example.com:80", "example.com", 80},
		{"example.com:443", "example.com", 443},
		{"example.com", "example.com", 0},
		{"1.2.3.4:9001", "1.2.3.4", 9001},
		{"abc.onion:80", "abc.onion", 80},
		{"noport", "noport", 0},
	}
	for _, tt := range tests {
		host, port := splitHostPort(tt.input)
		if host != tt.wantHost || port != tt.wantPort {
			t.Errorf("splitHostPort(%q) = (%q, %d), want (%q, %d)",
				tt.input, host, port, tt.wantHost, tt.wantPort)
		}
	}
}

func TestListenNonLoopbackRejected(t *testing.T) {
	s := &Server{
		Addr: "0.0.0.0:9050",
	}
	err := s.ListenAndServe()
	if err == nil {
		_ = s.Close()
		t.Fatal("expected error for non-loopback address")
	}
}

func TestHandleConnFullFlow(t *testing.T) {
	// Test a full SOCKS5 handshake + CONNECT that fails at GetCirc
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()

	s := &Server{
		GetCirc: func(_ string) (*circuit.Circuit, error) {
			return nil, fmt.Errorf("no circuit available")
		},
		Logger: slog.Default(),
	}

	done := make(chan struct{})
	go func() {
		s.handleConn(server)
		close(done)
	}()

	// Send handshake
	_, _ = client.Write([]byte{0x05, 0x01, 0x00})
	buf := make([]byte, 2)
	_, _ = io.ReadFull(client, buf)

	// Send CONNECT to example.com:80
	domain := []byte("example.com")
	msg := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	msg = append(msg, domain...)
	msg = append(msg, 0x00, 0x50)
	_, _ = client.Write(msg)

	// Read error reply (0x01 = general failure)
	reply := make([]byte, 10)
	_, _ = io.ReadFull(client, reply)
	if reply[1] != 0x01 {
		t.Fatalf("expected reply 0x01 (general failure), got 0x%02x", reply[1])
	}

	<-done
}

func TestServerClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &Server{}
	s.track(ln)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("the listener is still open: Accept = %v", err)
	}
	// Second close should not panic
	_ = s.Close()
}

func TestHandleOnionRouting(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()

	// Create a mock onion handler that returns a simple pipe
	onionClient, onionServer := net.Pipe()
	defer func() { _ = onionClient.Close() }()

	s := &Server{
		OnionHandler: func(addr string, port uint16) (io.ReadWriteCloser, error) {
			if addr != "test.onion" {
				t.Errorf("unexpected addr: %s", addr)
			}
			if port != 80 {
				t.Errorf("unexpected port: %d", port)
			}
			return onionServer, nil
		},
		Logger: slog.Default(),
	}

	done := make(chan struct{})
	go func() {
		s.handleConn(server)
		close(done)
	}()

	// Handshake
	_, _ = client.Write([]byte{0x05, 0x01, 0x00})
	buf := make([]byte, 2)
	_, _ = io.ReadFull(client, buf)

	// CONNECT to test.onion:80
	domain := []byte("test.onion")
	msg := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	msg = append(msg, domain...)
	msg = append(msg, 0x00, 0x50)
	_, _ = client.Write(msg)

	// Read success reply
	reply := make([]byte, 10)
	_, _ = io.ReadFull(client, reply)
	if reply[1] != 0x00 {
		t.Fatalf("expected success reply, got 0x%02x", reply[1])
	}

	// Send data through onion connection
	go func() {
		_, _ = onionClient.Write([]byte("hello from onion"))
		_ = onionClient.Close()
	}()

	data := make([]byte, 100)
	n, _ := client.Read(data)
	if string(data[:n]) != "hello from onion" {
		t.Fatalf("got %q, want %q", data[:n], "hello from onion")
	}

	_ = client.Close()
	<-done
}

func TestReadConnectEmptyDomain(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	s := &Server{}
	type result struct {
		target string
		err    error
	}
	ch := make(chan result, 1)

	go func() {
		_, target, err := s.readRequest(server)
		ch <- result{target, err}
	}()

	go func() {
		// Domain with length 0
		msg := []byte{0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50}
		_, _ = client.Write(msg)
	}()

	r := <-ch
	if r.err == nil {
		t.Fatal("expected error for empty domain")
	}
}

func TestOnionNamesNeverReachAnExit(t *testing.T) {
	refuse := func(string, uint16) (io.ReadWriteCloser, error) { return nil, fmt.Errorf("refused") }
	for _, tt := range []struct {
		host    string
		handler OnionHandler
	}{
		{"name.onion", refuse},
		{"name.onion.", refuse},
		{"NAME.Onion.", refuse},
		{"name.onion..", refuse},
		{"name.onion", nil},
		{"name.onion.", nil},
	} {
		s := &Server{
			Logger: slog.New(slog.DiscardHandler),
			GetCirc: func(target string) (*circuit.Circuit, error) {
				t.Errorf("%q was given an exit circuit (handler set: %v)", tt.host, tt.handler != nil)
				return nil, fmt.Errorf("no circuit")
			},
		}
		var handled string
		if tt.handler != nil {
			s.OnionHandler = func(addr string, port uint16) (io.ReadWriteCloser, error) {
				handled = addr
				return tt.handler(addr, port)
			}
		}

		client, server := net.Pipe()
		done := make(chan struct{})
		go func() {
			s.handleConn(server)
			close(done)
		}()
		_, _ = client.Write([]byte{0x05, 0x01, 0x00})
		_, _ = io.ReadFull(client, make([]byte, 2))
		msg := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(tt.host))}, tt.host...)
		_, _ = client.Write(append(msg, 0x00, 0x50))
		reply := make([]byte, 10)
		_, _ = io.ReadFull(client, reply)
		_ = client.Close()
		<-done

		if reply[1] == 0x00 {
			t.Errorf("%q: got a success reply", tt.host)
		}
		if tt.handler != nil && !bytes.EqualFold([]byte(handled), []byte("name.onion")) {
			t.Errorf("%q: handler was given %q", tt.host, handled)
		}
	}
}

// fakeRemote is the Tor side of a relayed connection. Reads return response and
// then EOF, or block until Close if it is nil.
type fakeRemote struct {
	response io.Reader
	onWrite  func(p []byte) error // optional, called before the data is recorded

	mu       sync.Mutex
	received []byte
	closed   chan struct{}
	once     sync.Once
}

func (r *fakeRemote) Read(p []byte) (int, error) {
	if r.response != nil {
		return r.response.Read(p)
	}
	<-r.closed
	return 0, io.EOF
}

func (r *fakeRemote) Write(p []byte) (int, error) {
	if r.onWrite != nil {
		if err := r.onWrite(p); err != nil {
			return 0, err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.received = append(r.received, p...)
	return len(p), nil
}

func (r *fakeRemote) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

// startRelay runs relay between remote and a TCP connection, whose application
// end it returns, and closes the connection afterwards as handleConn does.
func startRelay(t *testing.T, remote io.ReadWriteCloser) (app *net.TCPConn, done chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.(*net.TCPConn).SetReadBuffer(4096)
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	_ = conn.(*net.TCPConn).SetWriteBuffer(1 << 18)
	done = make(chan struct{})
	go func() {
		defer close(done)
		s := new(Server)
		_ = s.relay(remote, s.startReading(conn, circpool.Request{}))
		_ = conn.Close()
	}()
	return c.(*net.TCPConn), done
}

func waitDone(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("timeout waiting for %s", what)
	}
}

func TestRelayClosesStreamWhenApplicationCloses(t *testing.T) {
	upload := bytes.Repeat([]byte("upload "), 100_000)
	remote := &fakeRemote{closed: make(chan struct{})}
	app, done := startRelay(t, remote)
	if _, err := app.Write(upload); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = app.Close()

	waitDone(t, remote.closed, "the Tor stream to be closed")
	waitDone(t, done, "relay to return")
	if !bytes.Equal(remote.received, upload) {
		t.Fatalf("stream was sent %d of %d bytes", len(remote.received), len(upload))
	}
}

func TestRelayPassesDestinationCloseToApplication(t *testing.T) {
	// When the destination closes, most of the response is still in the proxy's
	// send buffer, and the application has sent data nobody is going to read.
	response := bytes.Repeat([]byte("response"), 8_000)
	remote := &fakeRemote{response: bytes.NewReader(response), closed: make(chan struct{})}
	remote.onWrite = func([]byte) error {
		<-remote.closed
		return io.ErrClosedPipe
	}
	app, done := startRelay(t, remote)
	if _, err := app.Write(make([]byte, 100_000)); err != nil {
		t.Fatalf("write: %v", err)
	}
	waitDone(t, remote.closed, "the end of the response")
	time.Sleep(50 * time.Millisecond) // let a premature close take effect

	start := time.Now()
	got, err := io.ReadAll(app)
	if err != nil {
		t.Errorf("application got an error in place of EOF: %v", err)
	}
	if d := time.Since(start); d > lingerTimeout/2 {
		t.Errorf("application was told of the close only after %v", d)
	}
	if !bytes.Equal(got, response) {
		t.Errorf("application got %d of %d bytes", len(got), len(response))
	}
	_ = app.Close()
	waitDone(t, done, "relay to return")
}

func TestRelayFinishesUploadAfterApplicationIsGone(t *testing.T) {
	// Like stream.Stream, this remote only takes data while it is being read.
	appClosed := make(chan struct{})
	credit := make(chan struct{})
	remote := &fakeRemote{closed: make(chan struct{})}
	remote.response = readerFunc(func(p []byte) (int, error) {
		<-appClosed
		select {
		case credit <- struct{}{}:
			time.Sleep(time.Millisecond) // time for the reset to come back
			return copy(p, "progress"), nil
		case <-remote.closed:
			return 0, io.EOF
		}
	})
	remote.onWrite = func([]byte) error {
		for range 50 {
			select {
			case <-credit:
			case <-remote.closed:
				return io.ErrClosedPipe
			}
		}
		return nil
	}
	app, done := startRelay(t, remote)
	upload := []byte("the last thing the application sends")
	if _, err := app.Write(upload); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = app.Close()
	close(appClosed)

	waitDone(t, done, "relay to return")
	if !bytes.Equal(remote.received, upload) {
		t.Fatalf("stream was sent %q, want %q", remote.received, upload)
	}
}

func TestRelayClosesWhenStreamFails(t *testing.T) {
	remote := &fakeRemote{closed: make(chan struct{})}
	failed := false
	remote.response = readerFunc(func([]byte) (int, error) {
		if !failed {
			failed = true
			return 0, fmt.Errorf("unexpected relay command")
		}
		<-remote.closed // the stream itself is still open
		return 0, io.EOF
	})
	app, done := startRelay(t, remote)
	if got, err := io.ReadAll(app); err != nil || len(got) != 0 {
		t.Fatalf("application got %q, %v; want EOF", got, err)
	}
	_ = app.Close()
	waitDone(t, done, "relay to return")
}

// endedStream opens a stream through a fake exit, which has sent a response of
// the given number of full cells and has ended the stream. Nothing is read yet.
func endedStream(t *testing.T, cells int) (*circuit.Circuit, *stream.Stream) {
	t.Helper()
	n := newFakeNetwork(acceptAll)
	n.respond = func(e *fakeExit, streamID uint16) {
		for i := range cells {
			e.send(circuit.RelayData, streamID, bytes.Repeat([]byte{byte(i)}, circuit.MaxRelayDataLen))
		}
		e.send(circuit.RelayEnd, streamID, []byte{6})
	}
	circ, _, err := n.Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(func() { _ = circ.Destroy() })
	s, err := stream.Begin(circ, "a.example:80")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := s.Write([]byte("GET\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Cells are processed in order, so once this is open, the END has been too.
	other, err := stream.Begin(circ, "b.example:80")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	_ = other.Close()
	return circ, s
}

// uploadFirst is a stream whose first read waits until a write has returned and
// relay has had the time to close the stream because of it.
type uploadFirst struct {
	*stream.Stream
	wrote, closed                   chan struct{}
	writeOnce, readOnce, closedOnce sync.Once
}

func (s *uploadFirst) Write(p []byte) (int, error) {
	defer s.writeOnce.Do(func() { close(s.wrote) })
	return s.Stream.Write(p)
}

func (s *uploadFirst) Read(p []byte) (int, error) {
	s.readOnce.Do(func() {
		<-s.wrote
		select {
		case <-s.closed:
		case <-time.After(50 * time.Millisecond):
		}
	})
	return s.Stream.Read(p)
}

func (s *uploadFirst) Close() error {
	defer s.closedOnce.Do(func() { close(s.closed) })
	return s.Stream.Close()
}

// A server may answer and close while the application is still sending, for
// example to refuse an upload. The application must get the whole answer.
func TestRelayDeliversResponseWhenUploadIsCutShort(t *testing.T) {
	const cells = 40
	circ, s := endedStream(t, cells)
	remote := &uploadFirst{Stream: s, wrote: make(chan struct{}), closed: make(chan struct{})}
	app, done := startRelay(t, remote)
	if _, err := app.Write([]byte("the rest of the upload")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := io.ReadAll(app)
	if err != nil || len(got) != cells*circuit.MaxRelayDataLen {
		t.Errorf("application got %d of %d bytes, %v", len(got), cells*circuit.MaxRelayDataLen, err)
	}
	_ = app.Close()
	waitDone(t, done, "relay to return")
	if n := circ.StreamCount(); n != 0 {
		t.Errorf("%d streams are still open", n)
	}
}

// An application may send everything before it reads anything, so relay must take
// what it sends even when that can no longer be passed on.
func TestRelayTakesUploadAfterStreamEnded(t *testing.T) {
	uploaded := make(chan struct{})
	response := strings.NewReader("the response")
	remote := &fakeRemote{closed: make(chan struct{})}
	remote.onWrite = func([]byte) error { return io.ErrClosedPipe }
	// Stands in for a long response, which is stuck until the application reads.
	remote.response = readerFunc(func(p []byte) (int, error) {
		<-uploaded
		return response.Read(p)
	})
	app, done := startRelay(t, remote)
	_ = app.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := app.Write(make([]byte, 32<<20)) // more than the sockets can hold
	close(uploaded)
	if err != nil {
		t.Fatalf("application could not finish sending: %v", err)
	}
	if got, err := io.ReadAll(app); err != nil || string(got) != "the response" {
		t.Errorf("application got %q, %v", got, err)
	}
	_ = app.Close()
	waitDone(t, done, "relay to return")
	waitDone(t, remote.closed, "the stream to be closed")
}

// Whichever side closes first, the stream must be closed and relay must return,
// or the connection keeps its slot in the proxy.
func TestRelayReleasesStreamWhenBothSidesClose(t *testing.T) {
	t.Run("last write fails", func(t *testing.T) {
		circ, s := endedStream(t, 400)
		remote := &uploadFirst{Stream: s, wrote: make(chan struct{}), closed: make(chan struct{})}
		app, done := startRelay(t, remote)
		_, _ = app.Write([]byte("the last bytes"))
		_ = app.Close()
		waitDone(t, done, "relay to return")
		if n := circ.StreamCount(); n != 0 {
			t.Errorf("%d streams are still open", n)
		}
	})
	t.Run("at the same time", func(t *testing.T) {
		n := newFakeNetwork(acceptAll)
		circ, _, err := n.Build()
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		t.Cleanup(func() { _ = circ.Destroy() })
		for range 200 {
			s, err := stream.Begin(circ, "a.example:80")
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			app, done := startRelay(t, s)
			go func() { _, _ = s.Write([]byte("GET\n")) }() // the exit answers and ends the stream
			_, _ = app.Write([]byte("x"))
			_ = app.Close()
			waitDone(t, done, "relay to return")
			if open := circ.StreamCount(); open != 0 {
				t.Fatalf("%d streams are still open", open)
			}
			for len(n.ended) > 0 {
				<-n.ended // or the fake exit blocks when it is full
			}
		}
	})
}

type readerFunc func(p []byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// failingStream is a stream that ends with err after some data.
type failingStream struct {
	io.Reader
	err error
}

func (s *failingStream) Read(p []byte) (int, error) {
	if n, err := s.Reader.Read(p); err == nil {
		return n, nil
	}
	return 0, s.err
}

func (*failingStream) Write(p []byte) (int, error) { return len(p), nil }
func (*failingStream) Close() error                { return nil }

func TestEarlyEndOfStreamIsLogged(t *testing.T) {
	for _, tt := range []struct {
		err    error
		logged string // empty if nothing may be logged
	}{
		{&stream.EndError{Reason: 12}, "reason=12"},
		{fmt.Errorf("circuit closed: %w", io.ErrUnexpectedEOF), "circuit closed"},
		{io.EOF, ""},
		{errors.New("closed by the application"), ""},
	} {
		var log bytes.Buffer
		srv := &Server{
			Logger: slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})),
			OnionHandler: func(string, uint16) (io.ReadWriteCloser, error) {
				return &failingStream{strings.NewReader("data"), tt.err}, nil
			},
		}
		client, proxy := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			req := circpool.Request{Host: "secret.onion", Port: 80}
			srv.handleOnion(srv.startReading(proxy, req), req)
			_ = proxy.Close()
		}()
		_, _ = io.Copy(io.Discard, client)
		waitDone(t, done, "the connection to end")

		got := log.String()
		if logged := strings.Contains(got, "stream ended early"); logged != (tt.logged != "") || !strings.Contains(got, tt.logged) {
			t.Errorf("%v: logged %q, want %q in it", tt.err, got, tt.logged)
		}
		if strings.Contains(got, "secret") {
			t.Errorf("destination in the log: %q", got)
		}
	}
}

func TestEarlyEndOfExitStreamIsLogged(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	n.respond = func(e *fakeExit, streamID uint16) {
		e.send(circuit.RelayData, streamID, []byte("data"))
		e.send(circuit.RelayEnd, streamID, []byte{12})
	}
	circ, _, err := n.Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	var log bytes.Buffer
	srv := &Server{
		Logger:  slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})),
		GetCirc: func(string) (*circuit.Circuit, error) { return circ, nil },
	}
	client, proxy := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handleConn(proxy)
	}()
	go func() {
		_, _ = client.Write([]byte{5, 1, 0})
		_, _ = client.Write(append([]byte{5, 1, 0, 3, 14}, "secret.example\x00\x50"...))
		_, _ = client.Write([]byte("GET\n"))
	}()
	_, _ = io.Copy(io.Discard, client)
	waitDone(t, done, "the connection to end")
	if got := log.String(); !strings.Contains(got, "stream ended early") || !strings.Contains(got, "reason=12") || strings.Contains(got, "secret") {
		t.Errorf("logged %q, want the reason and no destination", got)
	}
}
