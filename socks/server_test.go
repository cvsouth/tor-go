package socks

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// syncBuffer is a log that tests can read while the server writes to it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// echo is an onion service that sends back what it receives.
func echo(string, uint16) (io.ReadWriteCloser, error) {
	a, b := net.Pipe()
	go func() { _, _ = io.Copy(b, b) }()
	return a, nil
}

// serve runs s and returns its address and what Serve returns.
func serve(t *testing.T, s *Server, wrap func(net.Listener) net.Listener) (string, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if wrap != nil {
		ln = wrap(ln)
	}
	served := make(chan error, 1)
	go func() { served <- s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Close() })
	return addr, served
}

func serveResult(t *testing.T, served <-chan error) error {
	t.Helper()
	select {
	case err := <-served:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("Serve is still running")
		return nil
	}
}

func waitForLog(t *testing.T, log *syncBuffer, text string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(log.String(), text); {
		if time.Now().After(deadline) {
			t.Fatalf("%q was not logged", text)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCloseEndsConnections(t *testing.T) {
	s := &Server{Logger: slog.New(slog.DiscardHandler), OnionHandler: echo}
	addr, served := serve(t, s, nil)
	conn, reply := connect(t, addr, nil, "name.onion", 80)
	if reply != 0 {
		t.Fatalf("reply %d", reply)
	}

	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := serveResult(t, served); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Serve = %v, want net.ErrClosed", err)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("connection is still open: Read = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestCloseBeforeServe(t *testing.T) {
	s := &Server{Logger: slog.New(slog.DiscardHandler), OnionHandler: echo}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, served := serve(t, s, nil)
	if err := serveResult(t, served); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Serve = %v, want net.ErrClosed", err)
	}
}

// Closing from another goroutine, such as a signal handler, is how a server ends. The
// race detector finds it if that is not safe.
func TestCloseWhileStarting(t *testing.T) {
	for range 20 {
		s := &Server{Addr: "127.0.0.1:0", Logger: slog.New(slog.DiscardHandler)}
		served := make(chan error, 1)
		go func() { served <- s.ListenAndServe() }()
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if err := serveResult(t, served); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ListenAndServe = %v, want net.ErrClosed", err)
		}
	}
}

// failingListener has some errors before its connections.
type failingListener struct {
	net.Listener
	errs []error
}

func (l *failingListener) Accept() (net.Conn, error) {
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		return nil, err
	}
	return l.Listener.Accept()
}

func TestServeGoesOnAfterPassingErrors(t *testing.T) {
	for _, tt := range []struct {
		err  error
		ends bool
	}{
		{&net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", syscall.EMFILE)}, false},
		{&net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", syscall.ENOBUFS)}, false},
		{&net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", syscall.ENOMEM)}, false},
		{errors.New("broken"), true},
	} {
		s := &Server{Logger: slog.New(slog.DiscardHandler), OnionHandler: echo}
		addr, served := serve(t, s, func(ln net.Listener) net.Listener {
			return &failingListener{ln, []error{tt.err, tt.err}}
		})
		if tt.ends {
			if err := serveResult(t, served); !errors.Is(err, tt.err) {
				t.Errorf("Serve = %v, want %v", err, tt.err)
			}
			continue
		}
		if _, reply := connect(t, addr, nil, "name.onion", 80); reply != 0 {
			t.Errorf("after %v: reply %d", tt.err, reply)
		}
	}
}

func TestConnectionLimitIsLogged(t *testing.T) {
	defer func(n int) { maxConns = n }(maxConns)
	maxConns = 2
	var log syncBuffer
	s := &Server{Logger: slog.New(slog.NewTextHandler(&log, nil)), OnionHandler: echo}
	addr, _ := serve(t, s, nil)

	first, _ := connect(t, addr, nil, "name.onion", 80)
	connect(t, addr, nil, "name.onion", 80)
	if got := log.String(); strings.Contains(got, "too many connections") {
		t.Errorf("logged below the limit: %s", got)
	}

	third := make(chan byte, 1)
	go func() {
		_, reply := connect(t, addr, nil, "name.onion", 80)
		third <- reply
	}()
	waitForLog(t, &log, "too many connections")
	select {
	case <-third:
		t.Error("a connection above the limit was served")
	default:
	}
	_ = first.Close()
	select {
	case reply := <-third:
		if reply != 0 {
			t.Errorf("reply %d for the connection that waited", reply)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connection that waited was not served")
	}
}

// Attempts to reach an onion service can go on for minutes after Close.
func TestCloseEndsWaitForSlot(t *testing.T) {
	defer func(n int) { maxConns = n }(maxConns)
	maxConns = 1
	var log syncBuffer
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	s := &Server{
		Logger: slog.New(slog.NewTextHandler(&log, nil)),
		OnionHandler: func(string, uint16) (io.ReadWriteCloser, error) {
			close(started)
			<-release
			return nil, errors.New("not found")
		},
	}
	addr, served := serve(t, s, nil)
	for range 2 {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write(append([]byte{5, 1, 0, 5, 1, 0, 3, 10}, "name.onion\x00\x50"...))
	}
	waitDone(t, started, "the attempt")
	waitForLog(t, &log, "too many connections")

	_ = s.Close()
	if err := serveResult(t, served); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Serve = %v, want net.ErrClosed", err)
	}
}

func TestServerWithoutCircuits(t *testing.T) {
	s := &Server{Logger: slog.New(slog.DiscardHandler), OnionHandler: echo}
	addr, _ := serve(t, s, nil)
	if _, reply := connect(t, addr, nil, "a.example", 80); reply != 0x01 {
		t.Errorf("reply %d, want general failure", reply)
	}
	if _, reply := connect(t, addr, nil, "name.onion", 80); reply != 0 {
		t.Errorf("reply %d for an onion service, which needs no circuit from the server", reply)
	}
}
