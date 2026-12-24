package socks

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/stream"
)

// The replies are those of stream_end_reason_to_socks5_response in C Tor.
func TestFailureReply(t *testing.T) {
	for reason, want := range map[uint8]byte{
		1: 1, 2: 4, 3: 5, 4: 2, 5: 1, 6: 5, 7: 6, 8: 4, 9: 1, 10: 1, 11: 1, 12: 5, 13: 1, 14: 1, 99: 1,
	} {
		err := fmt.Errorf("stream begin: %w", errors.Join(&stream.EndError{Reason: reason}, errors.New("no more circuits")))
		if got := failureReply(err); got != want {
			t.Errorf("reason %d: reply %d, want %d", reason, got, want)
		}
	}
	if got := failureReply(errors.New("the circuit is gone")); got != replyHostUnreachable {
		t.Errorf("no reason: reply %d, want %d", got, replyHostUnreachable)
	}
}

// An onion service that does not offer the port ends the stream, with DONE if it runs
// C Tor.
func TestOnionFailureReply(t *testing.T) {
	failures := map[string]error{
		"noport.onion":  fmt.Errorf("begin stream: %w", &stream.EndError{Reason: endReasonDone}),
		"missing.onion": errors.New("no descriptor"),
	}
	s := &Server{Logger: slog.New(slog.DiscardHandler), OnionHandler: func(name string, _ uint16) (io.ReadWriteCloser, error) {
		return nil, failures[name]
	}}
	addr, _ := serve(t, s, nil)
	for name, want := range map[string]byte{"noport.onion": replyRefused, "missing.onion": replyHostUnreachable} {
		if _, reply := connect(t, addr, nil, name, 81); reply != want {
			t.Errorf("%s: reply %d, want %d", name, reply, want)
		}
	}
}

// startConn has a server on the fake network handle a connection. It returns the
// application's side after the request has been sent, and a function that waits until
// the server is done. It is for use with synctest, where everything has to end.
func startConn(t *testing.T, n *fakeNetwork) (app net.Conn, wait func()) {
	t.Helper()
	var circuits []*circuit.Circuit
	s := &Server{Logger: slog.New(slog.DiscardHandler), GetCirc: func(string) (*circuit.Circuit, error) {
		circ, _, err := n.Build()
		circuits = append(circuits, circ)
		return circ, err
	}}
	app, conn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleConn(conn)
	}()
	_, _ = app.Write([]byte{5, 1, 0})
	_, _ = io.ReadFull(app, make([]byte, 2))
	_, _ = app.Write(append([]byte{5, 1, 0, 3, 9}, "a.example\x00\x50"...))
	return app, func() {
		<-done
		for _, circ := range circuits {
			_ = circ.Destroy()
		}
	}
}

// If an application gives up, there must be no more attempts to connect for it.
func TestAttemptsEndWhenApplicationIsGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var app net.Conn
		var n *fakeNetwork
		ready := make(chan struct{})
		n = newFakeNetwork(func(int, string) int {
			<-ready
			_ = app.Close()
			n.mu.Unlock() // The server does not wait for the answer, so the test goes on
			defer n.mu.Lock()
			synctest.Wait() // until the server has noticed
			return endReasonResolveFailed
		})
		app, wait := startConn(t, n)
		close(ready)
		wait()
		if exits := n.exits("a.example:80"); len(exits) != 1 {
			t.Errorf("%d attempts, want 1", len(exits))
		}
	})
}

// An application may send data before it knows that it is connected.
func TestEarlyDataIsPassedOn(t *testing.T) {
	early := strings.Repeat("0123456789", maxReadAhead/4) // more than the server reads ahead
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNetwork(func(int, string) int {
			synctest.Wait() // until the server has read ahead
			return 0
		})
		app, wait := startConn(t, n)
		go func() { _, _ = io.WriteString(app, early+"GET\n") }()
		reply, response := make([]byte, 10), make([]byte, len("the response"))
		_, _ = io.ReadFull(app, reply)
		_, _ = io.ReadFull(app, response)
		if reply[1] != replySuccess || string(response) != "the response" {
			t.Errorf("reply %d, then %q", reply[1], response)
		}
		_ = app.Close()
		wait()
		if got := string(n.received); got != early+"GET\n" {
			t.Errorf("the exit received %d bytes, want %d", len(got), len(early)+4)
		}
	})
}

// TestStopDoesNotMeanGone checks that the deadline which ends the reading is not taken
// for an application that has closed its connection.
func TestStopDoesNotMeanGone(t *testing.T) {
	conn, app := net.Pipe()
	defer func() { _, _ = conn.Close(), app.Close() }()
	up := new(Server).startReading(conn, circpool.Request{})
	up.stop()
	if up.gone.Err() != nil {
		t.Error("an application that is still there counts as gone")
	}
}
