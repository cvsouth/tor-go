package stream_test

import (
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/stream"
)

// TestDirectoryRequestIsEarly checks that a directory request does not wait for the
// answer to RELAY_BEGIN_DIR.
func TestDirectoryRequestIsEarly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, fc := newFakeNet(t).buildCircuit(t, 3)
		c.StartReadLoop()
		fc.silent.Store(true) // What it answers comes from here:
		go func() {
			m := fc.next(t, circuit.RelayBeginDir)
			if request := <-fc.msgs; request.cmd != circuit.RelayData || !strings.HasPrefix(string(request.data), "GET /test ") {
				t.Errorf("after BEGIN_DIR, the client sent %d %q", request.cmd, request.data)
			}
			fc.send(2, circuit.RelayConnected, m.streamID, nil)
			fc.send(2, circuit.RelayData, m.streamID, []byte("HTTP/1.0 200 OK\r\n\r\nbody"))
			fc.send(2, circuit.RelayEnd, m.streamID, []byte{reasonDone})
		}()
		if body, err := directory.FetchViaBeginDir(c, "/test", 1024); err != nil || string(body) != "body" {
			t.Errorf("FetchViaBeginDir = %q, %v", body, err)
		}
		_ = c.Destroy()
	})
}

// TestBeginDirEarlyFails checks that Read returns why the relay does not connect the
// stream, and that it does not wait long on a dead link.
func TestBeginDirEarlyFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(t)
		n.link.Watch(quiet)
		c, fc := n.buildCircuit(t, 3)
		c.StartReadLoop()
		fc.silent.Store(true)
		s, err := stream.BeginDirEarly(c)
		if err != nil {
			t.Fatal(err)
		}
		fc.send(2, circuit.RelayEnd, s.ID, []byte{reasonMisc})
		for range 2 {
			var end *stream.EndError
			if _, err := s.Read(make([]byte, 1)); !errors.As(err, &end) || end.Reason != reasonMisc {
				t.Errorf("Read: %v, want the reason that the relay gave", err)
			}
		}

		if s, err = stream.BeginDirEarly(c); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, err := s.Read(make([]byte, 1)); err == nil || time.Since(start) != 10*time.Second {
			t.Errorf("Read: %v after %v, want an error after 10s", err, time.Since(start))
		}
		_ = c.Destroy()
	})
}
