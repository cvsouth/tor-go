package stream_test

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/stream"
)

// TestBeginGivesUpOnSilentLink checks that a new stream does not wait long on a link
// that has died, while one that is open can go on when the link recovers.
func TestBeginGivesUpOnSilentLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(t)
		n.link.Watch(quiet)
		c, fc := n.buildCircuit(t, 3)
		c.StartReadLoop()
		open, err := stream.Begin(c, "example.com:80")
		if err != nil {
			t.Fatal(err)
		}
		begin := fc.next(t, circuit.RelayBegin)
		done := make(chan struct{})
		go func() {
			defer close(done)
			got := make([]byte, 100)
			if n, err := open.Read(got); string(got[:n]) != "late" || err != nil {
				t.Errorf("open stream delivered %q, %v; want the data that came late", got[:n], err)
			}
		}()

		fc.silent.Store(true)
		start := time.Now()
		if _, err := stream.Begin(c, "example.com:80"); err == nil {
			t.Fatal("Begin succeeded without an answer")
		}
		if took := time.Since(start); took != 10*time.Second {
			t.Errorf("Begin gave up after %v, want 10s", took)
		}
		start = time.Now()
		if _, err := stream.Begin(c, "example.com:80"); err == nil || time.Since(start) != 0 {
			t.Errorf("next Begin: %v after %v, want an error at once", err, time.Since(start))
		}

		fc.send(2, circuit.RelayData, begin.streamID, []byte("late"))
		fc.send(2, circuit.RelayEnd, begin.streamID, []byte{6})
		<-done
		_ = c.Destroy()
	})
}
