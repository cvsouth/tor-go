package stream_test

import (
	"context"
	"errors"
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

// TestNothingWaitsForBlockedLine checks that a request ends with its context, and that Close
// returns, although the line to the relay takes no cells. The relay is told as soon as it does.
func TestNothingWaitsForBlockedLine(t *testing.T) {
	begin := func(ctx context.Context, c *circuit.Circuit) error {
		_, err := stream.BeginContext(ctx, c, "example.com:80")
		return err
	}
	resolve := func(ctx context.Context, c *circuit.Circuit) error {
		_, err := stream.ResolveContext(ctx, c, "example.com")
		return err
	}
	for name, tt := range map[string]struct {
		cmd     uint8
		request func(ctx context.Context, c *circuit.Circuit) error
		sent    bool // whether the line still takes the request
	}{
		"BEGIN":             {circuit.RelayBegin, begin, false},
		"answer to BEGIN":   {circuit.RelayBegin, begin, true},
		"RESOLVE":           {circuit.RelayResolve, resolve, false},
		"answer to RESOLVE": {circuit.RelayResolve, resolve, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n := newFakeNet(t)
			c, fc := n.buildCircuit(t, 3)
			c.StartReadLoop()
			fc.silent.Store(true)
			line := &n.toRelay.mu
			if !tt.sent {
				line.Lock()
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- tt.request(ctx, c) }()
			var id uint16
			if tt.sent {
				id = fc.next(t, tt.cmd).streamID
				line.Lock()
			}

			cancel()
			if err := within(t, name, func() error { return <-done }); !errors.Is(err, context.Canceled) {
				t.Errorf("error %v, want %v", err, context.Canceled)
			}
			line.Unlock()
			if !tt.sent {
				id = fc.next(t, tt.cmd).streamID
			}
			if end := fc.next(t, circuit.RelayEnd); end.streamID != id {
				t.Errorf("the relay was told to end stream %d, want %d", end.streamID, id)
			}
		})
	}
}
