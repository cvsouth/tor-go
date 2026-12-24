package circuit

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/link"
)

// silentCircuit returns a circuit of one hop on a watched link on which nothing ever
// arrives.
func silentCircuit(t *testing.T) *Circuit { return silentCircuitTo(t, io.Discard) }

// silentCircuitTo is silentCircuit on a link that writes to w.
func silentCircuitTo(t *testing.T, w io.Writer) *Circuit {
	c, _ := circuitOnPipe(t, w)
	return c
}

// circuitOnPipe is silentCircuitTo, but what is written to the pipe arrives.
func circuitOnPipe(t *testing.T, w io.Writer) (*Circuit, *io.PipeWriter) {
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })
	l := link.NewTestLink(cell.NewReader(bufio.NewReader(pr)), cell.NewWriter(w))
	l.Watch(nil)
	l.StartReadLoop()
	c, _, _ := testDispatchCircuit(0x80000001)
	recv, err := l.RegisterCircuit(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	c.Link, c.cellReader = l, recv
	return c, pw
}

var silentRelay = &descriptor.RelayInfo{Address: "192.0.2.1", NtorOnionKey: [32]byte{9}}

// silenceLimit is how long a link can be silent before it takes no new streams.
const silenceLimit = 10 * time.Second

// TestCellsThatNeedAnAnswer checks which cells have the link watched. Those that are
// never answered must not: the link would be tested for nothing after every download.
func TestCellsThatNeedAnAnswer(t *testing.T) {
	type test struct {
		send func(c *Circuit)
		want bool
	}
	tests := map[string]test{
		"CREATE2": {func(c *Circuit) { _, _ = Create(c.Link, silentRelay, nil) }, true},
		"EXTEND2": {func(c *Circuit) { _ = c.Extend(silentRelay, nil) }, true},
	}
	for cmd, want := range map[uint8]bool{
		RelayBegin: true, RelayBeginDir: true, RelayResolve: true, RelayEstablishRendezvous: true, RelayIntroduce1: true,
		RelayData: false, RelaySendMe: false, RelayEnd: false,
	} {
		tests[fmt.Sprintf("relay command %d", cmd)] = test{func(c *Circuit) { _ = c.SendRelay(cmd, 1, nil) }, want}
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := silentCircuit(t)
				go tc.send(c)
				time.Sleep(silenceLimit - time.Millisecond)
				if !c.AcceptsStreams() {
					t.Error("circuit takes no streams, too early")
				}
				time.Sleep(time.Millisecond)
				synctest.Wait()
				if !c.AcceptsStreams() != tc.want {
					t.Errorf("circuit takes streams: %v, want %v", c.AcceptsStreams(), !tc.want)
				}
				time.Sleep(CreateTimeout)
			})
		})
	}
}

// TestEndedLinkRefusesStreams checks that a circuit takes no streams once its link has
// ended, although the circuit itself has not been told yet.
func TestEndedLinkRefusesStreams(t *testing.T) {
	pr, pw := io.Pipe()
	c, _, _ := testDispatchCircuit(0x80000001)
	c.Link = link.NewTestLink(cell.NewReader(bufio.NewReader(pr)), cell.NewWriter(io.Discard))
	if !c.AcceptsStreams() {
		t.Error("circuit takes no streams although its link works")
	}
	c.Link.StartReadLoop()
	_ = pw.Close()
	<-c.Link.LinkDone()
	select {
	case <-c.Done():
		t.Fatal("the circuit has been told, so this test shows nothing")
	default:
	}
	if c.AcceptsStreams() {
		t.Error("circuit takes streams although its link has ended")
	}
}

// TestSilentLinkRefusesStreams checks that an open stream goes on when the link has
// gone silent, and that there are no new ones.
func TestSilentLinkRefusesStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := silentCircuit(t)
		_, open, err := c.OpenStream(nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SendRelay(RelayBegin, 1, nil)
		time.Sleep(silenceLimit)
		synctest.Wait()
		if _, _, err := c.OpenStream(nil); err == nil {
			t.Error("OpenStream succeeded")
		}
		if _, err := c.RegisterStream(7); err == nil {
			t.Error("RegisterStream succeeded")
		}
		select {
		case <-open.Done:
			t.Error("the open stream was ended")
		case <-c.Done():
			t.Error("the circuit was ended")
		default:
		}
	})
}

// fullLine is a connection that takes only as many cells as the channel has room for.
type fullLine chan cell.Cell

func (l fullLine) Write(p []byte) (int, error) {
	l <- bytes.Clone(p)
	return len(p), nil
}

// TestSetupEndsOnSilentLink checks that a circuit that is still being set up does not
// wait for its own, longer time limit. It does not wait until DESTROY has been sent either,
// for which the connection has no room before it recovers.
func TestSetupEndsOnSilentLink(t *testing.T) {
	for name, wait := range map[string]func(c *Circuit) error{
		"extending": func(c *Circuit) error { return c.Extend(silentRelay, nil) },
		"rendezvous": func(c *Circuit) error {
			_ = c.SendRelay(RelayEstablishRendezvous, 0, nil)
			_, _, _, _, err := c.ReceiveRelaySetup(time.Minute)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				line := make(fullLine, 1)
				c := silentCircuitTo(t, line)
				start := time.Now()
				if err := wait(c); err == nil {
					t.Fatal("no error although nothing arrived")
				}
				if took := time.Since(start); took != silenceLimit {
					t.Errorf("gave up after %v, want %v", took, silenceLimit)
				}
				waitCircuitDone(t, c)
				request, test, last := <-line, <-line, <-line // test is whether the link works
				if last.Command() != cell.CmdDestroy || last.CircID() != c.ID {
					t.Errorf("sent commands %d, %d and %d, want DESTROY at the end", request.Command(), test.Command(), last.Command())
				}
			})
		})
	}
}

// stuckWriter is a connection that takes nothing any more, until it is closed.
type stuckWriter chan struct{}

func (w stuckWriter) Write(p []byte) (int, error) {
	<-w
	return 0, io.ErrClosedPipe
}

// TestRequestsEndOnStuckLink checks that a cell that has to be answered does not wait
// for longer than the answer would, if the connection died while there was more to send
// than the system takes. The last cell from the relay can arrive a little later than that.
func TestRequestsEndOnStuckLink(t *testing.T) {
	tests := map[string]func(c *Circuit) error{
		"CREATE2": func(c *Circuit) error { _, err := Create(c.Link, silentRelay, nil); return err },
		"EXTEND2": func(c *Circuit) error { return c.Extend(silentRelay, nil) },
	}
	for _, cmd := range []uint8{RelayBegin, RelayBeginDir, RelayResolve, RelayEstablishRendezvous, RelayIntroduce1} {
		tests[fmt.Sprintf("relay command %d", cmd)] = func(c *Circuit) error { return c.SendRelay(cmd, 1, nil) }
	}
	for name, send := range tests {
		for _, last := range []time.Duration{0, time.Second / 2} {
			t.Run(fmt.Sprintf("%s, last cell after %v", name, last), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					w := make(stuckWriter)
					end := sync.OnceFunc(func() { close(w) })
					defer end()
					time.AfterFunc(5*time.Minute, end) // as for a real one
					c, pw := circuitOnPipe(t, w)
					want := silenceLimit
					if last > 0 {
						want += time.Second
						time.AfterFunc(last, func() { _, _ = pw.Write(cell.NewFixedCell(0, cell.CmdPadding)) })
					}
					start := time.Now()
					if err := send(c); !errors.Is(err, errSilent) {
						t.Errorf("error %v, want %v", err, errSilent)
					}
					if took := time.Since(start); took != want {
						t.Errorf("gave up after %v, want %v", took, want)
					}
				})
			})
		}
	}
}

// lateWriter is a connection that takes nothing until open is closed.
type lateWriter struct {
	open  chan struct{}
	cells chan cell.Cell
}

func (w lateWriter) Write(p []byte) (int, error) {
	<-w.open
	w.cells <- bytes.Clone(p)
	return len(p), nil
}

// TestLateCreateIsUndone checks that the relay is told to end a circuit that nobody
// waits for any more, if the connection recovers and CREATE2 is sent after all.
func TestLateCreateIsUndone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := lateWriter{open: make(chan struct{}), cells: make(chan cell.Cell, 10)}
		c := silentCircuitTo(t, w)
		if _, err := Create(c.Link, silentRelay, nil); !errors.Is(err, errSilent) {
			t.Errorf("Create: %v, want %v", err, errSilent)
		}
		close(w.open)
		synctest.Wait()
		sent := map[uint8]uint32{} // the circuit of each command
		for len(w.cells) > 0 {
			c := <-w.cells
			sent[c.Command()] = c.CircID()
		}
		if id := sent[cell.CmdCreate2]; id == 0 || sent[cell.CmdDestroy] != id {
			t.Errorf("CREATE2 for circuit %x and DESTROY for %x", id, sent[cell.CmdDestroy])
		}
	})
}

// TestExtendWithoutAnswer checks which errors of Extend say that nothing came back. The
// others are held against the relay, so nobody on the way to the guard may cause them.
func TestExtendWithoutAnswer(t *testing.T) {
	padding := func(_ *Circuit, w *io.PipeWriter) {
		for _, err := w.Write(cell.NewFixedCell(0, cell.CmdPadding)); err == nil; _, err = w.Write(cell.NewFixedCell(0, cell.CmdPadding)) {
			time.Sleep(4 * time.Second)
		}
	}
	destroy := func(c *Circuit, w *io.PipeWriter) { _, _ = w.Write(cell.NewFixedCell(c.ID, cell.CmdDestroy)) }
	hangUp := func(_ *Circuit, w *io.PipeWriter) { _ = w.Close() }
	broken := make(stuckWriter)
	close(broken)

	for name, tt := range map[string]struct {
		to    io.Writer
		guard []func(*Circuit, *io.PipeWriter)
		want  bool
	}{
		"nothing arrives":                   {io.Discard, nil, true},
		"only padding arrives":              {io.Discard, []func(*Circuit, *io.PipeWriter){padding}, true},
		"connection ends":                   {io.Discard, []func(*Circuit, *io.PipeWriter){hangUp}, true},
		"EXTEND2 cannot be sent":            {broken, nil, true},
		"DESTROY":                           {io.Discard, []func(*Circuit, *io.PipeWriter){destroy}, false},
		"DESTROY, then the connection ends": {io.Discard, []func(*Circuit, *io.PipeWriter){destroy, hangUp}, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, w := circuitOnPipe(t, tt.to)
				go func() {
					time.Sleep(time.Second)
					for _, does := range tt.guard {
						does(c, w)
					}
				}()
				err := c.Extend(silentRelay, nil)
				if err == nil || errors.Is(err, ErrNoAnswer) != tt.want {
					t.Errorf("error %v; want it to be ErrNoAnswer: %v", err, tt.want)
				}
				_ = w.Close()
				time.Sleep(time.Minute) // Until all goroutines have ended
			})
		})
	}
}

func waitCircuitDone(t *testing.T, c *Circuit) {
	t.Helper()
	select {
	case <-c.Done():
	case <-time.After(time.Second):
		t.Error("circuit was not ended")
	}
}

// TestUsedUpWindowTakesNoNewStreams checks that a circuit whose last relay has stopped
// acknowledging DATA gets no new streams, until it does so again.
func TestUsedUpWindowTakesNoNewStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _ := testDispatchCircuit(0x80000001)
		check := func(when string, want bool) {
			t.Helper()
			if got := c.AcceptsStreams(); got != want {
				t.Errorf("%s: AcceptsStreams() = %v, want %v", when, got, want)
			}
		}
		time.Sleep(time.Hour)
		for c.TryDecrementCircuitWindow() {
		}
		check("the window has just been used up", true)
		time.Sleep(windowStall - time.Second)
		c.TryDecrementCircuitWindow() // a stream that waits asks again
		check("before the limit", true)
		time.Sleep(time.Second)
		check("after the limit", false)
		c.RestoreCircuitWindow()
		check("DATA can be sent again", true)
	})
}
