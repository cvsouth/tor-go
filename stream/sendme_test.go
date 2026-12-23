package stream_test

import (
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/stream"
)

func write(s *stream.Stream, cells int) error {
	_, err := s.Write(make([]byte, cells*circuit.MaxRelayDataLen))
	return err
}

// A circuit SENDME must be version 1 and carry the digest of the 100th DATA cell
// since the previous one. Anything else closes the circuit.
func TestCircuitSendMeIsAuthenticated(t *testing.T) {
	// The digests of the DATA cells that were sent, from 1.
	type digests [][]byte
	v1 := func(digest []byte) []byte { return append([]byte{1, 0, 20}, digest...) }
	for name, tc := range map[string]struct {
		sendMes func(d digests) [][]byte
		ok      bool
	}{
		"right digest":  {func(d digests) [][]byte { return [][]byte{v1(d[100])} }, true},
		"right digests": {func(d digests) [][]byte { return [][]byte{v1(d[100]), v1(d[200])} }, true},
		"trailing data": {func(d digests) [][]byte {
			return [][]byte{append([]byte{1, 0, 32}, append(d[100], make([]byte, 12)...)...)}
		}, true},
		"another cell":   {func(d digests) [][]byte { return [][]byte{v1(d[99])} }, false},
		"skips one":      {func(d digests) [][]byte { return [][]byte{v1(d[200])} }, false},
		"same one twice": {func(d digests) [][]byte { return [][]byte{v1(d[100]), v1(d[100])} }, false},
		"one too many":   {func(d digests) [][]byte { return [][]byte{v1(d[100]), v1(d[200]), v1(d[250])} }, false},
		"empty":          {func(digests) [][]byte { return [][]byte{nil} }, false},
		"version 0":      {func(d digests) [][]byte { return [][]byte{append([]byte{0, 0, 20}, d[100]...)} }, false},
		"version 2":      {func(d digests) [][]byte { return [][]byte{append([]byte{2, 0, 20}, d[100]...)} }, false},
		"no length":      {func(digests) [][]byte { return [][]byte{{1}} }, false},
		"short length":   {func(d digests) [][]byte { return [][]byte{append([]byte{1, 0, 19}, d[100]...)} }, false},
		"short digest":   {func(d digests) [][]byte { return [][]byte{v1(d[100][:19])} }, false},
		"length too big": {func(d digests) [][]byte { return [][]byte{append([]byte{1, 0, 21}, d[100]...)} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			c, fc := openCircuit(t)
			if err := write(begin(t, c), 250); err != nil {
				t.Fatalf("Write: %v", err)
			}
			d := digests{nil}
			for range 250 {
				d = append(d, fc.next(t, circuit.RelayData).digest)
			}
			sendMes := tc.sendMes(d)
			for _, body := range sendMes {
				fc.send(exit, circuit.RelaySendMe, 0, body)
			}
			if !tc.ok {
				waitDone(t, c)
				fc.expectDestroy(t)
				return
			}
			fc.sync(t, c)
			if got, want := c.CircuitWindow(), 750+100*len(sendMes); got != want {
				t.Errorf("circuit window = %d, want %d", got, want)
			}
		})
	}
}

// Streams share the circuit, so the 100th DATA cell may come from any of them. The
// digest that we expect must be that of the cell the relay counts as the 100th,
// also on an onion service circuit, where digests are longer.
func TestConcurrentUploadsAreAcknowledged(t *testing.T) {
	for _, onionService := range []bool{false, true} {
		t.Run(fmt.Sprintf("onion=%v", onionService), func(t *testing.T) {
			c, fc := newFakeNet(t).buildCircuit(t, 3)
			last := 2
			if onionService {
				addOnionHop(c, fc)
				last = 3
			}
			c.StartReadLoop()

			const streams, cells = 8, 300 // cells for each stream, one per Write
			errs := make(chan error, streams)
			for range streams {
				s := begin(t, c)
				go func() {
					var err error
					for i := 0; i < cells && err == nil; i++ {
						_, err = s.Write([]byte("x"))
					}
					errs <- err
				}()
			}
			for i := 1; i <= streams*cells; i++ {
				m := fc.next(t, circuit.RelayData)
				if i%100 == 0 {
					fc.send(last, circuit.RelaySendMe, 0, m.sendMe())
				}
			}
			for range streams {
				if err := <-errs; err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			fc.sync(t, c)
		})
	}
}

// Write must wait when the circuit's window is used up, and go on when a circuit
// SENDME arrives.
func TestWriteBlocksOnExhaustedCircuitWindow(t *testing.T) {
	c, fc := openCircuit(t)
	for range 2 {
		if err := write(begin(t, c), 500); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	s := begin(t, c)
	done := make(chan error, 1)
	go func() { done <- write(s, 1) }()
	select {
	case err := <-done:
		t.Fatalf("Write returned %v, but the circuit window is 0", err)
	case <-time.After(50 * time.Millisecond):
	}

	var hundredth relayMsg
	for range 100 {
		hundredth = fc.next(t, circuit.RelayData)
	}
	fc.send(exit, circuit.RelaySendMe, 0, hundredth.sendMe())
	if err := within(t, "Write", func() error { return <-done }); err != nil {
		t.Fatalf("Write after the circuit SENDME: %v", err)
	}
}

// A receiver may take its time. As long as the stream and the circuit are open, an
// upload must wait for it, on either window.
func TestWriteWaitsForSlowReceiver(t *testing.T) {
	for name, streams := range map[string]int{"stream window": 1, "circuit window": 3} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, fc := openCircuit(t)
				for range streams - 1 {
					if err := write(begin(t, c), 500); err != nil {
						t.Fatalf("Write: %v", err)
					}
				}
				s := begin(t, c)
				done := make(chan error, 1)
				go func() { done <- write(s, 501) }()

				time.Sleep(time.Hour)
				select {
				case err := <-done:
					t.Fatalf("Write gave up: %v", err)
				default:
				}
				acknowledge(t, fc, s.ID, (streams-1)*500+501)
				if err := <-done; err != nil {
					t.Fatalf("Write: %v", err)
				}
			})
		})
	}
}

// acknowledge takes the given number of DATA cells and sends the SENDMEs for them,
// those for a stream only if it is the given one.
func acknowledge(t *testing.T, fc *fakeCirc, streamID uint16, cells int) {
	t.Helper()
	onStream := 0
	for i := 1; i <= cells; i++ {
		m := fc.next(t, circuit.RelayData)
		if i%100 == 0 {
			fc.send(exit, circuit.RelaySendMe, 0, m.sendMe())
		}
		if m.streamID != streamID {
			continue
		}
		if onStream++; onStream%50 == 0 {
			fc.send(exit, circuit.RelaySendMe, streamID, nil)
		}
	}
}

// Close must be able to end a Write that waits for a receiver.
func TestCloseEndsBlockedWrite(t *testing.T) {
	c, _ := openCircuit(t)
	s := begin(t, c)
	done := make(chan error, 1)
	go func() { done <- write(s, 501) }()
	time.Sleep(20 * time.Millisecond)
	_ = s.Close()
	if err := within(t, "Write", func() error { return <-done }); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write = %v, want net.ErrClosed", err)
	}
}

// A client must not give an exit any other reason than MISC (tor-spec §6.3).
func TestCloseGivesReasonMisc(t *testing.T) {
	c, fc := openCircuit(t)
	if err := begin(t, c).Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if m := fc.next(t, circuit.RelayEnd); len(m.data) != 1 || m.data[0] != reasonMisc {
		t.Errorf("END carries %x, want %x", m.data, reasonMisc)
	}
}

// A relay command that we do not understand must be ignored (tor-spec §6.1), in any
// number, while a stream is being opened as well as later.
func TestUnknownRelayCommandIsIgnored(t *testing.T) {
	const xoff, unassigned = 43, 99
	c, fc := openCircuit(t)
	fc.silent.Store(true)
	go func() {
		id := fc.next(t, circuit.RelayBegin).streamID
		fc.send(exit, unassigned, id, []byte("?"))
		fc.send(exit, circuit.RelayConnected, id, nil)
	}()
	s := begin(t, c)
	fc.silent.Store(false)

	for range 600 { // more than the stream's queue holds
		fc.send(exit, unassigned, s.ID, []byte("?"))
		fc.send(exit, xoff, s.ID, []byte{0})
	}
	fc.send(exit, circuit.RelayData, s.ID, []byte("data"))
	fc.send(exit, unassigned, s.ID, nil)
	fc.send(exit, circuit.RelayEnd, s.ID, []byte{reasonDone})
	if got, err := read(t, s); got != "data" || err != nil {
		t.Fatalf("Read = %q, %v", got, err)
	}
	if got, err := read(t, s); err != io.EOF {
		t.Fatalf("Read = %q, %v; want io.EOF", got, err)
	}
	fc.sync(t, c)
}
