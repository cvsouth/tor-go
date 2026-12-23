package stream_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/stream"
)

const (
	exit        = 2 // the last hop of the circuits in this file
	reasonMisc  = stream.EndReasonMisc
	reasonDone  = 6
	reasonReset = 12 // CONNRESET
)

func begin(t *testing.T, c *circuit.Circuit) *stream.Stream {
	t.Helper()
	s, err := stream.Begin(c, "example.com:80")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	return s
}

func openCircuit(t *testing.T) (*circuit.Circuit, *fakeCirc) {
	t.Helper()
	c, fc := newFakeNet(t).buildCircuit(t, exit+1)
	c.StartReadLoop()
	return c, fc
}

// sync returns once the client has processed everything sent so far, which it does
// in order: a new stream is only connected after that.
func (fc *fakeCirc) sync(t *testing.T, c *circuit.Circuit) {
	t.Helper()
	if err := begin(t, c).Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// within fails the test unless f returns soon.
func within(t *testing.T, what string, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s is still blocked", what)
		return nil
	}
}

// Only a normal close by the destination may look like the end of the data. In
// every case all the data that arrived must come first.
func TestReadReportsHowTheStreamEnded(t *testing.T) {
	end := func(data ...byte) func(*testing.T, *circuit.Circuit, *fakeCirc, uint16) {
		return func(_ *testing.T, _ *circuit.Circuit, fc *fakeCirc, id uint16) {
			fc.send(exit, circuit.RelayEnd, id, data)
		}
	}
	for name, tc := range map[string]struct {
		finish   func(t *testing.T, c *circuit.Circuit, fc *fakeCirc, id uint16)
		complete bool
		reason   uint8 // in the EndError, or 0 if it must be another error
	}{
		"END done":       {end(reasonDone), true, 0},
		"END misc":       {end(reasonMisc), false, reasonMisc},
		"END connreset":  {end(reasonReset), false, reasonReset},
		"END, no reason": {end(), false, reasonMisc},
		"DESTROY from the relay": {func(t *testing.T, c *circuit.Circuit, fc *fakeCirc, _ uint16) {
			_ = fc.net.send(cell.NewFixedCell(fc.id, cell.CmdDestroy))
			waitDone(t, c)
		}, false, 0},
		"END done, then DESTROY": {func(t *testing.T, c *circuit.Circuit, fc *fakeCirc, id uint16) {
			fc.send(exit, circuit.RelayEnd, id, []byte{reasonDone})
			_ = fc.net.send(cell.NewFixedCell(fc.id, cell.CmdDestroy))
			waitDone(t, c)
		}, true, 0},
		"Destroy by us": {func(t *testing.T, c *circuit.Circuit, fc *fakeCirc, _ uint16) {
			fc.sync(t, c)
			_ = c.Destroy()
		}, false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			c, fc := openCircuit(t)
			s := begin(t, c)
			const cells = 120 // enough for stream SENDMEs to fall due after the end
			for i := 0; i < cells; i++ {
				fc.send(exit, circuit.RelayData, s.ID, make([]byte, 100))
			}
			tc.finish(t, c, fc, s.ID)

			var data []byte
			err := within(t, "ReadAll", func() (err error) {
				data, err = io.ReadAll(s)
				return err
			})
			if len(data) != cells*100 {
				t.Errorf("read %d bytes before the end, want %d (%v)", len(data), cells*100, err)
			}
			if tc.complete && err != nil {
				t.Errorf("ReadAll: %v", err)
			}
			if !tc.complete && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("ReadAll = %v, want io.ErrUnexpectedEOF", err)
			}
			var ended *stream.EndError
			if errors.As(err, &ended) != (tc.reason != 0) || ended != nil && ended.Reason != tc.reason {
				t.Errorf("ReadAll = %#v, want an EndError only for END, with reason %d", err, tc.reason)
			}
			if _, again := read(t, s); tc.complete != errors.Is(again, io.EOF) || again == nil {
				t.Errorf("Read after the end = %v", again)
			}
		})
	}
}

// A caller that stops a download with Close, such as one with a time limit, must not
// take what it has for the whole.
func TestCloseIsNotTheEndOfTheData(t *testing.T) {
	c, fc := openCircuit(t)
	for name, during := range map[string]bool{"before Read": false, "during Read": true} {
		t.Run(name, func(t *testing.T) {
			s := begin(t, c)
			fc.send(exit, circuit.RelayData, s.ID, []byte("first half"))
			if got, err := read(t, s); got != "first half" || err != nil {
				t.Fatalf("Read = %q, %v", got, err)
			}
			if during {
				time.AfterFunc(20*time.Millisecond, func() { _ = s.Close() })
			} else {
				_ = s.Close()
			}
			for range 2 {
				err := within(t, "ReadAll", func() error { _, err := io.ReadAll(s); return err })
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("ReadAll = %v, want net.ErrClosed", err)
				}
			}
		})
	}
}

func TestReadIntoNothingLosesNothing(t *testing.T) {
	c, fc := openCircuit(t)
	s := begin(t, c)
	fc.send(exit, circuit.RelayData, s.ID, []byte("all "))
	fc.send(exit, circuit.RelayData, s.ID, []byte("of it"))
	fc.send(exit, circuit.RelayEnd, s.ID, []byte{reasonDone})
	fc.sync(t, c)

	err := within(t, "Read", func() error { _, err := s.Read(nil); return err })
	if err != nil {
		t.Errorf("Read(nil) = %v", err)
	}
	if got, err := io.ReadAll(s); string(got) != "all of it" || err != nil {
		t.Errorf("then ReadAll = %q, %v", got, err)
	}
}

func TestBeginRefusesOnionNames(t *testing.T) {
	c, fc := openCircuit(t)
	for _, target := range []string{
		"name.onion:80", "www.Name.Onion:80", "name.onion.:80", "name.onion", ".onion:80",
		"name.onion:80:443", "name.onion /:80", "user@name.onion:80", "name.onion\n:80", "http://name.onion/:80",
	} {
		if _, err := stream.Begin(c, target); err == nil {
			t.Errorf("Begin(%q) succeeded", target)
		}
	}
	for _, target := range []string{"name.onion.example:80", "onion:80", "myonion:80", "[2001:db8::1]:80", "192.0.2.1:80", ":80"} {
		if _, err := stream.Begin(c, target); err != nil {
			t.Errorf("Begin(%q): %v", target, err)
		}
		// This also shows that the relay was not asked for any of the others.
		if m := fc.next(t, circuit.RelayBegin); !strings.HasPrefix(string(m.data), target+"\x00") {
			t.Errorf("relay was asked for %q, want %q", m.data, target)
		}
	}
}

func TestStreamEndedByRelay(t *testing.T) {
	c, fc := openCircuit(t)
	s := begin(t, c)
	fc.send(exit, circuit.RelayData, s.ID, []byte("bye"))
	fc.send(exit, circuit.RelayEnd, s.ID, []byte{reasonDone})
	fc.sync(t, c)

	if n, err := s.Write([]byte("lost")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("Write after END = %d, %v; want 0, io.ErrClosedPipe", n, err)
	}
	// The failed write must not cost us what the relay sent before.
	if got, err := read(t, s); got != "bye" || err != nil {
		t.Errorf("Read = %q, %v", got, err)
	}
	if _, err := read(t, s); err != io.EOF {
		t.Errorf("Read = %v, want io.EOF", err)
	}

	// Nothing more may be sent on the stream, not even an END from Close.
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if _, err := c.RegisterStream(s.ID); err != nil {
		t.Errorf("stream ID is still in use after Close: %v", err)
	}
	last := begin(t, c)
	for {
		select {
		case m := <-fc.msgs:
			if m.streamID == s.ID && m.cmd != circuit.RelayBegin {
				t.Fatalf("client sent relay command %d on a stream that had ended", m.cmd)
			}
			if m.streamID == last.ID {
				return
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no BEGIN for the last stream")
		}
	}
}

func TestWriteOnDeadCircuitFails(t *testing.T) {
	c, _ := openCircuit(t)
	s := begin(t, c)
	if err := c.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if n, err := s.Write([]byte("lost")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("Write = %d, %v; want 0, io.ErrClosedPipe", n, err)
	}
	if err := c.SendRelay(circuit.RelayData, s.ID, []byte("lost")); err == nil {
		t.Error("SendRelay on a destroyed circuit succeeded")
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// A Write that waits for either window must notice that the relay ended the stream.
func TestBlockedWriteNoticesEnd(t *testing.T) {
	for _, tc := range []struct {
		window string
		filler int // streams that use up the circuit window first
	}{{"stream", 0}, {"circuit", 2}} {
		t.Run(tc.window, func(t *testing.T) {
			c, fc := openCircuit(t)
			full := make([]byte, 500*circuit.MaxRelayDataLen)
			for i := 0; i < tc.filler; i++ {
				if _, err := begin(t, c).Write(full); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			s := begin(t, c)
			if tc.filler == 0 {
				if _, err := s.Write(full); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			go func() {
				time.Sleep(20 * time.Millisecond) // let Write block; it must fail in any case
				fc.send(exit, circuit.RelayEnd, s.ID, []byte{reasonDone})
			}()
			err := within(t, "Write", func() error {
				_, err := s.Write([]byte("x"))
				return err
			})
			if !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("Write = %v, want io.ErrClosedPipe", err)
			}
		})
	}
}

// A relay may send 500 DATA cells on a stream before we have read any. They must
// not hold up the other streams, and none may be lost.
func TestUnreadStreamDoesNotBlockOthers(t *testing.T) {
	c, fc := openCircuit(t)
	slow, other := begin(t, c), begin(t, c)
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for i := 0; i < 500; i++ {
			fc.send(exit, circuit.RelayData, slow.ID, []byte{byte(i)})
		}
		fc.send(exit, circuit.RelayData, other.ID, []byte("alive"))
	}()
	if got, err := read(t, other); got != "alive" || err != nil {
		t.Fatalf("other stream got %q, %v", got, err)
	}
	begin(t, c) // a new stream works too
	<-sent
	fc.send(exit, circuit.RelayEnd, slow.ID, []byte{reasonDone})

	var data []byte
	if err := within(t, "ReadAll", func() (err error) {
		data, err = io.ReadAll(slow)
		return err
	}); err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(data) != 500 {
		t.Fatalf("read %d cells, want 500", len(data))
	}
	for i, b := range data {
		if b != byte(i) {
			t.Fatalf("cell %d is out of order", i)
		}
	}
}

func TestRelayIgnoringStreamWindowClosesCircuit(t *testing.T) {
	c, fc := openCircuit(t)
	s := begin(t, c)
	go func() {
		for i := 0; i < 600; i++ {
			fc.send(exit, circuit.RelayData, s.ID, []byte("x"))
		}
	}()
	waitDone(t, c)
	fc.expectDestroy(t)
}

// An upload is acknowledged by SENDMEs. They must count although nobody reads.
func TestLargeWriteWithoutReader(t *testing.T) {
	c, fc := openCircuit(t)
	s := begin(t, c)
	const cells = 1200 // more than either window
	done := make(chan error, 1)
	go func() {
		_, err := s.Write(make([]byte, cells*circuit.MaxRelayDataLen))
		done <- err
	}()
	for i := 1; i <= cells; i++ {
		m := fc.next(t, circuit.RelayData)
		if i%50 == 0 {
			fc.send(exit, circuit.RelaySendMe, s.ID, nil)
		}
		if i%100 == 0 {
			fc.send(exit, circuit.RelaySendMe, 0, m.sendMe())
		}
	}
	if err := <-done; err != nil {
		t.Fatalf("Write: %v", err)
	}
}

// A SENDME acknowledges 50 DATA cells on a stream or 100 on a circuit. One that
// comes before they were sent is a relay trying to make us send too much.
func TestSendMeForUnsentDataClosesCircuit(t *testing.T) {
	for _, tc := range []struct {
		level        string
		written      int
		wantStreamID bool
		ok           bool
	}{
		{"stream", 0, true, false},
		{"stream", 49, true, false},
		{"stream", 50, true, true},
		{"circuit", 0, false, false},
		{"circuit", 99, false, false},
		{"circuit", 100, false, true},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.level, tc.written), func(t *testing.T) {
			c, fc := openCircuit(t)
			s := begin(t, c)
			if _, err := s.Write(make([]byte, tc.written*circuit.MaxRelayDataLen)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			last := fc.next(t, circuit.RelayBegin)
			for range tc.written {
				last = fc.next(t, circuit.RelayData)
			}
			id := uint16(0)
			if tc.wantStreamID {
				id = s.ID
			}
			fc.send(exit, circuit.RelaySendMe, id, last.sendMe())
			if !tc.ok {
				waitDone(t, c)
				fc.expectDestroy(t)
				return
			}
			fc.sync(t, c)
			wantStream, wantCirc := 500, 1000-tc.written
			if !tc.wantStreamID {
				wantStream, wantCirc = 500-tc.written, 1000
			}
			if got := s.StreamWindow(); got != wantStream {
				t.Errorf("stream window = %d, want %d", got, wantStream)
			}
			if got := c.CircuitWindow(); got != wantCirc {
				t.Errorf("circuit window = %d, want %d", got, wantCirc)
			}
		})
	}
}

// When Begin gives up, the exit must be told, or it goes on connecting and keeps
// the stream open.
func TestBeginTimeoutSendsEnd(t *testing.T) {
	c, fc := openCircuit(t)
	fc.silent.Store(true)
	stream.SetBeginTimeout(t, 20*time.Millisecond)
	if _, err := stream.Begin(c, "slow.example:80"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Begin = %v, want a timeout", err)
	}
	id := fc.next(t, circuit.RelayBegin).streamID
	if got := fc.next(t, circuit.RelayEnd).streamID; got != id {
		t.Errorf("END is for stream %d, want %d", got, id)
	}
	if n := c.StreamCount(); n != 0 {
		t.Errorf("%d streams are still registered", n)
	}

	// The answer may still come. It must not disturb the circuit.
	stream.SetBeginTimeout(t, 5*time.Second)
	fc.send(exit, circuit.RelayConnected, id, nil)
	fc.silent.Store(false)
	fc.sync(t, c)
}

// The context is for the wait only. A stream that is open does not end with it.
func TestBeginContext(t *testing.T) {
	c, fc := openCircuit(t)
	ctx, cancel := context.WithCancel(context.Background())
	s, err := stream.BeginContext(ctx, c, "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	fc.send(exit, circuit.RelayData, s.ID, []byte("still open"))
	fc.send(exit, circuit.RelayEnd, s.ID, []byte{reasonDone})
	if got, err := io.ReadAll(s); string(got) != "still open" || err != nil {
		t.Errorf("read %q, %v", got, err)
	}

	fc.silent.Store(true)
	for what, ask := range map[string]func() error{
		"BeginContext":   func() error { _, err := stream.BeginContext(ctx, c, "example.com:80"); return err },
		"ResolveContext": func() error { _, err := stream.ResolveContext(ctx, c, "example.com"); return err },
	} {
		if err := within(t, what, ask); !errors.Is(err, context.Canceled) {
			t.Errorf("%s = %v, want context.Canceled", what, err)
		}
	}
}

// TestBeginMessage checks what an exit gets, which should be the same as from C Tor.
func TestBeginMessage(t *testing.T) {
	only443 := func(port uint16) bool { return port == 443 }
	for _, tt := range []struct {
		target string
		ipv6   func(uint16) bool
		flags  string
	}{
		{"example.com:443", only443, "\x00\x00\x00\x01"},
		{"example.com:80", only443, ""},
		{"192.0.2.1:443", only443, "\x00\x00\x00\x01"},
		{"[2001:db8::1]:443", only443, "\x00\x00\x00\x01"},
		{"[2001:db8::1]:80", only443, ""},
		{"example.com:80", nil, "\x00\x00\x00\x01"}, // as most exits have it
		{"example.com:65616", func(uint16) bool { return true }, ""},
		{":80", nil, ""}, // an onion service
		{":443", only443, ""},
	} {
		c, fc := openCircuit(t)
		c.ExitAllowsIPv6 = tt.ipv6
		if _, err := stream.Begin(c, tt.target); err != nil {
			t.Fatal(err)
		}
		if got, want := string(fc.next(t, circuit.RelayBegin).data), tt.target+"\x00"+tt.flags; got != want {
			t.Errorf("BEGIN message %q, want %q", got, want)
		}
	}
}

func TestEndErrorNamesReason(t *testing.T) {
	for reason, want := range map[uint8]string{
		2: "reason=2 (RESOLVEFAILED)", 14: "reason=14 (NOTDIRECTORY)", 15: "reason=15 (unknown)", 255: "reason=255 (unknown)",
	} {
		if got := (&stream.EndError{Reason: reason}).Error(); !strings.HasSuffix(got, want) {
			t.Errorf("%q does not end with %q", got, want)
		}
	}
}

// The END that refuses a stream also marks it as over. Begin must report the reason
// every time, not that the circuit is gone, and must not answer with another END.
func TestBeginReportsRefusal(t *testing.T) {
	c, fc := openCircuit(t)
	fc.silent.Store(true)
	const tries = 300
	go func() {
		for i := 0; i < tries; i++ {
			m := <-fc.msgs
			if m.cmd != circuit.RelayBegin {
				t.Errorf("client sent relay command %d on a stream that was refused", m.cmd)
				i--
				continue
			}
			fc.send(exit, circuit.RelayEnd, m.streamID, []byte{4})
		}
	}()
	for i := 0; i < tries; i++ {
		if _, err := stream.Begin(c, "example.com:25"); err == nil || !strings.Contains(err.Error(), "reason=4") {
			t.Fatalf("try %d: Begin = %v, want the refusal with reason=4", i, err)
		}
	}
	if n := c.StreamCount(); n != 0 {
		t.Errorf("%d streams are still registered", n)
	}
}

// A directory response without Content-Length ends where the stream ends, so a cut
// connection must not pass for a complete document.
func TestDirectoryFetchRejectsTruncatedResponse(t *testing.T) {
	for name, tc := range map[string]struct {
		cut func(fc *fakeCirc, id uint16)
		ok  bool
	}{
		"complete":      {func(fc *fakeCirc, id uint16) { fc.send(exit, circuit.RelayEnd, id, []byte{reasonDone}) }, true},
		"END misc":      {func(fc *fakeCirc, id uint16) { fc.send(exit, circuit.RelayEnd, id, []byte{reasonMisc}) }, false},
		"END connreset": {func(fc *fakeCirc, id uint16) { fc.send(exit, circuit.RelayEnd, id, []byte{reasonReset}) }, false},
		"no circuit":    {func(fc *fakeCirc, _ uint16) { _ = fc.net.send(cell.NewFixedCell(fc.id, cell.CmdDestroy)) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			c, fc := openCircuit(t)
			go func() {
				for m := range fc.msgs {
					if m.cmd == circuit.RelayData {
						fc.send(exit, circuit.RelayData, m.streamID, []byte("HTTP/1.0 200 OK\r\n\r\nfirst half"))
						tc.cut(fc, m.streamID)
						return
					}
				}
			}()
			body, err := directory.FetchViaBeginDir(c, "/tor/status-vote/current/consensus-microdesc", 1<<20)
			if tc.ok && (err != nil || string(body) != "first half") {
				t.Fatalf("FetchViaBeginDir = %q, %v", body, err)
			}
			if !tc.ok && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("FetchViaBeginDir = %q, %v; want io.ErrUnexpectedEOF", body, err)
			}
		})
	}
}

// TestDirectoryRequestBytes compares requests with what C Tor sends. A relay that
// answers them must not be able to tell which client asks.
func TestDirectoryRequestBytes(t *testing.T) {
	const path = "/tor/status-vote/current/consensus-microdesc"
	for hops, want := range map[int]string{
		1: "GET " + path + " HTTP/1.0\r\nHost: 192.0.2.1:9001\r\nAccept-Encoding: deflate, gzip, identity\r\n\r\n",
		3: "GET " + path + " HTTP/1.0\r\nHost: 192.0.2.1:9001\r\n\r\n",
	} {
		c, fc := newFakeNet(t).buildCircuit(t, hops)
		c.StartReadLoop()
		got := make(chan string, 1)
		go func() {
			for m := range fc.msgs {
				if m.cmd == circuit.RelayData {
					got <- string(m.data)
					fc.send(hops-1, circuit.RelayData, m.streamID, []byte("HTTP/1.0 200 OK\r\n\r\nconsensus"))
					fc.send(hops-1, circuit.RelayEnd, m.streamID, []byte{reasonDone})
					return
				}
			}
		}()
		if body, err := directory.FetchConsensus(c); err != nil || body != "consensus" {
			t.Fatalf("%d hops: FetchConsensus = %q, %v", hops, body, err)
		}
		if request := <-got; request != want {
			t.Errorf("%d hops: client sent\n%q, want\n%q", hops, request, want)
		}
	}
}
