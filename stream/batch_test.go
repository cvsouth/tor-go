package stream_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/stream"
)

// readUpTo is one Read of up to size bytes.
func readUpTo(t *testing.T, s io.Reader, size int) (data []byte, err error) {
	t.Helper()
	buf := make([]byte, size)
	err = within(t, "Read", func() error {
		n, err := s.Read(buf)
		data = buf[:n]
		return err
	})
	return data, err
}

// Read returns what has arrived already, in one go. The end comes after it, in a call of
// its own, and stays.
func TestReadTakesAllThatArrived(t *testing.T) {
	nonsense := errors.New("anything else")
	for name, tc := range map[string]struct {
		cmd    uint8
		reason byte
		want   error
	}{
		"END done":           {circuit.RelayEnd, reasonDone, io.EOF},
		"END reset":          {circuit.RelayEnd, reasonReset, io.ErrUnexpectedEOF},
		"unexpected command": {circuit.RelayConnected, 0, nonsense},
	} {
		t.Run(name, func(t *testing.T) {
			c, fc := openCircuit(t)
			s := begin(t, c)
			for _, data := range []string{"one ", "", "two ", "three"} {
				fc.send(exit, circuit.RelayData, s.ID, []byte(data))
			}
			fc.send(exit, tc.cmd, s.ID, []byte{tc.reason})
			fc.sync(t, c)

			if got, err := readUpTo(t, s, 5); string(got) != "one t" || err != nil {
				t.Fatalf("Read of 5 bytes = %q, %v", got, err)
			}
			if got, err := readUpTo(t, s, 1000); string(got) != "wo three" || err != nil {
				t.Fatalf("Read of what is left = %q, %v", got, err)
			}
			for range 2 {
				got, err := readUpTo(t, s, 1000)
				if len(got) != 0 || err == nil || tc.want != nonsense && !errors.Is(err, tc.want) {
					t.Errorf("Read at the end = %q, %v; want %v", got, err, tc.want)
				}
			}
		})
	}
}

// A SENDME tells the relay that the data before the cell it is for has been dealt with.
// So Read must not take that cell before its caller comes back for more, or the relay
// would send more to a reader that is stuck.
func TestReadSendsNoSendMeEarly(t *testing.T) {
	for _, size := range []int{circuit.MaxRelayDataLen, 1 << 20} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			c, fc := openCircuit(t)
			s := begin(t, c)
			var digests [][]byte
			for range 220 {
				fc.send(exit, circuit.RelayData, s.ID, make([]byte, circuit.MaxRelayDataLen))
				digests = append(digests, fc.digest(exit))
			}
			sendMes := 0
			for cells := 0; cells < 220; {
				fc.sync(t, c)
				data, err := readUpTo(t, s, size)
				if err != nil {
					t.Fatalf("Read: %v", err)
				}
				fc.sync(t, c)
				for len(fc.msgs) > 0 {
					m := <-fc.msgs
					if m.cmd != circuit.RelaySendMe || m.streamID != s.ID {
						continue
					}
					sendMes++
					if !bytes.Equal(m.data[3:], digests[50*sendMes-1]) {
						t.Errorf("SENDME %d does not have the digest of cell %d", sendMes, 50*sendMes)
					}
				}
				if want := (cells + 1) / 50; sendMes != want {
					t.Errorf("%d SENDMEs after a Read that began at cell %d, want %d", sendMes, cells+1, want)
				}
				cells += len(data) / circuit.MaxRelayDataLen
			}
		})
	}
}

// Cells that can be sent at once go to the link in one write, as far as the windows
// allow, and take exactly their own number from both.
func TestWriteSendsCellsTogether(t *testing.T) {
	const full = circuit.MaxRelayDataLen
	for name, tc := range map[string]struct {
		size                        int
		streamWindow, circuitWindow int // before the write
		want                        []int
	}{
		"one byte":              {1, 500, 1000, []int{1}},
		"one cell":              {full, 500, 1000, []int{1}},
		"two cells":             {full + 1, 500, 1000, []int{2}},
		"several records":       {20*full + 1, 500, 1000, []int{8, 8, 5}},
		"stream window is low":  {3 * full, 3, 1000, []int{3}},
		"circuit window is low": {3 * full, 500, 3, []int{3}},
	} {
		t.Run(name, func(t *testing.T) {
			n := newFakeNet(t)
			c, fc := n.buildCircuit(t, exit+1)
			c.StartReadLoop()
			s := begin(t, c)
			if err := write(s, 500-tc.streamWindow); err != nil {
				t.Fatalf("Write: %v", err)
			}
			for range 500 - tc.streamWindow {
				fc.next(t, circuit.RelayData)
			}
			c.SetCircuitWindowForTest(tc.circuitWindow)

			n.toRelay.mu.Lock()
			n.toRelay.writes = nil
			n.toRelay.mu.Unlock()
			// Some cases have one more cell, which the windows have no room for.
			data, low := make([]byte, tc.size), min(tc.streamWindow, tc.circuitWindow) == 3
			if low {
				data = append(data, 1)
			}
			done := make(chan error, 1)
			go func() { _, err := s.Write(data); done <- err }()
			cells := 0
			for sent := 0; sent < tc.size; cells++ {
				sent += len(fc.next(t, circuit.RelayData).data)
			}
			if low {
				_ = s.Close()
			}
			if err := within(t, "Write", func() error { return <-done }); (err != nil) != low {
				t.Errorf("Write: %v", err)
			}
			n.toRelay.mu.Lock()
			writes := n.toRelay.writes[:len(tc.want)] // END may follow
			n.toRelay.mu.Unlock()
			if !slices.Equal(writes, tc.want) {
				t.Errorf("writes of %v cells, want %v", writes, tc.want)
			}
			if s.StreamWindow() != tc.streamWindow-cells || c.CircuitWindow() != tc.circuitWindow-cells {
				t.Errorf("windows are %d and %d after %d cells", s.StreamWindow(), c.CircuitWindow(), cells)
			}
		})
	}
}

// However many uploads there are, only one of their writes at a time waits for the link.
// The others hold nothing that a cell of somebody else needs, on their own circuit or on
// another. So such a cell is next in line.
func TestUploadsDoNotDelayOthers(t *testing.T) {
	n := newFakeNet(t)
	circ := func() *circuit.Circuit {
		c, _ := n.buildCircuit(t, exit+1)
		c.StartReadLoop()
		return c
	}
	first := begin(t, circ())
	busy := circ()
	var uploads []*stream.Stream
	for range 10 {
		uploads = append(uploads, begin(t, busy), begin(t, circ()))
	}
	small := map[string]*stream.Stream{
		"the circuit of other uploads": begin(t, busy),
		"another circuit":              begin(t, circ()),
	}

	n.toRelay.mu.Lock() // The link takes nothing until this is unlocked
	var writing sync.WaitGroup
	upload := func(s *stream.Stream) {
		writing.Go(func() {
			if err := write(s, 40); err != nil {
				t.Errorf("Write: %v", err)
			}
		})
	}
	// arrived waits until this many writes wait for the link.
	arrived := func(writes int32) bool {
		for start := time.Now(); n.toRelay.waiting.Load() < writes; time.Sleep(time.Millisecond) {
			if time.Since(start) > 10*time.Second {
				return false
			}
		}
		return true
	}
	upload(first)
	if !arrived(1) {
		t.Error("the first upload does not write")
	}
	for _, s := range uploads {
		upload(s)
	}
	time.Sleep(50 * time.Millisecond) // Any time will do, but in less a mistake may not show
	if got := n.toRelay.waiting.Load(); got != 1 {
		t.Errorf("%d writes of the uploads wait for the link, want 1", got)
	}
	for name, s := range small {
		others := n.toRelay.waiting.Load()
		writing.Go(func() {
			if _, err := s.Write([]byte("x")); err != nil {
				t.Errorf("Write on %s: %v", name, err)
			}
		})
		if !arrived(others + 1) {
			t.Errorf("a small write on %s does not get to the link", name)
		}
	}
	n.toRelay.mu.Unlock()
	writing.Wait()
}

// A cell of another stream must not overtake cells of its circuit that are encrypted
// already and wait for the link. The relay could not decrypt any of them.
func TestSmallWriteDoesNotOvertake(t *testing.T) {
	n := newFakeNet(t)
	c, fc := n.buildCircuit(t, exit+1)
	c.StartReadLoop()
	large, small := begin(t, c), begin(t, c)
	for range 40 {
		n.toRelay.mu.Lock()
		done := make(chan error, 1)
		go func() { done <- write(large, 8) }()
		time.Sleep(time.Millisecond) // until it waits for the link
		n.toRelay.mu.Unlock()
		if _, err := small.Write([]byte("x")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("Write: %v", err)
		}
		for range 9 {
			fc.next(t, circuit.RelayData)
		}
	}
}

// uploadSizes are the sizes of the writes of TestConcurrentWritesStayInOrder.
var uploadSizes = []int{1, 498, 499, 5000, 20000}

const (
	uploadRounds = 8
	uploadCells  = uploadRounds * (1 + 1 + 2 + 11 + 41) // for each stream
	echoes       = uploadCells / 4
)

// echoRelay is the relay's side of a circuit with uploads. It checks the data, acknowledges
// it, and answers every fourth cell with one of its own.
type echoRelay struct {
	t     *testing.T
	fc    *fakeCirc
	flows map[uint16]*echoFlow // by stream; 0 is the whole circuit
	open  int                  // streams that have not ended
}

type echoFlow struct {
	cells, bytes int      // received
	sent         [][]byte // digests of the DATA cells sent
	sendMes      int      // received
}

func (r *echoRelay) flow(id uint16) *echoFlow {
	if r.flows[id] == nil {
		r.flows[id] = &echoFlow{}
	}
	return r.flows[id]
}

// run returns when all streams have ended or the circuit is destroyed.
func (r *echoRelay) run() {
	for r.open > 0 {
		select {
		case m := <-r.fc.msgs:
			switch m.cmd {
			case circuit.RelayData:
				r.data(m)
			case circuit.RelaySendMe:
				r.sendMe(m)
			case circuit.RelayEnd:
				r.end(m.streamID)
			}
		case <-r.fc.destroyed:
			return
		case <-time.After(20 * time.Second):
			r.t.Error("the client has stopped sending")
			return
		}
	}
	if f := r.flow(0); f.sendMes != len(f.sent)/100 {
		r.t.Errorf("%d circuit SENDMEs for %d cells", f.sendMes, len(f.sent))
	}
}

func (r *echoRelay) data(m relayMsg) {
	f, all := r.flow(m.streamID), r.flow(0)
	for _, b := range m.data {
		if b != byte(f.bytes%251) {
			r.t.Errorf("stream %d: wrong data at byte %d", m.streamID, f.bytes)
			break
		}
		f.bytes++
	}
	f.cells++
	all.cells++
	if f.cells%50 == 0 {
		r.fc.send(exit, circuit.RelaySendMe, m.streamID, nil)
	}
	if all.cells%100 == 0 {
		r.fc.send(exit, circuit.RelaySendMe, 0, m.sendMe())
	}
	if f.cells%4 == 0 {
		r.fc.send(exit, circuit.RelayData, m.streamID, []byte("echo"))
		digest := r.fc.digest(exit)
		f.sent, all.sent = append(f.sent, digest), append(all.sent, digest)
	}
}

func (r *echoRelay) sendMe(m relayMsg) {
	f, every := r.flow(m.streamID), 50
	if m.streamID == 0 {
		every = 100
	}
	f.sendMes++
	if n := f.sendMes * every; n > len(f.sent) || !bytes.Equal(m.data[3:], f.sent[n-1]) {
		r.t.Errorf("stream %d: SENDME %d is not for cell %d of %d", m.streamID, f.sendMes, n, len(f.sent))
	}
}

func (r *echoRelay) end(id uint16) {
	if f := r.flow(id); f.cells != uploadCells || f.sendMes != echoes/50 {
		r.t.Errorf("stream %d: %d cells and %d SENDMEs, want %d and %d", id, f.cells, f.sendMes, uploadCells, echoes/50)
	}
	r.open--
}

// Large and small writes on the streams of several circuits, the SENDMEs for what
// arrives meanwhile, and the end of one of the circuits must not get in each other's way.
// The digest of each cell covers all cells before it, so the relays notice any that are
// not sent in the order in which they were encrypted.
func TestConcurrentWritesStayInOrder(t *testing.T) {
	const circuits, streams = 3, 4
	n := newFakeNet(t)
	var clients, relays sync.WaitGroup
	for i := range circuits {
		c, fc := n.buildCircuit(t, exit+1)
		c.StartReadLoop()
		destroyed := i == circuits-1
		var open []*stream.Stream
		for range streams {
			open = append(open, begin(t, c))
		}
		relay := &echoRelay{t: t, fc: fc, flows: map[uint16]*echoFlow{}, open: streams}
		relays.Go(relay.run)
		var transfers sync.WaitGroup
		for j, s := range open {
			transfers.Go(func() {
				var pattern []byte
				for k := range uploadRounds * 26000 {
					pattern = append(pattern, byte(k%251))
				}
				for k := range uploadRounds * len(uploadSizes) {
					size := uploadSizes[k%len(uploadSizes)]
					if _, err := s.Write(pattern[:size]); err != nil {
						if !destroyed {
							t.Errorf("Write: %v", err)
						}
						return
					}
					pattern = pattern[size:]
					if destroyed && j == 0 && k == 9 {
						_ = c.Destroy()
					}
				}
			})
			transfers.Go(func() {
				got := make([]byte, 4*echoes)
				if _, err := io.ReadFull(s, got); !destroyed && (err != nil || !bytes.Equal(got, bytes.Repeat([]byte("echo"), echoes))) {
					t.Errorf("Read: %v, or the wrong data", err)
				}
			})
		}
		clients.Go(func() {
			transfers.Wait()
			for _, s := range open {
				_ = s.Close()
			}
		})
	}
	clients.Wait()
	relays.Wait()
}
