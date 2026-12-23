package stream_test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/stream"
)

// All data in the chaos test is made of numbered records that name their stream, so
// that any lost, repeated or misdirected byte shows.
const recordLen = 8

// recordWriter makes the records of one direction of a stream.
type recordWriter struct {
	id  uint16
	seq uint32
}

func (w *recordWriter) next(n int, last bool) []byte {
	var b []byte
	for i := range n {
		b = binary.BigEndian.AppendUint16(b, w.id)
		b = append(b, 0xda, 0)
		if last && i == n-1 {
			b[len(b)-1] = 1
		}
		b = binary.BigEndian.AppendUint32(b, w.seq)
		w.seq++
	}
	return b
}

// recordReader checks the records of one direction of a stream.
type recordReader struct {
	id   uint16
	seq  uint32
	rest []byte
	last bool // the sender's last record has arrived
}

func (r *recordReader) add(b []byte) error {
	r.rest = append(r.rest, b...)
	for ; len(r.rest) >= recordLen; r.rest = r.rest[recordLen:] {
		id, seq := binary.BigEndian.Uint16(r.rest), binary.BigEndian.Uint32(r.rest[4:])
		if id != r.id || seq != r.seq || r.last {
			return fmt.Errorf("stream %d expected record %d, got %x", r.id, r.seq, r.rest[:recordLen])
		}
		r.last = r.rest[3] == 1
		r.seq++
	}
	return nil
}

// chaosStream is the relay's side of a stream.
type chaosStream struct {
	recordWriter
	in     recordReader
	cells  int  // DATA cells received
	window int  // DATA cells that the client still accepts
	done   bool // nothing more to send
	ended  bool // END sent
}

// chaosRelay is the last relay of a circuit. It holds the right keys and sends
// cells at random.
type chaosRelay struct {
	t       *testing.T
	fc      *fakeCirc
	c       *circuit.Circuit
	rng     *rand.Rand
	attack  int           // which way to break the protocol, or -1 to keep to it
	broken  chan struct{} // closed when it has done that
	streams map[uint16]*chaosStream
	ids     []uint16
	data    int // DATA cells received
}

func (r *chaosRelay) send(cmd uint8, streamID uint16, data []byte) {
	r.fc.send(exit, cmd, streamID, data)
}

func (r *chaosRelay) run(stop <-chan struct{}) {
	for {
		for wait := time.After(time.Duration(r.rng.IntN(400)) * time.Microsecond); wait != nil; {
			select {
			case m := <-r.fc.msgs:
				r.receive(m)
			case <-wait:
				wait = nil
			case <-stop:
				return
			}
		}
		if r.attack >= 0 && r.rng.IntN(50) == 0 {
			r.breakProtocol()
			close(r.broken)
			return
		}
		for range r.rng.IntN(12) {
			r.act()
		}
	}
}

// receive answers a message from the client.
func (r *chaosRelay) receive(m relayMsg) {
	s := r.streams[m.streamID]
	switch m.cmd {
	case circuit.RelayBegin:
		switch r.rng.IntN(20) {
		case 0:
			r.send(circuit.RelayEnd, m.streamID, []byte{byte(r.rng.IntN(20))})
		case 1: // no answer
		case 2:
			r.send(circuit.RelayData, m.streamID, []byte("not connected"))
		default:
			r.send(circuit.RelayConnected, m.streamID, make([]byte, r.rng.IntN(20)))
			r.streams[m.streamID] = &chaosStream{
				recordWriter: recordWriter{id: m.streamID},
				in:           recordReader{id: m.streamID},
				window:       500,
			}
			r.ids = append(r.ids, m.streamID)
		}
	case circuit.RelayData:
		if r.data++; r.data%100 == 0 {
			r.send(circuit.RelaySendMe, 0, nil)
		}
		if s == nil {
			r.t.Errorf("DATA on stream %d, which is not open", m.streamID)
			return
		}
		if err := s.in.add(m.data); err != nil {
			r.t.Errorf("upload: %v", err)
		}
		if s.cells++; s.cells%50 == 0 {
			r.send(circuit.RelaySendMe, m.streamID, nil)
		}
	case circuit.RelaySendMe:
		if s != nil {
			s.window += 50
		}
	}
}

// act does one thing that a relay may do, or that the client must ignore.
func (r *chaosRelay) act() {
	if len(r.ids) == 0 {
		return
	}
	s := r.streams[r.ids[r.rng.IntN(len(r.ids))]]
	if r.rng.IntN(100) < 86 {
		r.sendData(s)
	} else {
		r.sendJunk(s)
	}
}

// sendData sends the next records of a stream, or ends it.
func (r *chaosRelay) sendData(s *chaosStream) {
	if s.done || s.window == 0 {
		return
	}
	switch n := r.rng.IntN(100); {
	case n < 93:
		s.window--
		r.send(circuit.RelayData, s.id, s.next(r.rng.IntN(circuit.MaxRelayDataLen/recordLen+1), false))
	case n < 98:
		r.send(circuit.RelayData, s.id, s.next(1, true))
		r.send(circuit.RelayEnd, s.id, []byte{reasonDone})
		s.done, s.ended = true, true
	default:
		r.send(circuit.RelayEnd, s.id, []byte{reasonMisc}[:r.rng.IntN(2)])
		s.done, s.ended = true, true
	}
}

// sendJunk sends something that the client must ignore, or that only ends the stream.
func (r *chaosRelay) sendJunk(s *chaosStream) {
	junk := make([]byte, r.rng.IntN(circuit.MaxRelayDataLen+1))
	switch r.rng.IntN(6) {
	case 0:
		if s.ended {
			r.send(circuit.RelayData, s.id, []byte("data after END"))
		}
	case 1:
		if !s.done {
			r.send(uint8(100+r.rng.IntN(150)), s.id, junk) // no such command
			s.done = true
		}
	case 2:
		if r.streams[s.id+30000] == nil {
			r.send(circuit.RelayData, s.id+30000, []byte("no such stream"))
		}
	case 3:
		cmds := []uint8{circuit.RelayData, circuit.RelayEnd, circuit.RelayConnected, circuit.RelayExtended2, circuit.RelayRendezvous2, 200}
		r.send(cmds[r.rng.IntN(len(cmds))], 0, junk)
	case 4:
		_ = r.fc.net.send(cell.NewFixedCell(r.fc.id, cell.CmdPadding))
	case 5:
		_ = r.fc.net.send(cell.NewFixedCell(r.fc.id^uint32(1+r.rng.IntN(1000)), cell.CmdRelay)) // no such circuit
	}
}

const chaosAttacks = 7

// breakProtocol does one thing that must end the circuit.
func (r *chaosRelay) breakProtocol() {
	id := uint16(1 + r.rng.IntN(65535))
	if len(r.ids) > 0 {
		id = r.ids[r.rng.IntN(len(r.ids))]
	}
	switch r.attack {
	case 0:
		r.fc.send(r.rng.IntN(exit), circuit.RelayData, id, []byte("from another hop"))
	case 1:
		r.fc.send(r.rng.IntN(exit+1), circuit.RelayTruncated, 0, []byte{1})
	case 2:
		_ = r.fc.net.send(cell.NewFixedCell(r.fc.id, cell.CmdDestroy))
	case 3:
		_ = r.fc.net.send(r.fc.build(exit, cell.CmdRelayEarly, circuit.RelayData, id, nil))
	case 4:
		_ = r.fc.net.send(cell.NewFixedCell(r.fc.id, cell.CmdRelay)) // no hop recognizes it
	case 5:
		_ = r.fc.net.send(cell.NewVarCell(r.fc.id, cell.CmdCerts, make([]byte, r.rng.IntN(9000))))
	case 6: // acknowledges DATA that was not sent
		for range 1000 {
			r.send(circuit.RelaySendMe, 0, nil)
		}
	}
	select {
	case <-r.c.Done():
	case <-time.After(chaosTimeout):
		r.t.Errorf("circuit survived attack %d", r.attack)
	}
}

// chaosClient opens streams and uses them until the circuit is gone.
func chaosClient(t *testing.T, c *circuit.Circuit, rng *rand.Rand, opened *atomic.Int64) {
	for {
		select {
		case <-c.Done():
			return
		default:
		}
		s, err := stream.Begin(c, "example.com:80")
		if err != nil {
			continue
		}
		opened.Add(1)

		var closing atomic.Bool
		var wg sync.WaitGroup
		size := 1 + rng.IntN(3000)
		wg.Go(func() {
			out := recordWriter{id: s.ID}
			for range 40 {
				_, err := s.Write(out.next(size/recordLen+1, false))
				if err != nil {
					if !closing.Load() && !errors.Is(err, io.ErrClosedPipe) {
						t.Errorf("Write on an open stream: %v", err)
					}
					return
				}
			}
		})
		reads := rng.IntN(100)
		if rng.IntN(3) == 0 { // Close while Read and Write are running
			reads = -1
			delay := time.Duration(rng.IntN(4000)) * time.Microsecond
			wg.Go(func() {
				time.Sleep(delay)
				closing.Store(true)
				_ = s.Close()
			})
		}
		in := recordReader{id: s.ID}
		buf := make([]byte, 1+rng.IntN(1500))
		for i := 0; i != reads; i++ {
			n, err := s.Read(buf)
			if err := in.add(buf[:n]); err != nil {
				t.Errorf("download: %v", err)
			}
			if err != nil {
				if err == io.EOF && !in.last && !closing.Load() {
					t.Errorf("stream %d: EOF after %d records, but there were more", s.ID, in.seq)
				}
				break
			}
		}
		closing.Store(true)
		_ = s.Close()
		wg.Wait()
	}
}

const chaosTimeout = 30 * time.Second // far more than anything here takes

// TestStreamChaos lets relays that hold the right keys send random cells, while the
// client opens, reads, writes and closes streams on several circuits of one link.
// Nothing may panic, hang or leak, data must arrive in order on its own stream, and a
// circuit must end if its own relay breaks the protocol, but not otherwise.
func TestStreamChaos(t *testing.T) {
	stream.SetBeginTimeout(t, 100*time.Millisecond) // some BEGINs are not answered
	var opened atomic.Int64
	before := runtime.NumGoroutine()
	for seed := range uint64(2 * chaosAttacks) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { chaosRound(t, seed, &opened) })
	}
	if opened.Load() == 0 {
		t.Error("no stream was opened")
	}
	for start := time.Now(); runtime.NumGoroutine() > before; time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > chaosTimeout {
			t.Fatalf("%d goroutines left, started with %d\n%s", runtime.NumGoroutine(), before, stacks())
		}
	}
	t.Logf("%d streams", opened.Load())
}

func chaosRound(t *testing.T, seed uint64, opened *atomic.Int64) {
	rng := rand.New(rand.NewPCG(seed, 0))
	split := func() *rand.Rand { return rand.New(rand.NewPCG(rng.Uint64(), 0)) }
	n := newFakeNet(t)
	stop := make(chan struct{})
	var clients, relays sync.WaitGroup
	var all []*chaosRelay
	for i := range 1 + rng.IntN(3) {
		c, fc := n.buildCircuit(t, exit+1)
		fc.silent.Store(true) // chaosRelay answers BEGIN itself
		c.StartReadLoop()
		r := &chaosRelay{t: t, fc: fc, c: c, rng: split(), attack: -1, broken: make(chan struct{}), streams: map[uint16]*chaosStream{}}
		if i == 0 {
			r.attack = int(seed) % chaosAttacks
		}
		all = append(all, r)
		relays.Go(func() { r.run(stop) })
		for range 1 + rng.IntN(6) {
			clientRNG := split()
			clients.Go(func() { chaosClient(t, c, clientRNG, opened) })
		}
	}

	time.Sleep(time.Duration(20+rng.IntN(150)) * time.Millisecond)
	<-all[0].broken
	for _, r := range all[1:] {
		select {
		case <-r.c.Done():
			t.Error("a circuit ended although its relay kept to the protocol")
		default:
		}
	}
	if rng.IntN(3) == 0 { // the link breaks
		_ = n.toClient.Close()
	}
	for _, r := range all {
		relays.Go(func() { _ = r.c.Destroy() }) // twice at once
		_ = r.c.Destroy()
	}

	done := make(chan struct{})
	go func() { clients.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(chaosTimeout):
		t.Fatalf("calls are still blocked although their circuits are gone\n%s", stacks())
	}
	for _, r := range all {
		if ids := r.c.StreamIDs(); len(ids) != 0 {
			t.Errorf("streams still registered: %v", ids)
		}
	}
	close(stop)
	_ = n.toClient.Close()
	relays.Wait()
}

func stacks() string {
	b := make([]byte, 1<<20)
	return string(b[:runtime.Stack(b, true)])
}
