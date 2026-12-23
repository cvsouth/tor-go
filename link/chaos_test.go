package link

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

const chaosTimeout = 30 * time.Second // far more than anything here takes

// listen runs serve for each connection to the returned loopback address. The
// connection closes when serve returns.
func (r *fakeRelay) listen(t *testing.T, serve func(*tls.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(2 * chaosTimeout))
				serve(tls.Server(conn, r.tls))
			})
		}
	})
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	return ln.Addr().String()
}

// waitGoroutines fails the test unless the number of goroutines falls to want. An
// unclosed connection counts too, because it keeps the relay's side running.
func waitGoroutines(t *testing.T, want int) {
	t.Helper()
	for start := time.Now(); runtime.NumGoroutine() > want; time.Sleep(time.Millisecond) {
		if time.Since(start) > chaosTimeout {
			t.Fatalf("%d goroutines left, want %d\n%s", runtime.NumGoroutine(), want, stacks())
		}
	}
}

func stacks() string {
	b := make([]byte, 1<<20)
	return string(b[:runtime.Stack(b, true)])
}

// mutate returns cells with one random change.
func mutate(rng *rand.Rand, cells []cell.Cell) []cell.Cell {
	cells = slices.Clone(cells)
	i, j := rng.IntN(len(cells)), rng.IntN(len(cells))
	c := bytes.Clone(cells[i])
	switch rng.IntN(7) {
	case 0:
		return slices.Delete(cells, i, i+1)
	case 1:
		cells[i], cells[j] = cells[j], cells[i]
	case 2:
		cells[i] = c[:rng.IntN(len(c)+1)]
	case 3:
		for range 1 + rng.IntN(4) {
			c[rng.IntN(len(c))] = byte(rng.IntN(256))
		}
		cells[i] = c
	case 4:
		cells[i] = cell.NewFixedCell(rng.Uint32(), uint8(rng.IntN(7)))
	case 5:
		for range rng.IntN(150) {
			cells = slices.Insert(cells, i, cell.NewVarCell(0, cell.CmdVPadding, make([]byte, rng.IntN(9000))))
		}
	case 6: // the start of a variable-length cell
		cells[i] = binary.BigEndian.AppendUint16([]byte{0, 0, 0, 0, byte(128 + rng.IntN(128))}, uint16(rng.IntN(65536)))
	}
	return cells
}

// TestHandshakeChaos does handshakes with a relay that sends the right cells with
// random changes. Each must end soon after the relay has sent its last cell, must
// leave nothing open if it fails, and must succeed if nothing was changed.
func TestHandshakeChaos(t *testing.T) {
	relay := newFakeRelay(t)
	scripts := make(chan []cell.Cell, 1)
	addr := relay.listen(t, func(conn *tls.Conn) {
		for _, c := range <-scripts {
			if _, err := conn.Write(c); err != nil {
				return
			}
		}
		_ = conn.CloseWrite()
		_, _ = io.Copy(io.Discard, conn) // until the client closes
	})
	before := runtime.NumGoroutine()

	rng := rand.New(rand.NewPCG(1, 0))
	for i := range 150 {
		script := relay.cells
		for range i % 3 {
			if len(script) > 0 {
				script = mutate(rng, script)
			}
		}
		scripts <- script
		start := time.Now()
		l, err := HandshakeWithPinning(addr, relay.identity, newTestLogger())
		if d := time.Since(start); d > chaosTimeout/2 {
			t.Fatalf("handshake %d took %v", i, d)
		}
		if err == nil {
			_ = l.Close()
		} else if i%3 == 0 {
			t.Fatalf("handshake %d, with nothing changed: %v", i, err)
		}
		waitGoroutines(t, before) // now, because the garbage collector closes what is left open
	}
}

// chaosCircuits is how many circuit IDs TestLinkChaos uses, so few that they are
// used again and again.
const chaosCircuits = 12

func randomCircID(rng *rand.Rand) uint32 { return 0x80000000 | uint32(rng.IntN(chaosCircuits)) }

// serveChaos does the handshake, sends random cells and closes the connection. Relay
// cells have their circuit ID and a rising number in them.
func (r *fakeRelay) serveChaos(conn *tls.Conn, rng *rand.Rand) {
	cr := cell.NewReader(bufio.NewReader(conn))
	if _, err := cr.ReadVersionsCell(); err != nil {
		return
	}
	for _, c := range r.cells {
		_, _ = conn.Write(c)
	}
	read := make(chan struct{})
	go func() { // take the client's cells
		defer close(read)
		for _, err := cr.ReadCell(); err == nil; _, err = cr.ReadCell() {
		}
	}()
	defer func() { _ = conn.NetConn().Close(); <-read }()

	for seq := range uint64(rng.IntN(4000)) {
		c := cell.NewFixedCell(randomCircID(rng), cell.CmdRelay)
		binary.BigEndian.PutUint32(c.Payload(), c.CircID())
		binary.BigEndian.PutUint64(c.Payload()[4:], seq+1)
		switch n := rng.IntN(1000); {
		case n == 0: // too long
			c = cell.NewVarCell(randomCircID(rng), cell.CmdCerts, make([]byte, cell.MaxVarPayloadLen+1))
		case n == 1: // cut off
			_, _ = conn.Write(c[:rng.IntN(len(c))])
			return
		case n < 10: // no such circuit
			c = cell.NewFixedCell(rng.Uint32()&^0x80000000, uint8(8+rng.IntN(100)))
		case n < 20:
			c = cell.NewVarCell(randomCircID(rng), uint8(128+rng.IntN(128)), make([]byte, rng.IntN(cell.MaxVarPayloadLen+1)))
		}
		if _, err := conn.Write(c); err != nil {
			return
		}
	}
}

// TestLinkChaos has circuits come and go while the relay sends random cells for
// them. Each circuit must get its own cells only, in order.
func TestLinkChaos(t *testing.T) {
	relay := newFakeRelay(t)
	var conns atomic.Uint64
	addr := relay.listen(t, func(conn *tls.Conn) {
		relay.serveChaos(conn, rand.New(rand.NewPCG(conns.Add(1), 0)))
	})
	before := runtime.NumGoroutine()

	var delivered atomic.Int64
	for round := range 25 {
		l, err := HandshakeWithPinning(addr, relay.identity, newTestLogger())
		if err != nil {
			t.Fatal(err)
		}
		l.StartReadLoop()
		var wg sync.WaitGroup
		for worker := range 8 {
			wg.Go(func() {
				rng := rand.New(rand.NewPCG(uint64(round), uint64(worker)))
				for useCircuit(t, l, randomCircID(rng), rng, &delivered) {
				}
			})
		}
		if round%3 == 0 { // otherwise the relay closes the connection
			time.Sleep(time.Duration(round%5) * time.Millisecond)
			_ = l.Close()
		}
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(chaosTimeout):
			t.Fatalf("round %d is stuck\n%s", round, stacks())
		}
		_ = l.Close()
		waitGoroutines(t, before)
	}
	if delivered.Load() == 0 {
		t.Error("no cell was delivered")
	}
}

// useCircuit registers a circuit, if its ID is free, and reads some cells from it.
// It returns false once the link is dead.
func useCircuit(t *testing.T, l *Link, id uint32, rng *rand.Rand, delivered *atomic.Int64) bool {
	if !l.ClaimCircID(id) {
		select {
		case <-l.LinkDone():
			return false
		case <-time.After(50 * time.Microsecond):
			return true
		}
	}
	defer l.ReleaseCircID(id)
	cr, err := l.RegisterCircuit(id)
	if err != nil {
		return false
	}
	defer l.UnregisterCircuit(id)

	var last uint64
	for range rng.IntN(60) {
		c, err := cr.ReadCell()
		if err != nil {
			break
		}
		delivered.Add(1)
		if c.CircID() != id {
			t.Errorf("circuit 0x%08x got a cell of circuit 0x%08x", id, c.CircID())
		}
		if c.Command() != cell.CmdRelay {
			continue
		}
		seq := binary.BigEndian.Uint64(c.Payload()[4:])
		if owner := binary.BigEndian.Uint32(c.Payload()); owner != id || seq <= last {
			t.Errorf("circuit 0x%08x got cell %d of circuit 0x%08x after cell %d", id, seq, owner, last)
		}
		last = seq
	}
	return true
}
