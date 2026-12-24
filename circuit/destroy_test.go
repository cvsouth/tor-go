package circuit

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/link"
)

func TestDestroyReleasesCircuitID(t *testing.T) {
	const circID = uint32(0x80000001)
	l := &link.Link{
		Writer: cell.NewWriter(io.Discard),
	}
	l.ClaimCircID(circID)

	circ := &Circuit{
		ID:               circID,
		Link:             l,
		streams:          make(map[uint16]*StreamReceiver),
		done:             make(chan struct{}),
		circWindow:       initCircWindow,
		circWindowSignal: make(chan struct{}, 1),
	}

	if err := circ.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}

	// CircID should have been released - re-claiming should succeed.
	if !l.ClaimCircID(circID) {
		t.Fatal("circuit ID was not released after Destroy")
	}
}

func TestDestroyIdempotent(t *testing.T) {
	const circID = uint32(0x80000001)
	l := &link.Link{
		Writer: cell.NewWriter(io.Discard),
	}
	l.ClaimCircID(circID)

	circ := &Circuit{
		ID:               circID,
		Link:             l,
		streams:          make(map[uint16]*StreamReceiver),
		done:             make(chan struct{}),
		circWindow:       initCircWindow,
		circWindowSignal: make(chan struct{}, 1),
	}

	err1 := circ.Destroy()
	if err1 != nil {
		t.Fatalf("first Destroy: %v", err1)
	}

	err2 := circ.Destroy()
	if err2 != nil {
		t.Fatalf("second Destroy should return nil, got: %v", err2)
	}
}

func TestDestroySignalsAllStreams(t *testing.T) {
	const circID = uint32(0x80000001)
	circ := &Circuit{
		ID:               circID,
		Link:             &link.Link{Writer: cell.NewWriter(io.Discard)},
		streams:          make(map[uint16]*StreamReceiver),
		done:             make(chan struct{}),
		circWindow:       initCircWindow,
		circWindowSignal: make(chan struct{}, 1),
	}

	sr1, err := circ.RegisterStream(1)
	if err != nil {
		t.Fatalf("RegisterStream(1): %v", err)
	}
	sr2, err := circ.RegisterStream(2)
	if err != nil {
		t.Fatalf("RegisterStream(2): %v", err)
	}
	sr3, err := circ.RegisterStream(3)
	if err != nil {
		t.Fatalf("RegisterStream(3): %v", err)
	}

	if err := circ.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}

	for i, sr := range []*StreamReceiver{sr1, sr2, sr3} {
		select {
		case <-sr.Done:
		case <-time.After(time.Second):
			t.Fatalf("stream %d Done channel not closed after Destroy", i+1)
		}
	}
}

func TestDestroyThenRegisterFails(t *testing.T) {
	const circID = uint32(0x80000001)
	circ := &Circuit{
		ID:               circID,
		Link:             &link.Link{Writer: cell.NewWriter(io.Discard)},
		streams:          make(map[uint16]*StreamReceiver),
		done:             make(chan struct{}),
		circWindow:       initCircWindow,
		circWindowSignal: make(chan struct{}, 1),
	}

	if err := circ.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}

	_, err := circ.RegisterStream(42)
	if err == nil {
		t.Fatal("expected error registering stream after Destroy")
	}
}

func TestDestroyStopsReadLoop(t *testing.T) {
	const circID = uint32(0x80000001)

	// Use a blocking cell reader that blocks until the circuit is destroyed.
	blockReader := &blockingCellReader{
		unblock: make(chan struct{}),
	}

	circ := &Circuit{
		ID:               circID,
		Link:             &link.Link{Writer: cell.NewWriter(io.Discard)},
		cellReader:       blockReader,
		streams:          make(map[uint16]*StreamReceiver),
		done:             make(chan struct{}),
		circWindow:       initCircWindow,
		circWindowSignal: make(chan struct{}, 1),
	}
	// Need at least one hop for the read loop's decrypt to work,
	// but the reader will return an error before decrypt is reached.

	circ.StartReadLoop()

	// Give the read loop time to start blocking on ReadCell.
	time.Sleep(10 * time.Millisecond)

	// Destroy unblocks the reader (simulating the relay closing the connection).
	close(blockReader.unblock)

	if err := circ.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}

	select {
	case <-circ.done:
	case <-time.After(2 * time.Second):
		t.Fatal("read loop did not exit after Destroy")
	}
}

func TestDestroyWithNilLink(t *testing.T) {
	circ := &Circuit{
		ID:               0x80000001,
		Link:             nil,
		streams:          make(map[uint16]*StreamReceiver),
		done:             make(chan struct{}),
		circWindow:       initCircWindow,
		circWindowSignal: make(chan struct{}, 1),
	}

	// Should not panic.
	err := circ.Destroy()
	if err != nil {
		t.Fatalf("Destroy with nil link should return nil, got: %v", err)
	}

	// done channel should be closed.
	select {
	case <-circ.done:
	default:
		t.Fatal("done channel not closed after Destroy with nil link")
	}
}

func TestDestroyConcurrent(t *testing.T) {
	const circID = uint32(0x80000001)
	l := &link.Link{
		Writer: cell.NewWriter(io.Discard),
	}
	l.ClaimCircID(circID)

	circ := &Circuit{
		ID:               circID,
		Link:             l,
		streams:          make(map[uint16]*StreamReceiver),
		done:             make(chan struct{}),
		circWindow:       initCircWindow,
		circWindowSignal: make(chan struct{}, 1),
	}

	// Register some streams.
	for i := uint16(1); i <= 5; i++ {
		if _, err := circ.RegisterStream(i); err != nil {
			t.Fatalf("RegisterStream(%d): %v", i, err)
		}
	}

	// Call Destroy concurrently from 10 goroutines - should not panic or race.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = circ.Destroy()
		}()
	}
	wg.Wait()

	select {
	case <-circ.done:
	default:
		t.Fatal("done channel not closed after concurrent Destroy calls")
	}
}

// stalledWriter blocks every write until unblock is closed, like a link whose relay
// has stopped reading.
type stalledWriter struct {
	writing chan struct{} // receives a value when a write starts
	unblock chan struct{}
}

func (w *stalledWriter) Write(p []byte) (int, error) {
	w.writing <- struct{}{}
	<-w.unblock
	return len(p), nil
}

func TestDestroyWithStalledLink(t *testing.T) {
	const circID = uint32(0x80000001)
	w := &stalledWriter{writing: make(chan struct{}, 4), unblock: make(chan struct{})}
	l := link.NewTestLink(nil, cell.NewWriter(w))
	recv, err := l.RegisterCircuit(circID)
	if err != nil {
		t.Fatalf("RegisterCircuit: %v", err)
	}
	circ := NewTestCircuit(circID, recv)
	circ.Link = l
	sr, err := circ.RegisterStream(1)
	if err != nil {
		t.Fatalf("RegisterStream: %v", err)
	}

	first := make(chan error, 1)
	go func() { first <- circ.Destroy() }()
	select {
	case <-w.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("Destroy did not send DESTROY")
	}

	// The write is stuck, but everyone already knows that the circuit is dead.
	for name, done := range map[string]<-chan struct{}{"circuit": circ.Done(), "stream": sr.Done, "link receiver": recv.Done} {
		select {
		case <-done:
		default:
			t.Errorf("%s not signaled while the DESTROY write is stuck", name)
		}
	}
	second := make(chan error, 1)
	go func() { second <- circ.Destroy() }()
	select {
	case err := <-second:
		if err != nil {
			t.Errorf("second Destroy: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("second Destroy waits for the stuck write")
	}

	select {
	case err := <-first:
		if err != nil {
			t.Errorf("Destroy: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Destroy waits for the stuck write")
	}
	close(w.unblock)
}

func TestReadCellBeforeReturnsQueuedCellsAfterClose(t *testing.T) {
	// select picks at random between a queued cell and a closed Done, so one try
	// proves little.
	for i := 0; i < 100; i++ {
		l := link.NewTestLink(nil, cell.NewWriter(io.Discard))
		recv, err := l.RegisterCircuit(0x80000001)
		if err != nil {
			t.Fatalf("RegisterCircuit: %v", err)
		}
		recv.Cells <- cell.NewFixedCell(0x80000001, cell.CmdRelay)
		recv.Cells <- cell.NewFixedCell(0x80000001, cell.CmdDestroy)
		l.UnregisterCircuit(0x80000001)

		deadline := time.Now().Add(5 * time.Second)
		for _, want := range []uint8{cell.CmdRelay, cell.CmdDestroy} {
			c, err := readCellBefore(recv, deadline)
			if err != nil {
				t.Fatalf("try %d: queued cell %d was lost: %v", i, want, err)
			}
			if c.Command() != want {
				t.Fatalf("try %d: got cell %d, want %d", i, c.Command(), want)
			}
		}
		if _, err := readCellBefore(recv, deadline); err == nil {
			t.Fatal("expected an error once the queue is empty")
		}
	}
}

// TestReadCellBeforeReturnsCellQueuedAtClose is about a cell that arrives, just before
// the link closes, while readCellBefore is already waiting. Both are then ready at
// once, but only if they come at the right moment, hence the many tries.
func TestReadCellBeforeReturnsCellQueuedAtClose(t *testing.T) {
	l := link.NewTestLink(nil, cell.NewWriter(io.Discard))
	want := cell.NewFixedCell(0x80000001, cell.CmdCreated2)
	for i := range 20000 {
		recv, err := l.RegisterCircuit(0x80000001)
		if err != nil {
			t.Fatalf("RegisterCircuit: %v", err)
		}
		var waiting atomic.Bool
		go func() {
			for !waiting.Load() {
			}
			recv.Cells <- want
			l.UnregisterCircuit(0x80000001)
		}()
		deadline := time.Now().Add(5 * time.Second)
		waiting.Store(true)
		if _, err := readCellBefore(recv, deadline); err != nil {
			t.Fatalf("try %d: queued cell was lost: %v", i, err)
		}
		<-recv.Done
	}
}

func TestReceiveCreated2ReturnsQueuedCellAfterClose(t *testing.T) {
	const circID = 0x80000001
	created := cell.NewFixedCell(circID, cell.CmdCreated2)
	binary.BigEndian.PutUint16(created.Payload(), 64)
	created.Payload()[2] = 0x42

	for i := 0; i < 100; i++ { // as above, one try proves little
		for _, queued := range []cell.Cell{created, cell.NewFixedCell(circID, cell.CmdDestroy)} {
			l := link.NewTestLink(nil, cell.NewWriter(io.Discard))
			recv, err := l.RegisterCircuit(circID)
			if err != nil {
				t.Fatalf("RegisterCircuit: %v", err)
			}
			recv.Cells <- queued
			l.UnregisterCircuit(circID)

			data, err := receiveCreated2(recv, CreateTimeout)
			if queued.Command() == cell.CmdCreated2 && (err != nil || data[0] != 0x42) {
				t.Fatalf("try %d: queued CREATED2 was lost: %v", i, err)
			}
			if queued.Command() == cell.CmdDestroy && (err == nil || !strings.Contains(err.Error(), "DESTROY")) {
				t.Fatalf("try %d: queued DESTROY was lost: %v", i, err)
			}
		}
	}
}

// blockingCellReader blocks on ReadCell until unblock is closed, then returns an error.
type blockingCellReader struct {
	unblock chan struct{}
}

func (b *blockingCellReader) ReadCell() (cell.Cell, error) {
	<-b.unblock
	return nil, errors.New("connection closed")
}

// writeFunc is a writer for a link. It is called with each cell.
type writeFunc func(cell.Cell)

func (f writeFunc) Write(p []byte) (int, error) {
	f(slices.Clone(cell.Cell(p)))
	return len(p), nil
}

// TestCircuitIDHeldWhileDestroyIsSent checks that the ID of a circuit is not used
// again before the relay has been told that the circuit is gone, whichever of the
// read loop and the owner sends that.
func TestCircuitIDHeldWhileDestroyIsSent(t *testing.T) {
	const circID = uint32(0x80000001)
	w := &stalledWriter{writing: make(chan struct{}, 1), unblock: make(chan struct{})}
	l := link.NewTestLink(nil, cell.NewWriter(w))
	l.ClaimCircID(circID)
	circ := NewTestCircuit(circID, nil)
	circ.Link = l

	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_ = circ.teardown(true) // As the read loop does after an error
	}()
	<-w.writing
	if err := circ.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if l.ClaimCircID(circID) {
		t.Fatal("circuit ID is free while DESTROY is still being sent")
	}
	close(w.unblock)
	<-sent
	if !l.ClaimCircID(circID) {
		t.Fatal("circuit ID was not released after DESTROY was sent")
	}

	circ = NewTestCircuit(circID, nil)
	circ.Link = l
	_ = circ.teardown(false) // As after a DESTROY from the relay
	_ = circ.Destroy()
	if !l.ClaimCircID(circID) {
		t.Fatal("circuit ID was not released although there was no DESTROY to send")
	}
}

// TestCreateFailureEndsCircuit checks what Create leaves behind on a link that
// other circuits use. A relay that still has the circuit must be told, or it would
// keep it for as long as the link is open.
func TestCreateFailureEndsCircuit(t *testing.T) {
	badReply := func(id uint32) cell.Cell {
		c := cell.NewFixedCell(id, cell.CmdCreated2)
		binary.BigEndian.PutUint16(c.Payload(), 64)
		return c
	}
	for _, tc := range []struct {
		name        string
		reply       func(id uint32) cell.Cell // nil for none
		wantDestroy bool
	}{
		{"no reply", nil, true},
		{"wrong handshake", badReply, true},
		{"DESTROY", func(id uint32) cell.Cell { return cell.NewFixedCell(id, cell.CmdDestroy) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pr, pw := io.Pipe()
				var sent []cell.Cell
				l := link.NewTestLink(cell.NewReader(bufio.NewReader(pr)), cell.NewWriter(writeFunc(func(c cell.Cell) {
					sent = append(sent, c)
					if c.Command() == cell.CmdCreate2 && tc.reply != nil {
						go func() { _, _ = pw.Write(tc.reply(c.CircID())) }()
					}
				})))
				l.StartReadLoop()

				start := time.Now()
				if _, err := CreateWithin(7*time.Second, l, &descriptor.RelayInfo{NtorOnionKey: [32]byte{9}}, nil); err == nil {
					t.Fatal("Create succeeded")
				}
				if took := time.Since(start); tc.reply == nil && took != 7*time.Second {
					t.Errorf("Create gave up after %v, want 7s", took)
				}
				synctest.Wait()

				var id uint32
				destroys := 0
				for _, c := range sent {
					if c.Command() == cell.CmdCreate2 {
						id = c.CircID()
					}
					if c.Command() == cell.CmdDestroy && c.CircID() == id {
						destroys++
					}
				}
				if want := map[bool]int{true: 1}[tc.wantDestroy]; destroys != want {
					t.Errorf("sent %d DESTROY cells, want %d", destroys, want)
				}
				if !l.ClaimCircID(id) {
					t.Error("circuit ID was not released")
				}
				_ = pw.Close()
			})
		})
	}
}
