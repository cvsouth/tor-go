package circuit

import (
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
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

	close(w.unblock)
	if err := <-first; err != nil {
		t.Errorf("Destroy: %v", err)
	}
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

			data, err := receiveCreated2(recv)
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
