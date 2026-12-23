package main

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/onion"
	"github.com/cvsouth/tor-go/stream"
)

func mustBuild(t *testing.T, cb *circuitBuilder) *onion.BuiltCircuit {
	t.Helper()
	built, err := cb.BuildCircuit(nil)
	if err != nil {
		t.Fatalf("BuildCircuit: %v", err)
	}
	built.Circuit.StartReadLoop()
	return built
}

// echo sends data on a new stream and checks that it comes back.
func echo(t *testing.T, c *circuit.Circuit) {
	t.Helper()
	s, err := stream.Begin(c, "example.com:80")
	if err != nil {
		t.Errorf("Begin: %v", err)
		return
	}
	sent := make([]byte, 2000)
	_, _ = rand.Read(sent)
	if _, err := s.Write(sent); err != nil {
		t.Errorf("Write: %v", err)
	}
	got := make([]byte, len(sent))
	if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, sent) {
		t.Errorf("echo failed: %v", err)
	}
}

func waitFor(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("timeout waiting for %s", what)
	}
}

func isDone(c *circuit.Circuit) bool {
	select {
	case <-c.Done():
		return true
	default:
		return false
	}
}

// TestCircuitsShareLink checks that circuits begun at the same time use one
// connection, and that closing one tells the relay and leaves the others alone.
func TestCircuitsShareLink(t *testing.T) {
	relay := newLoopbackRelay(t)
	destroyed := make(chan uint32, 100)
	relay.onCell = func(_ int32, c cell.Cell) bool {
		if c.Command() == cell.CmdDestroy {
			destroyed <- c.CircID()
		}
		return false
	}
	cb := relay.circuitBuilder()

	var circuits [8]*onion.BuiltCircuit
	var wg sync.WaitGroup
	for i := range circuits {
		wg.Go(func() {
			built, err := cb.BuildCircuit(nil)
			if err != nil {
				t.Errorf("BuildCircuit: %v", err)
				return
			}
			built.Circuit.StartReadLoop()
			circuits[i] = built
			echo(t, built.Circuit)
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}

	for i, built := range circuits {
		_ = built.LinkCloser.Close()
		_ = built.LinkCloser.Close() // Must not count again
		waitFor(t, "the closed circuit to end", built.Circuit.Done())
		select {
		case id := <-destroyed:
			if id != built.Circuit.ID {
				t.Errorf("relay was told that circuit %x ended, want %x", id, built.Circuit.ID)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("relay was not told that the circuit ended")
		}
		for _, other := range circuits[i+1:] {
			echo(t, other.Circuit)
		}
	}
	echo(t, mustBuild(t, cb).Circuit)
	if n := relay.conns.Load(); n != 1 {
		t.Errorf("client opened %d connections to its guard, want 1", n)
	}
}

// TestSharedLinkConcurrentUse is mostly for the race detector.
func TestSharedLinkConcurrentUse(t *testing.T) {
	relay := newLoopbackRelay(t)
	cb := relay.circuitBuilder()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 5 {
				built, err := cb.BuildCircuit(nil)
				if err != nil {
					t.Errorf("BuildCircuit: %v", err)
					return
				}
				built.Circuit.StartReadLoop()
				echo(t, built.Circuit)
				wg.Go(func() { _ = built.Circuit.Destroy() })
				_ = built.LinkCloser.Close()
			}
		})
	}
	wg.Wait()
	if n := relay.conns.Load(); n != 1 {
		t.Errorf("client opened %d connections to its guard, want 1", n)
	}
}

// TestCloseDoesNotWaitForGuard checks that a circuit can be closed while the guard
// does not read, and that the guard is told later.
func TestCloseDoesNotWaitForGuard(t *testing.T) {
	relay := newLoopbackRelay(t)
	var stalled atomic.Bool
	resume, destroyed := make(chan struct{}), make(chan struct{})
	var target atomic.Uint32
	relay.onCell = func(_ int32, c cell.Cell) bool {
		if !stalled.Load() {
			return false
		}
		<-resume
		if c.Command() == cell.CmdDestroy && c.CircID() == target.Load() {
			close(destroyed)
		}
		return true
	}
	cb := relay.circuitBuilder()
	uploader, idle := mustBuild(t, cb), mustBuild(t, cb)
	target.Store(idle.Circuit.ID)
	stalled.Store(true)

	// Fill all buffers on the way to the relay, until a write blocks.
	var sent atomic.Int64
	go func() {
		for uploader.Circuit.SendRelay(circuit.RelayData, 1, nil) == nil {
			sent.Add(1)
		}
	}()
	for last := int64(-1); sent.Load() != last; time.Sleep(300 * time.Millisecond) {
		last = sent.Load()
	}

	start := time.Now()
	_ = idle.LinkCloser.Close()
	if took := time.Since(start); took > time.Second {
		t.Errorf("Close took %v", took)
	}
	waitFor(t, "the circuit to end", idle.Circuit.Done())
	if isDone(uploader.Circuit) {
		t.Error("closing one circuit ended another one")
	}
	select {
	case <-destroyed:
		t.Fatal("the relay read DESTROY although it does not read")
	default:
	}
	_ = uploader.LinkCloser.Close()
	close(resume)
	waitFor(t, "DESTROY", destroyed)
}

// TestDeadLinkEndsItsCircuits checks that the client starts again with a new
// connection when the guard closes the old one, and does not avoid the guard.
func TestDeadLinkEndsItsCircuits(t *testing.T) {
	relay := newLoopbackRelay(t)
	var hangUp atomic.Bool
	relay.onCell = func(conn int32, _ cell.Cell) bool {
		if conn == 1 && hangUp.Load() {
			runtime.Goexit() // Closes the connection
		}
		return false
	}
	cb := relay.circuitBuilder()
	circuits := []*onion.BuiltCircuit{mustBuild(t, cb), mustBuild(t, cb), mustBuild(t, cb)}
	hangUp.Store(true)
	_ = circuits[0].Circuit.SendRelay(circuit.RelayData, 1, nil)
	for _, built := range circuits {
		waitFor(t, "a circuit on the dead link to end", built.Circuit.Done())
	}

	echo(t, mustBuild(t, cb).Circuit) // Fails with ErrNoGuard if the guard was blamed
	for _, built := range circuits {
		_ = built.LinkCloser.Close()
	}
	echo(t, mustBuild(t, cb).Circuit)
	if n := relay.conns.Load(); n != 2 {
		t.Errorf("client opened %d connections to its guard, want 2", n)
	}
}

// TestSilentLinkIsReplaced is about a connection that has died without the client
// noticing. The next circuits must get a new one soon, also when several are begun
// at the same time, and the guard is not to blame.
func TestSilentLinkIsReplaced(t *testing.T) {
	defer func(d time.Duration) { reusedLinkTimeout = d }(reusedLinkTimeout)
	reusedLinkTimeout = 300 * time.Millisecond

	relay := newLoopbackRelay(t)
	var dead atomic.Bool
	relay.onCell = func(conn int32, _ cell.Cell) bool { return conn == 1 && dead.Load() }
	cb := relay.circuitBuilder()
	old := mustBuild(t, cb)
	dead.Store(true)

	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			built, err := cb.BuildCircuit(nil)
			if err != nil {
				t.Errorf("BuildCircuit: %v", err)
				return
			}
			built.Circuit.StartReadLoop()
			echo(t, built.Circuit)
		})
	}
	wg.Wait()
	if n := relay.conns.Load(); n != 2 {
		t.Errorf("client opened %d connections to its guard, want 2", n)
	}
	if isDone(old.Circuit) {
		t.Error("the circuit on the old link was closed, but the link may only be slow")
	}
}

// TestFailedHandshakeIsShared checks that circuits begun at the same time do not
// each connect to a guard that does not work.
func TestFailedHandshakeIsShared(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var conns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			time.AfterFunc(300*time.Millisecond, func() { _ = conn.Close() })
		}
	}()
	guard := pathRelay(1, "127.0.0.1", directory.RelayFlags{Guard: true})
	guard.ORPort = uint16(ln.Addr().(*net.TCPAddr).Port)
	cb := &circuitBuilder{logger: testLogger(), consensus: &directory.Consensus{ValidUntil: time.Now().Add(time.Hour), Relays: []directory.Relay{
		guard,
		pathRelay(2, "10.2.0.1", directory.RelayFlags{}),
		pathRelay(3, "10.3.0.1", directory.RelayFlags{Exit: true}),
	}}}

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := cb.tryBuildCircuit(nil); err == nil {
				t.Error("built a circuit through a guard that hangs up")
			}
		})
	}
	wg.Wait()
	if n := conns.Load(); n != 1 {
		t.Errorf("client connected %d times, want 1", n)
	}
}

// TestNewGuardAddressGetsNewLink checks that no circuit is put on the link to the
// guard's old address once the consensus has another one.
func TestNewGuardAddressGetsNewLink(t *testing.T) {
	before, after := newLoopbackRelay(t), newLoopbackRelay(t)
	after.identity = before.identity
	cb := before.circuitBuilder()
	old := mustBuild(t, cb)

	next := after.circuitBuilder().consensus
	next.ValidAfter = time.Now()
	cb.setConsensus(next)
	echo(t, mustBuild(t, cb).Circuit)
	echo(t, mustBuild(t, cb).Circuit)
	if b, a := before.conns.Load(), after.conns.Load(); b != 1 || a != 1 {
		t.Errorf("client connected %d times to the old address and %d times to the new one, want 1 and 1", b, a)
	}
	echo(t, old.Circuit) // It is still fine
}

// TestRefusedCircuitKeepsLink checks that the client stays with a link on which the
// guard refuses one circuit but creates others at the same time.
func TestRefusedCircuitKeepsLink(t *testing.T) {
	defer func(d time.Duration) { reusedLinkTimeout = d }(reusedLinkTimeout)
	reusedLinkTimeout = time.Second

	relay := newLoopbackRelay(t)
	ignored := make(chan struct{})
	var ignoreNext atomic.Bool
	relay.onCell = func(_ int32, c cell.Cell) bool {
		if c.Command() == cell.CmdCreate2 && ignoreNext.CompareAndSwap(true, false) {
			close(ignored)
			return true
		}
		return false
	}
	cb := relay.circuitBuilder()
	mustBuild(t, cb)

	ignoreNext.Store(true)
	refused := make(chan error, 1)
	go func() {
		_, err := cb.tryBuildCircuit(nil)
		refused <- err
	}()
	waitFor(t, "CREATE2", ignored)
	mustBuild(t, cb)
	if err := <-refused; err == nil {
		t.Error("built the circuit that the guard ignored")
	}
	mustBuild(t, cb)
	if n := relay.conns.Load(); n != 1 {
		t.Errorf("client opened %d connections to its guard, want 1", n)
	}
}
