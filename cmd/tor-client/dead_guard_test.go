package main

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
)

// listen has serve handle each connection to a local port, which it returns, until
// serve returns or the test ends.
func listen(t *testing.T, serve func(conn net.Conn)) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				serve(conn)
			}()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

// deadGuard returns a guard that accepts connections, does not answer, and closes
// them after the given time. It is preferred to other guards. connections counts them.
func deadGuard(t *testing.T, cb *circuitBuilder, id byte, hold time.Duration, connections *atomic.Int32) directory.Relay {
	guard := cb.currentConsensus().Relays[0]
	guard.Identity, guard.Ed25519ID = [20]byte{77, id}, [32]byte{77, id}
	guard.Bandwidth = 1 << 40
	guard.ORPort = listen(t, func(net.Conn) {
		connections.Add(1)
		time.Sleep(hold)
	})
	return guard
}

// TestDeadGuardIsLeftForTheNext checks that a build goes on to the next guard after
// one that does not answer, however many attempts could have been made meanwhile.
func TestDeadGuardIsLeftForTheNext(t *testing.T) {
	for name, withTarget := range map[string]bool{"all relays chosen here": false, "last relay given": true} {
		t.Run(name, func(t *testing.T) {
			relay := newLoopbackRelay(t)
			cb := relay.circuitBuilder()
			cb.slowAttempt = 20 * time.Millisecond
			var target *descriptor.RelayInfo
			if withTarget {
				target = relayInfoFromConsensus(&cb.consensus.Relays[2])
			}
			var connections atomic.Int32
			dead := deadGuard(t, cb, 0, 20*cb.slowAttempt, &connections)
			cb.consensus.Relays = append(cb.consensus.Relays, dead)

			built, err := cb.BuildCircuit(target)
			if err != nil {
				t.Fatalf("BuildCircuit: %v", err)
			}
			defer func() { _ = built.LinkCloser.Close() }()
			built.Circuit.StartReadLoop()
			echo(t, built.Circuit)
			if n := connections.Load(); n != 1 {
				t.Errorf("connected to the dead guard %d times, want once", n)
			}
		})
	}
}

func TestBuildEndsIfNoGuardWorks(t *testing.T) {
	cb := newLoopbackRelay(t).circuitBuilder()
	cb.slowAttempt = 20 * time.Millisecond
	var connections atomic.Int32
	guards := make([]directory.Relay, 6)
	for i := range guards {
		guards[i] = deadGuard(t, cb, byte(i), 5*cb.slowAttempt, &connections)
	}
	cb.consensus.Relays = append(guards, cb.consensus.Relays[1:]...)

	if _, err := cb.BuildCircuit(nil); err == nil {
		t.Fatal("built a circuit without a guard")
	}
	if n := connections.Load(); n != buildFailures {
		t.Errorf("connected to %d guards, want %d", n, buildFailures)
	}
}

// TestLinkThatDiesIsOneFailure checks that a build goes on if the link to the guard
// dies while several of its circuits wait for an answer. On the next link, the first
// circuit gets no answer either.
func TestLinkThatDiesIsOneFailure(t *testing.T) {
	relay := newLoopbackRelay(t)
	cb := relay.circuitBuilder()
	cb.slowAttempt = 50 * time.Millisecond

	enough := make(chan struct{})
	var once sync.Once
	extends, silent := 0, uint32(0)
	relay.onCell = func(conn int32, c cell.Cell) bool {
		if c.Command() != cell.CmdRelayEarly {
			return false
		}
		if conn == 1 {
			if extends++; extends == buildFailures {
				close(enough)
			}
			return true
		}
		if silent == 0 {
			silent = c.CircID()
		}
		return c.CircID() == silent
	}
	guard := &cb.consensus.Relays[0]
	addr := relay.ln.Addr().String()
	guard.ORPort = listen(t, func(conn net.Conn) {
		up, err := net.Dial("tcp", addr)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = up.Close() }()
		ended := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, conn); ended <- struct{}{} }()
		go func() { _, _ = io.Copy(conn, up); ended <- struct{}{} }()
		first := false
		once.Do(func() { first = true })
		if first {
			<-enough // and then cut the connection
			return
		}
		<-ended
	})

	start := time.Now()
	echo(t, mustBuild(t, cb).Circuit)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the circuit took %v", d)
	}
}

func TestFailedExtendsAreLimited(t *testing.T) {
	relay := newLoopbackRelay(t)
	var created atomic.Int32
	relay.onCell = func(_ int32, c cell.Cell) bool {
		if c.Command() == cell.CmdCreate2 {
			created.Add(1)
		}
		return false
	}
	cb := relay.circuitBuilder()
	cb.consensus.Relays[2].NtorOnionKey = [32]byte{9} // not the key of the relay
	if _, err := cb.BuildCircuit(nil); err == nil {
		t.Fatal("built a circuit to a relay that does not have its key")
	}
	if n := created.Load(); n != buildFailures {
		t.Errorf("%d circuits, want %d", n, buildFailures)
	}
}

// TestFailuresOfGuardsLeaveAllCircuits checks that attempts for which no guard created
// a circuit are not counted as circuits.
func TestFailuresOfGuardsLeaveAllCircuits(t *testing.T) {
	a := circuitAttempts{next: true, left: buildFailures}
	for range buildFailures - 1 {
		if !a.start() || a.failed(attemptResult{err: errors.New("no answer"), began: time.Now()}) {
			t.Fatal("gave up too early")
		}
	}
	circuits := 0
	for a.start() {
		a.created()
		circuits++
		a.slow()
	}
	if circuits != buildFailures {
		t.Errorf("%d circuits, want %d", circuits, buildFailures)
	}
}

// TestOneAttemptAtATimeWaitsForItsGuard checks when an attempt is made next to others.
func TestOneAttemptAtATimeWaitsForItsGuard(t *testing.T) {
	a := circuitAttempts{next: true, left: buildAttempts}
	steps := []struct {
		name  string
		step  func()
		start bool // whether another attempt should be made then
	}{
		{"at the start", func() {}, true},
		{"the guard is slow", a.slow, false},
		{"the guard has created the circuit", a.created, false},
		{"the circuit is slow", a.slow, true},
		{"the first fails while the second waits", func() {
			a.failed(attemptResult{err: errors.New("no answer"), began: time.Now(), created: true})
		}, false},
		{"the second has its circuit", a.created, true},
	}
	for _, s := range steps {
		s.step()
		if got := a.start(); got != s.start {
			t.Errorf("%s: start() = %v, want %v", s.name, got, s.start)
		}
	}
}

// TestNoAttemptsAfterGivingUp checks that nothing follows an attempt that gets its
// circuit when the build has already had too many failures.
func TestNoAttemptsAfterGivingUp(t *testing.T) {
	a := circuitAttempts{next: true, left: buildAttempts}
	failure := func() attemptResult {
		return attemptResult{err: errors.New("no answer"), began: time.Now(), created: true}
	}
	for range buildFailures {
		if !a.start() {
			t.Fatal("gave up too early")
		}
		a.created()
		a.slow()
	}
	if !a.start() {
		t.Fatal("gave up too early")
	}
	for range buildFailures {
		if a.failed(failure()) {
			t.Fatal("gave up although an attempt is still running")
		}
	}
	a.created()
	a.slow()
	if a.start() {
		t.Error("made another attempt after giving up")
	}
	if !a.failed(failure()) {
		t.Error("does not give up after the last attempt")
	}
}
