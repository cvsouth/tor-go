package main

import (
	"bytes"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/onion"
	"github.com/cvsouth/tor-go/pathselect"
)

// silentRelay returns a relay that does not answer when the first circuit is extended.
// The builder gives that circuit up only after 30 seconds.
func silentRelay(t *testing.T) *loopbackRelay {
	relay := newLoopbackRelay(t)
	var mu sync.Mutex
	var first uint32
	relay.onCell = func(_ int32, c cell.Cell) bool {
		mu.Lock()
		defer mu.Unlock()
		if c.Command() == cell.CmdCreate2 && first == 0 {
			first = c.CircID()
		}
		return c.Command() == cell.CmdRelayEarly && c.CircID() == first
	}
	return relay
}

func TestUnansweredExtendDoesNotHoldUpBuild(t *testing.T) {
	cb := silentRelay(t).circuitBuilder()
	cb.slowAttempt = 200 * time.Millisecond
	start := time.Now()
	echo(t, mustBuild(t, cb).Circuit)
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("the circuit took %v", d)
	}
}

// TestUnansweredExtendHoldsNoStreamUp has eight applications with different
// credentials connect at once, while a relay does not answer.
func TestUnansweredExtendHoldsNoStreamUp(t *testing.T) {
	cb := silentRelay(t).circuitBuilder()
	cb.slowAttempt = 200 * time.Millisecond
	// Not closed: that would wait for the attempt that gets no answer.
	pool := circpool.NewPool(&poolBuilder{cb: cb}, circpool.PoolConfig{Size: 3})
	assigner := circpool.NewAssigner(pool)

	start := time.Now()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			circ, err := assigner.Assign(circpool.Request{Host: "a.example", Isolation: fmt.Sprint(i)})
			if err != nil {
				t.Errorf("stream %d: %v", i, err)
				return
			}
			echo(t, circ)
		})
	}
	wg.Wait()
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("the last stream had to wait %v", d)
	}
}

// TestSlowConnectionStillBuildsCircuits checks that an attempt which takes longer
// than most is not given up, and that those started next to it do not leave
// circuits behind.
func TestSlowConnectionStillBuildsCircuits(t *testing.T) {
	relay := newLoopbackRelay(t)
	created := make(chan uint32, 100)
	destroyed := make(chan uint32, 100)
	var first uint32
	others := 0
	var isBuilt atomic.Bool
	relay.onCell = func(_ int32, c cell.Cell) bool {
		switch c.Command() {
		case cell.CmdCreate2:
			created <- c.CircID()
			if first == 0 {
				first = c.CircID()
			} else {
				others++
			}
		case cell.CmdDestroy:
			destroyed <- c.CircID()
		}
		return false
	}
	// The first attempt takes until another one has begun. The others take longer.
	relay.hold = func(c cell.Cell) bool {
		if c.Command() != cell.CmdRelayEarly {
			return false
		}
		if c.CircID() == first {
			return others == 0
		}
		return !isBuilt.Load()
	}
	cb := relay.circuitBuilder()
	cb.slowAttempt = 50 * time.Millisecond
	built := mustBuild(t, cb)
	isBuilt.Store(true)
	if first := <-created; built.Circuit.ID != first {
		t.Errorf("got circuit %x, want the first one, %x", built.Circuit.ID, first)
	}
	echo(t, built.Circuit)

	// Those started meanwhile are closed.
	closed := make(map[uint32]bool)
	for len(created) > 0 || len(closed) == 0 {
		id := <-created
		for !closed[id] {
			select {
			case id := <-destroyed:
				closed[id] = true
			case <-time.After(10 * time.Second):
				t.Fatalf("circuit %x was left behind", id)
			}
		}
	}
	if closed[built.Circuit.ID] {
		t.Error("the circuit in use was closed")
	}
	echo(t, built.Circuit)
}

// failureLog receives a value for each log line about a failed attempt.
type failureLog chan struct{}

func (l failureLog) Write(line []byte) (int, error) {
	if bytes.Contains(line, []byte("attempt failed")) {
		l <- struct{}{}
	}
	return len(line), nil
}

// TestFailedAttemptsAreLimited checks that attempts which fail before a guard has
// created a circuit are not replaced for as long as another one goes on.
func TestFailedAttemptsAreLimited(t *testing.T) {
	relay := newLoopbackRelay(t)
	cb := relay.circuitBuilder()
	cb.slowAttempt = 200 * time.Millisecond
	failures := make(failureLog, 100)
	cb.logger = slog.New(slog.NewTextHandler(failures, &slog.HandlerOptions{Level: slog.LevelDebug})) // repeated ones are no warnings
	relay.onCell = func(_ int32, c cell.Cell) bool {
		if c.Command() != cell.CmdRelayEarly {
			return false
		}
		// This attempt gets no answer, and all others fail for want of exits.
		live := *cb.currentConsensus()
		live.Relays = live.Relays[:1]
		cb.setConsensus(&live)
		return true
	}
	go func() { _, _, _ = cb.buildOrdinaryCircuit(buildAttempts, anyExit) }()

	for range buildFailures {
		waitFor(t, "the attempts next to the slow one to fail", failures)
	}
	select {
	case <-failures:
		t.Errorf("more than %d failed attempts", buildFailures)
	case <-time.After(2 * cb.slowAttempt):
	}
}

// TestSlowAttemptsAreLimited checks how many attempts are made if none gets an
// answer. TestTargetDoesNotAnswer is about those that reach a given relay.
func TestSlowAttemptsAreLimited(t *testing.T) {
	relay := newLoopbackRelay(t)
	created := make(chan struct{}, 100)
	relay.onCell = func(_ int32, c cell.Cell) bool {
		if c.Command() == cell.CmdCreate2 {
			created <- struct{}{}
		}
		return c.Command() == cell.CmdRelayEarly
	}
	cb := relay.circuitBuilder()
	cb.slowAttempt = 100 * time.Millisecond
	for _, target := range []*descriptor.RelayInfo{nil, serviceRelay(cb, 200)} {
		go func() { _, _ = cb.BuildCircuit(target) }()

		for range buildAttempts {
			waitFor(t, "an attempt", created)
		}
		select {
		case <-created:
			t.Errorf("more than %d attempts", buildAttempts)
		case <-time.After(5 * cb.slowAttempt):
		}
	}
}

// TestCircuitHasPolicyOfItsExit checks that each attempt chooses an exit, and that the
// circuit comes with the policy of its own exit, whichever attempt was the first to
// succeed.
func TestCircuitHasPolicyOfItsExit(t *testing.T) {
	for _, tt := range []struct {
		name     string
		answered bool   // whether the first attempt is, and not the others
		allowed  uint16 // by the exit that the circuit should have
		refused  uint16
	}{
		{"first attempt succeeds", true, 22, 993},
		{"first attempt gets no answer", false, 993, 22},
	} {
		t.Run(tt.name, func(t *testing.T) {
			relay := newLoopbackRelay(t)
			cb := relay.circuitBuilder()
			cb.slowAttempt = 50 * time.Millisecond
			withPolicy := func(policy string) *directory.Consensus {
				c := *cb.currentConsensus()
				c.Relays = slices.Clone(c.Relays)
				c.Relays[2].ExitPolicy = policy
				return &c
			}
			first, later := withPolicy("accept 22,80,443"), withPolicy("accept 80,443,993")
			cb.setConsensus(first)
			var firstID uint32
			others := 0
			relay.onCell = func(_ int32, c cell.Cell) bool {
				switch {
				case c.Command() == cell.CmdRelayEarly:
					return (c.CircID() == firstID) != tt.answered
				case c.Command() != cell.CmdCreate2:
				case firstID == 0:
					firstID = c.CircID()
					cb.setConsensus(later) // The other attempts begin only after the answer
				default:
					others++
				}
				return false
			}
			// The first attempt goes on when another one has chosen its exit.
			relay.hold = func(c cell.Cell) bool {
				return c.Command() == cell.CmdRelayEarly && c.CircID() == firstID && others == 0
			}
			_, link, allows, err := (&poolBuilder{cb: cb}).BuildExit(0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = link.Close() }()
			if !allows(tt.allowed) || allows(tt.refused) {
				t.Error("the circuit has the policy of another exit")
			}
		})
	}
}

func anyExit(consensus *directory.Consensus, guard *directory.Relay) (*directory.Relay, error) {
	return pathselect.SelectExit(consensus, guard)
}

// tryBuildCircuit makes a single attempt to build a circuit to an exit.
func (cb *circuitBuilder) tryBuildCircuit() (*onion.BuiltCircuit, error) {
	c, err := cb.beginCircuit(cb.selectOrdinaryPath(anyExit))
	if err != nil {
		return nil, err
	}
	return cb.extendCircuit(c)
}
