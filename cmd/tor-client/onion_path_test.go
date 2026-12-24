package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/onion"
)

// pathLog records which relays circuits are extended to.
type pathLog struct {
	guard *loopbackRelay
	mu    sync.Mutex
	paths map[uint32][][20]byte // By circuit ID, without the guard
	// answer, if set, returns whether a circuit can be extended along the path.
	answer func(path [][20]byte) extendAnswer
}

func (l *pathLog) onExtend(circID uint32, relay [20]byte) extendAnswer {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.paths[circID] = append(l.paths[circID], relay)
	if l.answer == nil {
		return extendWorks
	}
	return l.answer(l.paths[circID])
}

// take returns the paths of all circuits since the last call.
func (l *pathLog) take() (paths [][][20]byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, path := range l.paths {
		paths = append(paths, path)
		delete(l.paths, id)
	}
	return paths
}

// onionNet returns a circuit builder in a network with 40 relays besides its guard,
// and a log of the paths that it uses. Half of the 40 are guards, which are not used
// as middle relays.
func onionNet(t *testing.T) (*circuitBuilder, *pathLog) {
	relay := newLoopbackRelay(t)
	log := &pathLog{guard: relay, paths: make(map[uint32][][20]byte)}
	relay.onExtend = log.onExtend
	cb := relay.circuitBuilder()
	consensus := *cb.consensus
	guard := consensus.Relays[0]
	consensus.Relays = []directory.Relay{guard}
	for i := range byte(40) {
		r := guard
		r.Flags.Guard = i%2 == 0 // Clients that change their guard are caught by the tests
		r.Identity, r.Ed25519ID, r.Address = [20]byte{i + 1}, [32]byte{i + 1}, "10.0.0.1"
		consensus.Relays = append(consensus.Relays, r)
	}
	consensus.Relays[0].Bandwidth = 1 << 40 // So that it is the client's guard
	consensus.BandwidthWeights = map[string]int64{"Wmd": 0, "Wmg": 0, "Wme": 10000, "Wmm": 10000}
	cb.consensus = &consensus
	return cb, log
}

// serviceRelay returns a relay as an onion service describes it.
func serviceRelay(cb *circuitBuilder, id byte) *descriptor.RelayInfo {
	return &descriptor.RelayInfo{NodeID: [20]byte{id}, Address: "10.99.0.1", ORPort: 9001, NtorOnionKey: cb.consensus.Relays[0].NtorOnionKey}
}

// TestOnionCircuitPaths checks the lengths of circuits, and that a target does not
// change which relays the client uses, even if it is the guard or a relative of it.
func TestOnionCircuitPaths(t *testing.T) {
	cb, log := onionNet(t)
	guard := &cb.consensus.Relays[0]
	guard.FamilyIDs = []string{"ed25519:x"}
	cb.consensus.Relays[1].FamilyIDs = guard.FamilyIDs
	big := &cb.consensus.Relays[2] // One that the client uses for nearly all circuits
	big.Bandwidth = 1 << 40
	neighbour := serviceRelay(cb, 200)
	neighbour.Address = "127.0.9.9" // In the network of the guard

	second := make(map[[20]byte]bool)
	for name, target := range map[string]*descriptor.RelayInfo{
		"rendezvous point":              nil,
		"relay not in the consensus":    serviceRelay(cb, 201),
		"the guard":                     relayInfoFromConsensus(guard),
		"in the family of the guard":    relayInfoFromConsensus(&cb.consensus.Relays[1]),
		"in the network of the guard":   neighbour,
		"another relay that is a guard": relayInfoFromConsensus(&cb.consensus.Relays[3]),
		"used before the target":        relayInfoFromConsensus(big),
	} {
		for range 10 {
			built, err := cb.BuildCircuit(target)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			_ = built.LinkCloser.Close()
			paths := log.take()
			if len(paths) != 1 {
				t.Fatalf("%s: client extended %d circuits, want 1", name, len(paths))
			}
			path, want := paths[0], 2
			if target != nil {
				want = 3
			}
			if len(path) != want || len(built.Circuit.Hops) != 1+want {
				t.Fatalf("%s: circuit was extended %d times and has %d hops, want %d and %d", name, len(path), len(built.Circuit.Hops), want, 1+want)
			}
			if last := path[len(path)-1]; built.LastHop.NodeID != last || target != nil && last != target.NodeID {
				t.Errorf("%s: circuit ends at %x, and LastHop is %x", name, last[:2], built.LastHop.NodeID[:2])
			}
			second[path[0]] = true

			// Relays do not extend circuits to themselves or to the relay before them.
			path = append([][20]byte{guard.Identity}, path...)
			for i, id := range path {
				if slices.Contains(path[max(i-2, 0):i], id) {
					t.Errorf("%s: path %x cannot be built", name, path)
				}
			}
		}
	}
	if len(second) > 4 {
		t.Errorf("%d relays were next to the guard, want at most 4", len(second))
	}
}

// TestTargetRefuses is about an onion service that has relays which refuse to be the
// introduction point. That must not make the client use other relays next to its
// guard, or another guard.
func TestTargetRefuses(t *testing.T) {
	cb, log := onionNet(t)
	target := serviceRelay(cb, 200)
	log.answer = func(path [][20]byte) extendAnswer {
		if path[len(path)-1] == target.NodeID {
			return extendRefused
		}
		return extendWorks
	}

	second, third := make(map[[20]byte]bool), make(map[[20]byte]bool)
	for range 50 {
		if _, err := cb.BuildCircuit(target); err == nil {
			t.Fatal("built a circuit to a relay that refuses")
		}
		paths := log.take()
		if len(paths) != targetAttempts {
			t.Fatalf("client made %d attempts, want %d", len(paths), targetAttempts)
		}
		for _, path := range paths {
			if len(path) != 3 {
				t.Fatalf("circuit was extended %d times, want 3", len(path))
			}
			second[path[0]], third[path[1]] = true, true
		}
	}
	if len(second) != 4 {
		t.Errorf("%d relays were next to the guard, want 4", len(second))
	}
	if len(third) < 15 {
		t.Errorf("only %d relays were next to the target, want nearly all 20", len(third))
	}
}

// TestTargetDoesNotAnswer checks that the client soon tries once more, over another
// path, if it gets no answer from a relay: often, the relay before it is at fault.
func TestTargetDoesNotAnswer(t *testing.T) {
	for _, answersSecond := range []bool{true, false} {
		cb, log := onionNet(t)
		cb.slowAttempt = 200 * time.Millisecond
		target := serviceRelay(cb, 200)
		reached := make(chan struct{}, 100)
		attempts := 0
		log.answer = func(path [][20]byte) extendAnswer {
			if path[len(path)-1] != target.NodeID {
				return extendWorks
			}
			reached <- struct{}{}
			if attempts++; answersSecond && attempts == 2 {
				return extendWorks
			}
			return extendIgnored
		}

		built := make(chan struct{})
		go func() { // If there is no answer at all, this takes too long to wait for
			if _, err := cb.BuildCircuit(target); err == nil {
				close(built)
			}
		}()
		for range targetAttempts {
			waitFor(t, "an attempt to reach the target", reached)
		}
		if answersSecond {
			waitFor(t, "the circuit", built)
		}
		select {
		case <-reached:
			t.Errorf("target answers the second attempt: %v; more than %d attempts reached it", answersSecond, targetAttempts)
		case <-time.After(5 * cb.slowAttempt):
		}
	}
}

// TestTargetAttemptsInAnyOrder checks that the limit on attempts to reach a target holds
// in whatever order those that run at the same time are slow, get there and fail.
func TestTargetAttemptsInAnyOrder(t *testing.T) {
	most := 0
	var walk func(a circuitAttempts, reached, steps int)
	walk = func(a circuitAttempts, reached, steps int) {
		most = max(most, reached)
		if steps == 0 {
			return
		}
		a.start()
		step := func(event func(a *circuitAttempts), reached int) {
			next := a
			event(&next)
			walk(next, reached, steps-1)
		}
		failure := attemptResult{err: errors.New("no answer"), began: time.Now()}
		step((*circuitAttempts).slow, reached)
		if a.waiting {
			step((*circuitAttempts).created, reached+1)
			step(func(a *circuitAttempts) { a.failed(failure) }, reached)
		}
		if a.running > 1 || a.running == 1 && !a.waiting {
			failure.created = true
			step(func(a *circuitAttempts) { a.failed(failure) }, reached)
		}
	}
	first := toTarget
	first.next = true
	walk(first, 0, 9)
	if most != targetAttempts {
		t.Errorf("up to %d attempts reach the target, want %d", most, targetAttempts)
	}
}

// TestSecondRelayDoesNotAnswer is about a second-layer relay that the guard cannot
// connect to. It must not slow down every fourth circuit until it is replaced.
func TestSecondRelayDoesNotAnswer(t *testing.T) {
	cb, log := onionNet(t)
	// The client avoids all relays that take longer than this. The others must not,
	// even on a busy machine.
	cb.slowAttempt = 2 * time.Second
	var bad [20]byte // the first that the client uses
	log.answer = func(path [][20]byte) extendAnswer {
		if bad == [20]byte{} {
			bad = path[0]
		}
		if len(path) == 1 && path[0] == bad {
			return extendIgnored
		}
		return extendWorks
	}
	for range 40 {
		mustBuild(t, cb)
	}
	met := 0
	for _, path := range log.take() {
		if path[0] == bad {
			met++
		}
	}
	// Until the client knows, the attempt after a slow one can meet the relay too.
	if met > 2 {
		t.Errorf("%d of 40 circuits met the relay that does not answer, want 1 or 2", met)
	}
}

// TestBuildToTargetEndsWithoutFirstPart checks that the client does not start over if
// all attempts have failed before the target.
func TestBuildToTargetEndsWithoutFirstPart(t *testing.T) {
	cb, log := onionNet(t)
	log.answer = func([][20]byte) extendAnswer { return extendRefused }
	if _, err := cb.BuildCircuit(serviceRelay(cb, 200)); err == nil {
		t.Fatal("built a circuit although all relays refuse")
	}
	if n := len(log.take()); n != buildFailures {
		t.Errorf("client made %d attempts, want %d", n, buildFailures)
	}
}

// TestTargetIsSparedOtherFailures checks that attempts which fail before the target
// are not visible to it.
func TestTargetIsSparedOtherFailures(t *testing.T) {
	cb, log := onionNet(t)
	target := serviceRelay(cb, 200)
	refusals := 0
	log.answer = func(path [][20]byte) extendAnswer {
		if refusals < buildFailures-1 && len(path) == 2 {
			refusals++
			return extendRefused
		}
		return extendWorks
	}
	built, err := cb.BuildCircuit(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := built.Circuit.SendRelay(circuit.RelayEstablishRendezvous, 0, make([]byte, 20)); err != nil {
		t.Fatal(err)
	}
	if _, cmd, _, _, err := built.Circuit.ReceiveRelaySetup(10 * time.Second); err != nil || cmd != circuit.RelayRendezvousEstablished {
		t.Errorf("the target does not get messages on the circuit: command %d, %v", cmd, err)
	}
	paths := log.take()
	reached := slices.DeleteFunc(slices.Clone(paths), func(path [][20]byte) bool { return !slices.Contains(path, target.NodeID) })
	if len(paths) != buildFailures || len(reached) != 1 {
		t.Errorf("%d attempts, of which %d reached the target; want %d and 1", len(paths), len(reached), buildFailures)
	}
}

// TestExtendOnionCircuit checks that a circuit which was built before its target was known
// becomes the one that BuildCircuit would have built.
func TestExtendOnionCircuit(t *testing.T) {
	cb, log := onionNet(t)
	target := serviceRelay(cb, 200)
	ready, err := cb.BuildCircuit(nil)
	if err != nil {
		t.Fatal(err)
	}
	id := ready.Circuit.ID
	built, err := cb.ExtendCircuit(ready, target)
	if err != nil {
		t.Fatal(err)
	}
	paths := log.take()
	if len(paths) != 1 || built.Circuit.ID != id || len(built.Circuit.Hops) != 4 || built.LastHop != target {
		t.Errorf("%d circuits; the last has %d hops and ends at %x", len(paths), len(built.Circuit.Hops), built.LastHop.NodeID[:2])
	}
	if len(paths[0]) != 3 || !slices.Equal(built.Path, paths[0]) {
		t.Errorf("the path after the guard is %x, and Path has %x", paths[0], built.Path)
	}
}

// TestExtendOnionCircuitFails checks that there is one more attempt over another path, and
// no more than that, if a circuit cannot be extended to its target.
func TestExtendOnionCircuitFails(t *testing.T) {
	for _, answersSecond := range []bool{true, false} {
		cb, log := onionNet(t)
		target := serviceRelay(cb, 200)
		attempts := 0
		log.answer = func(path [][20]byte) extendAnswer {
			if path[len(path)-1] != target.NodeID {
				return extendWorks
			}
			if attempts++; answersSecond && attempts == 2 {
				return extendWorks
			}
			return extendRefused
		}
		ready, err := cb.BuildCircuit(nil)
		if err != nil {
			t.Fatal(err)
		}
		id := ready.Circuit.ID
		built, err := cb.ExtendCircuit(ready, target)
		if (err == nil) != answersSecond || errors.Is(err, onion.ErrNoEntry) {
			t.Errorf("target answers the second attempt: %v; got error %v", answersSecond, err)
		}
		if err == nil && (built.Circuit.ID == id || len(built.Circuit.Hops) != 4) {
			t.Errorf("got circuit %x with %d hops, and the one that failed is %x", built.Circuit.ID, len(built.Circuit.Hops), id)
		}
		if paths := log.take(); len(paths) != targetAttempts || attempts != targetAttempts {
			t.Errorf("%d circuits and %d attempts to reach the target, want %d of each", len(paths), attempts, targetAttempts)
		}
	}
}

// TestExtendOnionCircuitWithoutNetwork checks that a circuit which was lost in an outage is
// not held against its target, and that one which cannot be used is closed.
func TestExtendOnionCircuitWithoutNetwork(t *testing.T) {
	for _, offline := range []bool{true, false} {
		t.Run(fmt.Sprintf("offline: %v", offline), func(t *testing.T) {
			relay := newLoopbackRelay(t)
			cb := relay.circuitBuilder()
			var conn net.Conn
			cb.links.Dial = func(addr string) (_ net.Conn, err error) {
				conn, err = net.Dial("tcp", addr)
				return conn, err
			}
			ready, err := cb.BuildCircuit(nil)
			if err != nil {
				t.Fatal(err)
			}
			closer := &closeNotifier{ready.LinkCloser, make(chan struct{}, 10)}
			ready.LinkCloser = closer
			if offline {
				_ = relay.ln.Close()
				_ = conn.Close()
			} else {
				old := *cb.currentConsensus()
				old.ValidUntil = time.Now().Add(-25 * time.Hour)
				cb.setConsensus(&old)
			}
			if _, err := cb.ExtendCircuit(ready, serviceRelay(cb, 200)); !errors.Is(err, onion.ErrNoEntry) {
				t.Errorf("got error %v, want ErrNoEntry", err)
			}
			waitFor(t, "the circuit to be closed", closer.closed)
		})
	}
}

// TestOnionCircuitNoLongerNeeded checks that no more attempts to build a circuit begin if
// nobody needs it, whether the first one fails or gets no answer.
func TestOnionCircuitNoLongerNeeded(t *testing.T) {
	for _, answer := range []extendAnswer{extendRefused, extendIgnored} {
		for hops, before := range map[int]string{1: "the rendezvous point", 2: "the middle relay", 3: "the target"} {
			cb, log := onionNet(t)
			cb.slowAttempt = 100 * time.Millisecond
			var target *descriptor.RelayInfo
			if hops > 1 {
				target = serviceRelay(cb, 200)
			}
			begun := make(chan struct{}, 100)
			log.answer = func(path [][20]byte) extendAnswer {
				if len(path) == 1 {
					begun <- struct{}{}
				}
				if len(path) < hops {
					return extendWorks
				}
				return answer
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				if _, err := cb.BuildCircuitContext(ctx, nil, target); err == nil {
					t.Error("no error")
				}
			}()
			if answer == extendRefused {
				waitFor(t, "the build to end", ended)
			} else { // The wait for the answer takes too long
				time.Sleep(5 * cb.slowAttempt)
			}
			if n := len(begun); n != 1 {
				t.Errorf("stopped before %s, answer %v: %d circuits were begun, want 1", before, answer, n)
			}
		}
	}
}

// closeNotifier sends to closed when it is closed.
type closeNotifier struct {
	io.Closer
	closed chan struct{}
}

func (c *closeNotifier) Close() error {
	c.closed <- struct{}{}
	return c.Closer.Close()
}
