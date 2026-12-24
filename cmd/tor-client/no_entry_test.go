package main

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/onion"
)

// TestNoEntry checks which errors of BuildCircuit say that the client did not get past
// its guard. onion.Client gives up on a target after any other.
func TestNoEntry(t *testing.T) {
	tests := map[string]struct {
		breakNetwork func(relay *loopbackRelay, cb *circuitBuilder, target *descriptor.RelayInfo)
		noEntry      bool
	}{
		"offline": {func(relay *loopbackRelay, _ *circuitBuilder, _ *descriptor.RelayInfo) {
			_ = relay.ln.Close()
		}, true},
		"no guard to try yet": {func(relay *loopbackRelay, cb *circuitBuilder, _ *descriptor.RelayInfo) {
			_ = relay.ln.Close()
			_, _ = cb.BuildCircuit(nil)
		}, true},
		"consensus out of date": {func(_ *loopbackRelay, cb *circuitBuilder, _ *descriptor.RelayInfo) {
			old := *cb.currentConsensus()
			old.ValidUntil = time.Now().Add(-25 * time.Hour)
			cb.setConsensus(&old)
		}, true},
		"relay refuses": {func(relay *loopbackRelay, _ *circuitBuilder, target *descriptor.RelayInfo) {
			relay.onExtend = func(_ uint32, id [20]byte) extendAnswer {
				if target == nil || id == target.NodeID {
					return extendRefused
				}
				return extendWorks
			}
		}, false},
	}
	for name, tt := range tests {
		for _, toTarget := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				relay := newLoopbackRelay(t)
				cb := relay.circuitBuilder()
				var target *descriptor.RelayInfo
				if toTarget {
					target = serviceRelay(cb, 200)
				}
				tt.breakNetwork(relay, cb, target)
				_, err := cb.BuildCircuit(target)
				if err == nil || errors.Is(err, onion.ErrNoEntry) != tt.noEntry {
					t.Errorf("to a target: %v: got error %v; want ErrNoEntry: %v", toTarget, err, tt.noEntry)
				}
			})
		}
	}
}

// TestTargetNotBlamedForGuards checks that the build of a circuit to a target ends if a
// guard took long to fail. Several of these take longer than onion.Client waits for a
// target. TestDeadGuardIsLeftForTheNext is about guards that fail sooner.
func TestTargetNotBlamedForGuards(t *testing.T) {
	for took, want := range map[time.Duration]bool{time.Second: false, 10 * time.Second: true} {
		attempts := toMiddle
		attempts.next = true
		if !attempts.start() {
			t.Fatal("no first attempt")
		}
		r := attemptResult{err: errors.New("no answer"), began: time.Now().Add(-took)}
		if gaveUp := attempts.failed(r); gaveUp != want || attempts.start() == want {
			t.Errorf("a guard failed after %v: gave up: %v, want %v", took, gaveUp, want)
		}
	}
}

// TestOnionClientKnowsOfSecondLink checks that the client for onion services is told when
// the guard may count another connection.
func TestOnionClientKnowsOfSecondLink(t *testing.T) {
	cb := newLoopbackRelay(t).circuitBuilder()
	var conn net.Conn
	cb.links.Dial = func(addr string) (_ net.Conn, err error) {
		conn, err = net.Dial("tcp", addr)
		return conn, err
	}
	onions := newOnionClient(cb, newAppRequests(), testLogger())
	defer onions.Close()
	built := mustBuild(t, cb)
	built.Circuit.StartReadLoop()
	if onions.SecondLink() {
		t.Error("reported a second connection next to the first one")
	}
	_ = conn.Close() // The client cannot tell the relay now that the link has ended
	waitFor(t, "the circuit to end", built.Circuit.Done())
	for deadline := time.Now().Add(10 * time.Second); !onions.SecondLink(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a lost connection does not count")
		}
	}
}
