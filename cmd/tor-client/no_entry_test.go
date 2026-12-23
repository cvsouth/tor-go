package main

import (
	"errors"
	"log/slog"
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

// TestTargetNotBlamedForGuards checks that BuildCircuit returns after the first guard
// that it cannot connect to. Three can take longer than onion.Client waits for a target.
func TestTargetNotBlamedForGuards(t *testing.T) {
	relay := newLoopbackRelay(t)
	cb := relay.circuitBuilder()
	target := serviceRelay(cb, 200)
	consensus := *cb.currentConsensus()
	for i := range byte(5) {
		guard := consensus.Relays[0]
		guard.Identity, guard.Ed25519ID = [20]byte{i + 100}, [32]byte{i + 100}
		consensus.Relays = append(consensus.Relays, guard)
	}
	cb.setConsensus(&consensus)
	addr := relay.ln.Addr().(*net.TCPAddr)
	_ = relay.ln.Close()

	failures := make(failureLog, 100)
	cb.logger = slog.New(slog.NewTextHandler(failures, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if _, err := cb.BuildCircuit(target); !errors.Is(err, onion.ErrNoEntry) {
		t.Fatalf("got error %v although nothing listens at %v", err, addr)
	}
	// One line is about the guard, and one about the circuit that could not be begun.
	if n := len(failures); n != 2 {
		t.Errorf("%d failed attempts were logged, want 2", n)
	}
}
