package pathselect

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// These tests run in a synctest bubble, in which sleeping takes no time and
// advances the clock.

// guardNet is a network of guards for a client that connects to them.
type guardNet struct {
	t         *testing.T
	consensus *directory.Consensus
	guards    *Guards
	works     func(id [20]byte) bool // Whether a connection to the guard succeeds
	timeout   time.Duration          // How long it takes to fail
	tried     [][20]byte             // Every guard the client connected to, in order of the first time
	overIPv6  bool                   // Whether the client's computer has only IPv6
}

// exit is the last hop of circuits. It is not in the consensus.
var exit = directory.Relay{Identity: [20]byte{0xff}, Address: "192.0.2.1"}

func newGuardNet(t *testing.T, relays int) *guardNet {
	n := &guardNet{
		t: t, guards: &Guards{Dir: t.TempDir(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		works: func([20]byte) bool { return true }, consensus: &directory.Consensus{},
	}
	for i := range relays {
		r := testRelay(0, 1000, directory.RelayFlags{Guard: true})
		binary.BigEndian.PutUint16(r.Identity[:], uint16(i+1))
		r.Address = fmt.Sprintf("%d.%d.0.1", 10+i/250, i%250) // Each in its own /16
		n.consensus.Relays = append(n.consensus.Relays, r)
	}
	n.renewConsensus()
	return n
}

func (n *guardNet) renewConsensus() {
	n.consensus.ValidAfter, n.consensus.ValidUntil = time.Now(), time.Now().Add(3*time.Hour)
}

// restart makes the client read its guards from the state file again.
func (n *guardNet) restart() {
	n.guards = &Guards{Dir: n.guards.Dir, Logger: n.guards.Logger, OverIPv6: n.guards.OverIPv6}
}

// connect makes one connection for a circuit that ends at lastHop. It returns the
// guard and whether the client uses the circuit. The guard is zero if there is none to try.
func (n *guardNet) connect(lastHop *directory.Relay) (id [20]byte, used bool) {
	n.t.Helper()
	hop, err := n.guards.Select(n.consensus, lastHop)
	if errors.Is(err, ErrNoGuard) {
		return id, false
	}
	if err != nil {
		n.t.Fatal(err)
	}
	if hop.Addr.Addr().Is6() != n.overIPv6 {
		n.t.Fatalf("client connects to %s; there is only IPv6: %v", hop.Addr, n.overIPv6)
	}
	if !slices.Contains(n.tried, hop.Identity) {
		n.tried = append(n.tried, hop.Identity)
	}
	if !n.works(hop.Identity) {
		began := time.Now()
		time.Sleep(n.timeout)
		n.guards.Failed(hop, began)
		return hop.Identity, false
	}
	return hop.Identity, n.guards.Succeeded(hop)
}

// keepConnecting tries until a circuit can be used or the time is up. It tries twice
// a second, like the circuit pool, or less often to limit the number of attempts.
func (n *guardNet) keepConnecting(limit time.Duration) (id [20]byte, used bool) {
	n.t.Helper()
	pause := max(500*time.Millisecond, limit/1000)
	for start := time.Now(); time.Since(start) < limit; time.Sleep(pause) {
		if id, used = n.connect(&exit); used {
			return id, true
		}
	}
	return id, false
}

func (n *guardNet) mustUse(want [20]byte) {
	n.t.Helper()
	if id, used := n.connect(&exit); !used || id != want {
		n.t.Fatalf("client connected to %x (used: %v), want %x", id[:2], used, want[:2])
	}
}

// sampled returns the guards in order of preference.
func (n *guardNet) sampled() (ids [][20]byte) {
	for _, g := range n.guards.sample {
		ids = append(ids, g.Identity)
	}
	return ids
}

func (n *guardNet) relay(id [20]byte) *directory.Relay {
	return &n.consensus.Relays[slices.IndexFunc(n.consensus.Relays, func(r directory.Relay) bool { return r.Identity == id })]
}

// hop returns the guard as Select does.
func (n *guardNet) hop(id [20]byte) *FirstHop {
	return &FirstHop{Relay: n.relay(id), Addr: n.guards.address(n.relay(id))}
}

func TestGuardsKeepFirstGuard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		first, _ := n.connect(&exit)
		for range 100 {
			n.mustUse(first)
			time.Sleep(time.Minute)
		}
		slices.Reverse(n.consensus.Relays)
		order := n.sampled()
		n.restart()
		n.mustUse(first)
		if !slices.Equal(order, n.sampled()) {
			t.Error("the order of the guards changed with a restart")
		}
		if len(n.tried) != 1 {
			t.Errorf("client connected to %d guards, want 1", len(n.tried))
		}
	})
}

func TestGuardsUseNextWhileFirstFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		first, _ := n.connect(&exit)
		second := n.sampled()[1]
		n.works = func(id [20]byte) bool { return id != first }

		attempts := 0
		for range 24 * 60 {
			id, used := n.connect(&exit)
			if id == first {
				attempts++
				id, used = n.connect(&exit)
			}
			if !used || id != second {
				t.Fatalf("client connected to %x (used: %v), want the second guard %x", id[:2], used, second[:2])
			}
			time.Sleep(time.Minute)
		}
		// The delays are random and grow from 30 seconds to at most 6 hours. In a
		// simulation of 200,000 days there were between 10 and 158 attempts.
		if attempts < 4 || attempts > 400 {
			t.Errorf("client tried the first guard %d times in the day that it was down", attempts)
		}

		n.works = func([20]byte) bool { return true }
		time.Sleep(6 * time.Hour)
		n.mustUse(first)
	})
}

// TestGuardsReturnWithFewCircuits checks that a client returns to its first guard even if
// it makes circuits so rarely that there is never a recent one to show that the network
// is up. The pool of an idle client replaces its circuits every ten minutes.
func TestGuardsReturnWithFewCircuits(t *testing.T) {
	for _, pause := range []time.Duration{time.Minute, 11 * time.Minute, 24 * time.Hour} {
		synctest.Test(t, func(t *testing.T) {
			n := newGuardNet(t, 300)
			first, _ := n.connect(&exit)
			second := n.sampled()[1]
			time.Sleep(pause)
			n.works = func(id [20]byte) bool { return id != first }
			if id, _ := n.connect(&exit); id != first {
				t.Fatalf("client connected to %x, want its first guard %x", id[:2], first[:2])
			}
			n.mustUse(second)

			n.works = func([20]byte) bool { return true }
			time.Sleep(pause)
			n.mustUse(first)
			if len(n.tried) != 2 {
				t.Errorf("client connected to %d guards, want 2", len(n.tried))
			}
		})
	}
}

// TestGuardsDeadFirstGuardFewCircuits is about a first guard that is gone for good, and a
// client that makes a circuit now and then. It must not wait for that guard each time.
func TestGuardsDeadFirstGuardFewCircuits(t *testing.T) {
	failed, circuits := 0, 0
	for range 30 { // The waits are random
		synctest.Test(t, func(t *testing.T) {
			n := newGuardNet(t, 300)
			first, _ := n.connect(&exit)
			n.works = func(id [20]byte) bool { return id != first }
			for start := time.Now(); time.Since(start) < 2*day; time.Sleep(75 * time.Minute) {
				n.renewConsensus()
				for circuits++; ; failed++ {
					if _, used := n.connect(&exit); used {
						break
					}
				}
			}
			if len(n.tried) != 2 {
				t.Errorf("client connected to %d guards, want 2", len(n.tried))
			}
		})
	}
	if failed > circuits/2 {
		t.Errorf("client tried the dead guard %d times for %d circuits, want at most half as often", failed, circuits)
	}
}

// TestGuardsOutageAfterOtherWorked is about a guard that worked once, but that the client
// cannot turn to in an outage. That it has not failed since does not show that the network
// is up, so the failures of the others must not add up.
func TestGuardsOutageAfterOtherWorked(t *testing.T) {
	for name, leave := range map[string]func(n *guardNet, known [][20]byte){
		"no longer listed": func(n *guardNet, known [][20]byte) {
			n.works = func(id [20]byte) bool { return id == known[1] }
			n.keepConnecting(time.Minute)
			n.relay(known[1]).Flags.Guard = false
		},
		"new, and not needed after all": func(n *guardNet, known [][20]byte) {
			n.works = func(id [20]byte) bool { return !slices.Contains(known, id) }
			for id := known[0]; slices.Contains(known, id) || id == [20]byte{}; time.Sleep(time.Second) {
				id, _ = n.connect(&exit)
			}
		},
	} {
		for i := range 8 {
			synctest.Test(t, func(t *testing.T) {
				n := newGuardNet(t, 50)
				first, _ := n.connect(&exit)
				known := n.sampled()[:primaryGuards]
				leave(n, known)
				n.works = func([20]byte) bool { return true }
				n.renewConsensus()
				n.keepConnecting(time.Minute)
				n.mustUse(first)
				time.Sleep(20 * time.Minute)

				n.works = func([20]byte) bool { return false }
				n.keepConnecting(2*time.Hour + time.Duration(i)*1300*time.Millisecond)
				n.works = func(id [20]byte) bool { return id == known[2] } // The first one to be back
				n.renewConsensus()
				if id, used := n.keepConnecting(time.Minute); !used || id != known[2] {
					t.Fatalf("%s: client uses %x (%v), want %x", name, id[:2], used, known[2][:2])
				}
				n.works = func([20]byte) bool { return true }
				if id, used := n.connect(&exit); !used || id != first {
					t.Errorf("%s: client uses %x (%v) after the outage, want its first guard %x at once", name, id[:2], used, first[:2])
				}
			})
		}
	}
}

// TestGuardsResistWalk is about an attacker who makes connections fail until the
// client reaches a guard of theirs. They may let each guard work for one circuit
// first, so that the client counts it as used.
func TestGuardsResistWalk(t *testing.T) {
	for _, workOnce := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			n := newGuardNet(t, 300)
			used := make(map[[20]byte]bool)
			n.works = func(id [20]byte) bool { return workOnce && !used[id] }
			start := time.Now()
			for _, tc := range []struct {
				after time.Duration
				most  int
			}{{29 * time.Second, 3}, {time.Minute, 4}, {time.Hour, 9}, {24 * time.Hour, 14}, {30 * 24 * time.Hour, minSample}} {
				for time.Since(start) < tc.after {
					if id, ok := n.keepConnecting(tc.after - time.Since(start)); ok {
						used[id] = true
					}
				}
				if len(n.tried) > tc.most {
					t.Errorf("each guard works once: %v: client connected to %d guards within %v, want at most %d",
						workOnce, len(n.tried), tc.after, tc.most)
				}
				n.renewConsensus()
			}
			if len(n.guards.sample) != minSample {
				t.Errorf("failures made the sample grow to %d guards", len(n.guards.sample))
			}
			if workOnce && len(used) < primaryGuards {
				t.Errorf("only %d guards worked, so this tested nothing", len(used))
			}
		})
	}
}

// TestGuardsAfterOutage checks that the client is soon back on its first guard,
// whenever the network returns, and that it uses no new guard.
func TestGuardsAfterOutage(t *testing.T) {
	for _, outage := range []time.Duration{time.Second, 20 * time.Second, 31 * time.Second, 5 * time.Minute, 2 * time.Hour, 3 * 24 * time.Hour} {
		for i := range 5 {
			outage := outage + time.Duration(i)*2300*time.Millisecond
			synctest.Test(t, func(t *testing.T) {
				n := newGuardNet(t, 50)
				first, _ := n.connect(&exit)
				known := n.sampled()[:primaryGuards]
				time.Sleep(20 * time.Minute)

				n.works = func([20]byte) bool { return false }
				n.keepConnecting(outage)
				n.works = func([20]byte) bool { return true }
				back := time.Now()
				n.renewConsensus()
				id, used := n.keepConnecting(time.Minute)
				if wait := time.Since(back); !used || wait > outageRetry+time.Second {
					t.Errorf("after %v offline, it took %v to get a circuit", outage, wait)
				}
				if !slices.Contains(known, id) {
					t.Errorf("after %v offline, the client used a new guard", outage)
				}
				n.keepConnecting(time.Second)
				time.Sleep(time.Second)
				n.mustUse(first)
			})
		}
	}
}

// TestGuardsAfterOutageAtNewGuard is about a network that returns just as the client makes
// several circuits over a new guard. It must use none of them before it has tried the guards
// that it knows again.
func TestGuardsAfterOutageAtNewGuard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 50)
		first, _ := n.connect(&exit)
		known := n.sampled()[:primaryGuards]
		n.works = func([20]byte) bool { return false }
		var added [20]byte
		for start := time.Now(); added == ([20]byte{}) || slices.Contains(known, added); time.Sleep(time.Second) {
			if added, _ = n.connect(&exit); time.Since(start) > time.Hour {
				t.Fatal("the client turns to no new guard")
			}
		}

		for i := range 3 {
			if n.guards.Succeeded(n.hop(added)) {
				t.Errorf("the client uses circuit %d over the new guard", i+1)
			}
		}
		if !n.guards.find(added).UsedOn.IsZero() {
			t.Error("the new guard counts as used")
		}
		n.works = func([20]byte) bool { return true }
		n.mustUse(first)
	})
}

// TestGuardsAreNotTriedAtOnce checks that guards which have just failed are left alone for
// longer than bridges, although none works.
func TestGuardsAreNotTriedAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 50)
		n.works = func([20]byte) bool { return false }
		for range primaryGuards {
			if id, _ := n.connect(&exit); id == ([20]byte{}) {
				t.Fatal("no guard to try")
			}
		}
		time.Sleep(outageRetry - time.Second)
		if id, _ := n.connect(&exit); id != ([20]byte{}) {
			t.Error("the client tries a guard again too early")
		}
	})
}

// TestGuardsFailureLongAfterOutage checks that a guard which failed in an outage, and again
// much later, is not left alone for long: the first failure says nothing about it.
func TestGuardsFailureLongAfterOutage(t *testing.T) {
	for range 5 { // The waits are random
		synctest.Test(t, func(t *testing.T) {
			n := newGuardNet(t, 300)
			first, _ := n.connect(&exit)
			second := n.sampled()[1]
			n.works = func([20]byte) bool { return false }
			n.keepConnecting(time.Minute)
			for id := second; id != first; time.Sleep(time.Second) {
				id, _ = n.connect(&exit)
			}
			time.Sleep(8 * time.Hour)
			n.renewConsensus()
			n.works = func(id [20]byte) bool { return id == second }
			if id, used := n.keepConnecting(time.Minute); !used || id != second {
				t.Fatalf("client uses %x (%v), want its second guard %x", id[:2], used, second[:2])
			}
			if id, _ := n.connect(&exit); id != first {
				t.Fatalf("client connected to %x, want its first guard %x", id[:2], first[:2])
			}
			n.mustUse(second)

			n.works = func([20]byte) bool { return true }
			time.Sleep(90 * time.Second)
			n.mustUse(first)
		})
	}
}

// TestGuardsReplaceDeadGuards checks that a client whose first guards are all gone
// gets a new one, but not before it has made sure that they really are.
func TestGuardsReplaceDeadGuards(t *testing.T) {
	for _, tc := range []struct {
		name      string
		outage    time.Duration // How long the network was down just before
		timeout   time.Duration // How long a failing connection takes
		from, max time.Duration // When the client should use a new guard
	}{
		{"connections fail at once", 0, 0, newGuardDelay, 2 * newGuardDelay},
		{"connections time out", 0, 30 * time.Second, 3*30*time.Second + newGuardDelay, 4 * time.Minute},
		{"after an outage", 3 * day, 0, 0, 11 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newGuardNet(t, 300)
				first, _ := n.connect(&exit)
				old := n.sampled()[:primaryGuards]
				time.Sleep(20 * time.Minute)
				n.works = func([20]byte) bool { return false }
				n.keepConnecting(tc.outage)

				n.renewConsensus()
				n.timeout = tc.timeout
				n.works = func(id [20]byte) bool { return !slices.Contains(old, id) }
				start := time.Now()
				id, used := n.keepConnecting(time.Hour)
				if !used || slices.Contains(old, id) {
					t.Fatal("client did not find a working guard")
				}
				if wait := time.Since(start); wait < tc.from || wait > tc.max {
					t.Errorf("client used a new guard after %v, want %v to %v", wait, tc.from, tc.max)
				}
				if order := n.sampled(); order[0] != first || order[1] != id {
					t.Error("the new guard should come after the one used before it, and ahead of the unused ones")
				}
				for _, g := range n.guards.sample {
					if slices.Contains(old, [20]byte(g.Identity)) && !g.networkWasUp {
						t.Errorf("client used a new guard before trying %x again", g.Identity[:2])
					}
				}

				n.restart()
				for range 5 {
					if again, _ := n.keepConnecting(5 * time.Minute); again != id {
						t.Errorf("after a restart, client uses %x, want %x", again[:2], id[:2])
					}
				}
			})
		})
	}
}

func TestGuardsObeyPathConstraints(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		first, _ := n.connect(&exit)
		second := n.sampled()[1]

		sameNetwork := exit
		sameNetwork.Address = n.relay(first).Address
		n.relay(first).IPv6 = netip.MustParseAddr("2001:db8:1::1")
		sameIPv6Network := exit
		sameIPv6Network.IPv6 = netip.MustParseAddr("2001:db8:2::1")
		n.relay(first).FamilyIDs = []string{"ed25519:x"}
		sameFamily := exit
		sameFamily.FamilyIDs = []string{"ed25519:x"}
		for name, lastHop := range map[string]*directory.Relay{
			"the guard itself": n.relay(first), "its /16": &sameNetwork,
			"its IPv6 /32": &sameIPv6Network, "its family": &sameFamily,
		} {
			if id, _ := n.connect(lastHop); id != second {
				t.Errorf("last hop is %s: client connected to %x, want the second guard %x", name, id[:2], second[:2])
			}
		}
		n.mustUse(first)
	})
}

func TestGuardsExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		first, _ := n.connect(&exit)
		start := time.Now()
		firstSample := n.sampled()
		for n.sampled()[0] == first && time.Since(start) < 100*day {
			time.Sleep(12 * time.Hour)
			n.renewConsensus()
			n.connect(&exit)
		}
		if used := time.Since(start); used < 47*day || used > 61*day {
			t.Errorf("client replaced a guard that it used after %.0f days, want 48 to 60", used.Hours()/24)
		}
		if n.sampled()[0] != firstSample[1] {
			t.Error("the second guard should have taken over")
		}

		for time.Since(start) < 121*day {
			time.Sleep(12 * time.Hour)
			n.renewConsensus()
			n.connect(&exit)
		}
		for _, g := range n.guards.sample {
			if g.UsedOn.IsZero() && time.Since(g.SampledOn) > 121*day {
				t.Error("client kept a guard that it did not use for more than 120 days")
			}
		}
		if len(n.guards.sample) != minSample {
			t.Errorf("sample has %d guards, want %d", len(n.guards.sample), minSample)
		}
	})
}

func TestGuardsUnlisted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		first, _ := n.connect(&exit)
		second := n.sampled()[1]
		unlist := func(unlisted bool) {
			n.relay(first).Flags.Running = !unlisted
			n.renewConsensus()
		}

		unlist(true)
		n.mustUse(second)
		time.Sleep(15 * day)
		unlist(true)
		n.mustUse(second)
		unlist(false)
		n.mustUse(first)

		unlist(true)
		n.mustUse(second)
		time.Sleep(21 * day)

		// With a wrong clock, the consensus looks expired.
		n.connect(&exit)
		if !slices.Contains(n.sampled(), first) {
			t.Error("client dropped a guard on the word of an expired consensus")
		}
		n.renewConsensus()
		n.mustUse(second)
		if slices.Contains(n.sampled(), first) {
			t.Error("client kept a guard that was not listed for 21 days")
		}
	})
}

// replaceConsensus gives the client a new consensus, as a refresh does while it
// runs. The old one stays as it was.
func (n *guardNet) replaceConsensus(change func()) (old *directory.Consensus) {
	old = n.consensus
	next := *old
	next.Relays = slices.Clone(old.Relays)
	n.consensus = &next
	change()
	n.renewConsensus()
	return old
}

func TestGuardsFollowNewConsensus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		first, _ := n.connect(&exit)
		second := n.sampled()[1]
		// fail makes the first guard fail for a day, so that its retry delay is long.
		fail := func() {
			t.Helper()
			n.works = func(id [20]byte) bool { return id != first }
			for range 24 * 60 {
				n.connect(&exit)
				time.Sleep(time.Minute)
			}
			// End with a failed attempt, so that the next one is not due yet.
			for id := second; id != first || n.guards.find(first).retryDelay < 10*time.Minute; {
				time.Sleep(time.Minute)
				id, _ = n.connect(&exit)
			}
			n.works = func([20]byte) bool { return true }
			n.mustUse(second)
		}

		for name, change := range map[string]func(r *directory.Relay){
			"address":          func(r *directory.Relay) { r.Address = "172.16.0.1" },
			"port":             func(r *directory.Relay) { r.ORPort++ },
			"onion key":        func(r *directory.Relay) { r.NtorOnionKey[0]++ },
			"Ed25519 identity": func(r *directory.Relay) { r.Ed25519ID[1]++ },
		} {
			fail()
			n.replaceConsensus(func() { change(n.relay(first)) })
			got, err := n.guards.Select(n.consensus, &exit)
			if err != nil || !reflect.DeepEqual(got.Relay, n.relay(first)) {
				t.Errorf("new %s: client selected %+v, %v; want the guard as the new consensus lists it", name, got, err)
			}
			n.mustUse(first)
		}

		// The guard leaves the consensus while it is down, and then comes back.
		fail()
		var gone directory.Relay
		n.replaceConsensus(func() {
			gone = *n.relay(first)
			n.consensus.Relays = slices.DeleteFunc(n.consensus.Relays, func(r directory.Relay) bool { return r.Identity == first })
		})
		n.mustUse(second)
		n.replaceConsensus(func() { n.consensus.Relays = append(n.consensus.Relays, gone) })
		n.mustUse(first)

		// It stays up but loses the Guard flag for a while.
		n.replaceConsensus(func() { n.relay(first).Flags.Guard = false })
		n.mustUse(second)
		n.replaceConsensus(func() { n.relay(first).Flags.Guard = true })
		n.mustUse(first)
		if len(n.tried) != 2 {
			t.Errorf("client connected to %d guards, want 2", len(n.tried))
		}
	})
}

// TestGuardsIgnoreOlderConsensus is about a circuit that was begun just before the
// consensus was replaced.
func TestGuardsIgnoreOlderConsensus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		first, _ := n.connect(&exit)
		second := n.sampled()[1]
		time.Sleep(time.Hour)
		old := n.replaceConsensus(func() { n.relay(first).Flags.Guard = false })
		n.mustUse(second)
		since := n.guards.find(first).UnlistedSince

		if relay, err := n.guards.Select(old, &exit); err != nil || relay.Identity != second {
			t.Errorf("Select with the old consensus = %v, %v; want the second guard", relay, err)
		}
		n.mustUse(second)
		if got := n.guards.find(first).UnlistedSince; since.IsZero() || !got.Equal(since) {
			t.Errorf("the date since when the guard is not listed changed from %v to %v", since, got)
		}
	})
}

// TestGuardsConcurrentUse is mostly for the race detector: circuits are built while
// the consensus is replaced.
func TestGuardsConcurrentUse(t *testing.T) {
	n := newGuardNet(t, 100)
	first, _ := n.connect(&exit)
	listed := n.consensus
	n.replaceConsensus(func() { n.relay(first).Flags.Guard = false })
	n.consensus.ValidAfter = listed.ValidAfter // So that each of the two replaces the other
	consensuses := []*directory.Consensus{listed, n.consensus}

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 50 {
				hop, err := n.guards.Select(consensuses[(i+j)%2], &exit)
				if err != nil {
					t.Errorf("Select: %v", err)
					return
				}
				n.guards.Succeeded(hop)
			}
		})
	}
	wg.Wait()
	used := 0
	for _, g := range n.guards.sample {
		if !g.UsedOn.IsZero() {
			used++
		}
	}
	if used != 2 {
		t.Errorf("client used %d guards, want the first two", used)
	}
}

// TestGuardsCountOneFailure is about circuits that were begun at the same time. They
// wait for the same connection, so its failure must not count for each of them.
func TestGuardsCountOneFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		first, _ := n.connect(&exit)
		second := n.sampled()[1]
		n.guards.Succeeded(n.hop(second)) // The network is up, so failures add up

		began := time.Now()
		time.Sleep(10 * time.Second)
		n.guards.Failed(n.hop(first), began)
		g := n.guards.find(first)
		delay := g.retryDelay
		time.Sleep(time.Second)
		for range 20 {
			n.guards.Failed(n.hop(first), began)
		}
		if g.retryDelay != delay || time.Since(g.failedAt) != time.Second {
			t.Errorf("after 20 more reports of one failure: retry after %v, failed %v ago; want %v and 1s", g.retryDelay, time.Since(g.failedAt), delay)
		}

		n.guards.Failed(n.hop(first), time.Now())
		if time.Since(g.failedAt) != 0 {
			t.Error("the failure of a new attempt was not counted")
		}
	})
}

// TestGuardsCountOneQuickFailure is the same for circuits that fail at once, before
// the clock ticks. That of Windows ticks coarsely.
func TestGuardsCountOneQuickFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		first, _ := n.connect(&exit)
		n.guards.Succeeded(n.hop(n.sampled()[1])) // The network is up, so failures add up

		began := time.Now()
		n.guards.Failed(n.hop(first), began)
		g := n.guards.find(first)
		delay := g.retryDelay
		for range 20 {
			n.guards.Failed(n.hop(first), began)
		}
		if delay == 0 || g.retryDelay != delay {
			t.Errorf("after 20 more reports of one failure: retry after %v, want %v", g.retryDelay, delay)
		}
	})
}

func TestGuardsSampleSize(t *testing.T) {
	// With 200 guards, 180 are left when the first sample is gone, and 20% of that is 36.
	for _, tc := range []struct{ relays, want int }{{1, 1}, {10, 10}, {200, 36}, {2000, maxSample}} {
		synctest.Test(t, func(t *testing.T) {
			n := newGuardNet(t, tc.relays)
			n.connect(&exit)
			if got, want := len(n.guards.sample), min(tc.want, minSample); got != want {
				t.Errorf("%d relays: sample has %d guards, want %d", tc.relays, got, want)
			}
			// Guards that disappear are replaced, up to the limit.
			for range 10 {
				for _, id := range n.sampled() {
					n.relay(id).Flags.Guard = false
				}
				n.connect(&exit)
			}
			if got := len(n.guards.sample); got != tc.want {
				t.Errorf("%d relays: sample grew to %d guards, want %d", tc.relays, got, tc.want)
			}
		})
	}
}

// TestGuardsMissingMicrodescriptors checks that a directory cannot choose the
// guards by leaving out the microdescriptors of the others.
func TestGuardsMissingMicrodescriptors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		first, _ := n.connect(&exit)
		known := n.sampled()[:primaryGuards]
		for i := range n.consensus.Relays {
			r := &n.consensus.Relays[i]
			if slices.Contains(known, r.Identity) {
				r.HasNtorKey, r.HasEd25519 = false, false
			}
		}
		if id, used := n.keepConnecting(time.Hour); used {
			t.Errorf("client used the new guard %x while it had no microdescriptors for its own", id[:2])
		}
		n.relay(known[1]).HasNtorKey, n.relay(known[1]).HasEd25519 = true, true
		n.mustUse(known[1])
		n.relay(first).HasNtorKey, n.relay(first).HasEd25519 = true, true
		n.mustUse(first)

		// This one is known to have no identity to check.
		n.relay(first).HasEd25519 = false
		n.mustUse(known[1])
	})
}

// TestGuardsSaveFailures verifies that a state file that cannot be written is reported
// at once and then once a minute, not each time a circuit is built, and that the
// client goes on trying to write it.
func TestGuardsSaveFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		var log strings.Builder
		n.guards.Logger = slog.New(slog.NewTextHandler(&log, nil))
		path := filepath.Join(n.guards.Dir, "guards.json")
		first, _ := n.connect(&exit)
		// A directory in place of the file cannot be replaced with a file.
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		n.guards.unsaved = true
		for range 10 * 60 {
			n.mustUse(first)
			time.Sleep(time.Second)
		}
		if got := strings.Count(log.String(), "cannot save entry guards"); got != 10 {
			t.Errorf("%d warnings in 10 minutes, want one a minute:\n%s", got, log.String())
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		n.mustUse(first)
		checkPrivateFile(t, path)
	})
}

// checkPrivateFile checks that only the owner may use the file. Windows has no
// such file modes.
func checkPrivateFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 && runtime.GOOS != "windows" {
		t.Errorf("state file has mode %v, want 0600", info.Mode())
	}
}

func TestGuardsStateFile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		n.guards.Dir = filepath.Join(n.guards.Dir, "new")
		first, _ := n.connect(&exit)
		path := filepath.Join(n.guards.Dir, "guards.json")
		checkPrivateFile(t, path)
		if files, _ := os.ReadDir(n.guards.Dir); len(files) != 1 {
			t.Errorf("state directory has %d files, want only the state file", len(files))
		}
		good, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		entry := fmt.Sprintf(`{"identity":"%x","sampled_on":"2000-01-01T00:00:00Z"}`, first)
		for name, damaged := range map[string]string{
			"empty":            "",
			"truncated":        string(good[:len(good)/2]),
			"other version":    strings.Replace(string(good), `"version": 1`, `"version": 9`, 1),
			"null entry":       `{"version":1,"guards":[null]}`,
			"repeated entry":   `{"version":1,"guards":[` + entry + "," + entry + `]}`,
			"bad identity":     `{"version":1,"guards":[{"identity":"xyz"}]}`,
			"too many entries": `{"version":1,"guards":[` + strings.Repeat("null,", maxSample) + `null]}`,
		} {
			if err := os.WriteFile(path, []byte(damaged), 0600); err != nil {
				t.Fatal(err)
			}
			n.restart()
			id, used := n.connect(&exit)
			if !used || len(n.guards.sample) != minSample {
				t.Errorf("%s: client has %d guards and used one: %v", name, len(n.guards.sample), used)
			}
			ids := n.sampled()
			slices.SortFunc(ids, func(a, b [20]byte) int { return slices.Compare(a[:], b[:]) })
			if len(slices.Compact(ids)) != minSample {
				t.Errorf("%s: client has the same guard twice", name)
			}
			n.restart()
			n.mustUse(id) // The file is usable again
		}

		// If the file cannot be read, it may still be good and must be left alone.
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		n.restart()
		if _, used := n.connect(&exit); !used {
			t.Error("client has no guard when the state file cannot be read")
		}
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			t.Error("client replaced a state file that it could not read")
		}
	})
}

// TestGuardsClockWasAhead checks that a guard cannot outlive its time because the
// clock was wrong when it was added.
func TestGuardsClockWasAhead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 300)
		first, _ := n.connect(&exit)
		n.guards.sample[0].UsedOn = time.Now().Add(1000 * day)
		n.mustUse(first)
		time.Sleep(61 * day)
		n.renewConsensus()
		if id, _ := n.connect(&exit); id == first {
			t.Error("client still uses the guard after 61 days")
		}
	})
}

func TestGuardsWithoutDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	n := newGuardNet(t, 30)
	n.guards = &Guards{}
	first, _ := n.connect(&exit)
	n.mustUse(first)
	if files, _ := os.ReadDir("."); len(files) != 0 {
		t.Error("client wrote a file without being given a directory")
	}
}
