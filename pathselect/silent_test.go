package pathselect

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// silentNet is a guardNet whose guards all accept connections and create circuits,
// except that a link can stop delivering anything.
type silentNet struct {
	*guardNet
	stalled func(id [20]byte, age time.Duration) bool // whether a link of that age delivers nothing now
	links   map[[20]byte]time.Time                    // when each open link was opened
	used    map[[20]byte]int                          // circuits by guard
}

func newSilentNet(t *testing.T) *silentNet {
	return &silentNet{
		guardNet: newGuardNet(t, 100), links: make(map[[20]byte]time.Time), used: make(map[[20]byte]int),
		stalled: func([20]byte, time.Duration) bool { return false },
	}
}

// silent reports that a link to the guard has gone silent.
func (n *silentNet) silent(id [20]byte, opened time.Time) {
	n.guards.Silent(id, n.relay(id).IPv4AddrPort().String(), opened)
}

// circuit makes a circuit. It returns the guard, and whether the client uses the circuit.
func (n *silentNet) circuit() (id [20]byte, used bool) {
	n.t.Helper()
	hop, err := n.guards.Select(n.consensus, &exit)
	if errors.Is(err, ErrNoGuard) {
		return id, false
	}
	if err != nil {
		n.t.Fatal(err)
	}
	id = hop.Identity
	if !slices.Contains(n.tried, id) {
		n.tried = append(n.tried, id)
	}
	if n.links[id].IsZero() {
		n.links[id] = time.Now()
	}
	opened := n.links[id]
	for start := time.Now(); n.stalled(id, time.Since(opened)); time.Sleep(100 * time.Millisecond) {
		if time.Since(start) >= 10*time.Second { // as in package link
			delete(n.links, id)
			n.silent(id, opened)
			return id, false
		}
	}
	if !n.guards.Succeeded(hop) {
		return id, false
	}
	n.used[id]++
	return id, true
}

// run makes a circuit every two seconds.
func (n *silentNet) run(d time.Duration) {
	n.t.Helper()
	for start := time.Now(); time.Since(start) < d; time.Sleep(2 * time.Second) {
		n.circuit()
		n.renewConsensus()
	}
}

// waitFor returns how long it takes until the client uses the guard.
func (n *silentNet) waitFor(want [20]byte) time.Duration {
	n.t.Helper()
	for start := time.Now(); time.Since(start) < 2*time.Hour; time.Sleep(time.Second) {
		if id, used := n.circuit(); used && id == want {
			return time.Since(start)
		}
	}
	n.t.Fatal("client does not return to the guard")
	return 0
}

// TestGuardsLeaveSilentGuard is about a guard that creates circuits on every new link,
// but soon does not answer any more.
func TestGuardsLeaveSilentGuard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSilentNet(t)
		first, _ := n.circuit()
		second := n.sampled()[1]
		n.run(time.Hour)
		n.stalled = func(id [20]byte, age time.Duration) bool { return id == first && age >= 5*time.Second }

		if took := n.waitFor(second); took > 30*time.Second {
			t.Errorf("client used the next guard after %v", took)
		}
		if took := n.waitFor(first); took < 29*time.Second {
			t.Errorf("client tried the guard again after %v", took)
		}
		clear(n.used)
		n.run(24 * time.Hour)
		if share := float64(n.used[first]) / float64(n.used[first]+n.used[second]); share > 0.05 {
			t.Errorf("client put %.0f%% of its circuits on the guard", 100*share)
		}
		if len(n.tried) != 2 {
			t.Errorf("client connected to %d guards, want 2", len(n.tried))
		}

		n.stalled = func([20]byte, time.Duration) bool { return false }
		if took := n.waitFor(first); took > maxSilentDelay+time.Second {
			t.Errorf("client was back on its first guard %v after that recovered", took)
		}

		// It has worked for a while, so another silence is the first one again.
		n.run(maxSilentDelay + silentAgain)
		n.silent(first, n.links[first])
		n.mustUse(first)
	})
}

// TestGuardsOnBadConnection is about a client whose own connection stalls now and then.
func TestGuardsOnBadConnection(t *testing.T) {
	for _, tc := range []struct {
		every  time.Duration
		guards int // that the client may contact
	}{{time.Hour, 1}, {3 * time.Minute, 1}, {time.Minute, primaryGuards}, {30 * time.Second, primaryGuards}} {
		t.Run(tc.every.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newSilentNet(t)
				first, _ := n.circuit()
				start := time.Now()
				n.stalled = func([20]byte, time.Duration) bool { return time.Since(start)%tc.every >= tc.every-15*time.Second }
				n.run(6 * time.Hour)
				if len(n.tried) > tc.guards {
					t.Errorf("client connected to %d guards, want at most %d", len(n.tried), tc.guards)
				}
				n.stalled = func([20]byte, time.Duration) bool { return false }
				if took := n.waitFor(first); took > maxSilentDelay+time.Second {
					t.Errorf("client was back on its first guard after %v", took)
				}
			})
		})
	}
}

// TestGuardsAfterSilentOutage is TestGuardsAfterOutage for a network that still takes
// connections, but delivers nothing else.
func TestGuardsAfterSilentOutage(t *testing.T) {
	for _, outage := range []time.Duration{15 * time.Second, time.Minute, 5 * time.Minute, 24 * time.Hour} {
		for i := range 5 {
			synctest.Test(t, func(t *testing.T) {
				n := newSilentNet(t)
				first, _ := n.circuit()
				known := n.sampled()[:primaryGuards]
				n.run(20 * time.Minute)
				n.stalled = func([20]byte, time.Duration) bool { return true }
				n.run(outage + time.Duration(i)*2300*time.Millisecond)

				n.stalled = func([20]byte, time.Duration) bool { return false }
				back := time.Now()
				for used := false; !used; time.Sleep(time.Second) {
					_, used = n.circuit()
				}
				if took := time.Since(back); took > outageRetry+time.Second {
					t.Errorf("after %v offline, it took %v to get a circuit", outage, took)
				}
				n.waitFor(first)
				if took := time.Since(back); took > 31*time.Second {
					t.Errorf("after %v offline, the client was back on its first guard after %v", outage, took)
				}
				for id := range n.used {
					if !slices.Contains(known, id) {
						t.Errorf("after %v offline, the client used a new guard", outage)
					}
				}
			})
		}
	}
}

// TestGuardsNewGuardWorksFirst is about an outage that ends just as the client tries a
// new guard, after a bad connection has made the waits for the known ones long. The
// client must not use the new guard, nor be left without circuits.
func TestGuardsNewGuardWorksFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSilentNet(t)
		n.circuit()
		known := n.sampled()[:primaryGuards]
		start := time.Now()
		n.stalled = func([20]byte, time.Duration) bool { return time.Since(start)%time.Minute >= 45*time.Second }
		n.run(3 * time.Hour)

		var back time.Time
		n.stalled = func(id [20]byte, _ time.Duration) bool {
			if back.IsZero() && !slices.Contains(known, id) {
				back = time.Now()
			}
			return back.IsZero()
		}
		for used := false; !used; time.Sleep(time.Second) {
			var id [20]byte
			if id, used = n.circuit(); used && !slices.Contains(known, id) {
				t.Error("client used a new guard")
			}
		}
		if took := time.Since(back); back.IsZero() || took > 5*time.Second {
			t.Errorf("it took %v to get a circuit", took)
		}
	})
}

// TestGuardsResistSilentWalk is TestGuardsResistWalk for an attacker who lets
// connections work for a while and then stalls them. This must not get them further.
func TestGuardsResistSilentWalk(t *testing.T) {
	for _, works := range []time.Duration{0, 5 * time.Second, 90 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			n := newSilentNet(t)
			n.stalled = func(_ [20]byte, age time.Duration) bool { return age >= works }
			most := []int{4, 9, 14}
			if works > 0 {
				most = []int{primaryGuards, primaryGuards, primaryGuards}
			}
			start := time.Now()
			for i, after := range []time.Duration{time.Minute, time.Hour, 24 * time.Hour} {
				n.run(after - time.Since(start))
				if len(n.tried) > most[i] {
					t.Errorf("links work for %v: client connected to %d guards within %v, want at most %d", works, len(n.tried), after, most[i])
				}
			}
			if works > 0 && len(n.used) != primaryGuards {
				t.Errorf("client used %d guards, so this tested nothing", len(n.used))
			}
		})
	}
}

// TestGuardsSilentTogether is about two links to a guard that has a new address. They go
// silent together after a suspend, which is no failure of the new link.
func TestGuardsSilentTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSilentNet(t)
		first, _ := n.circuit()
		opened := time.Now()
		time.Sleep(time.Minute)
		n.silent(first, opened.Add(-time.Hour))
		time.Sleep(time.Second)
		n.silent(first, opened)
		n.mustUse(first)
		n.guards.Silent([20]byte{99}, "192.0.2.1:9001", opened) // Not a guard; must do nothing
	})
}

// TestGuardsSilentAfterSuspends is about a computer that is suspended again soon after each
// use. A test cannot suspend it, so this checks which clock is used. It needs the real
// clock, as the simulated one never has a monotonic reading.
func TestGuardsSilentAfterSuspends(t *testing.T) {
	n := newSilentNet(t)
	first, _ := n.circuit()
	n.silent(first, time.Now())
	if at := n.state(first).silentAt; at.IsZero() || at != at.Round(0) {
		t.Errorf("silence noted at %v, want a time without a monotonic clock reading", at)
	}
}
