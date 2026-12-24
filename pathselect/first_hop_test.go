package pathselect

import (
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// newDualNet returns a guardNet for a client that can use IPv6. All guards have an IPv6
// address, except those at the given places of the client's sample.
func newDualNet(t *testing.T, without ...int) *guardNet {
	n := newGuardNet(t, 100)
	n.guards.OverIPv6 = func() bool { return n.overIPv6 }
	if err := n.guards.update(n.consensus, time.Now()); err != nil {
		t.Fatal(err)
	}
	for i := range n.consensus.Relays {
		r := &n.consensus.Relays[i]
		if !slices.Contains(without, slices.Index(n.sampled(), r.Identity)) {
			r.IPv6, r.IPv6ORPort = netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::1", i+1)), 443
		}
	}
	return n
}

func TestGuardAddress(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::1")
	for name, test := range map[string]struct {
		relay            *directory.Relay
		overIPv4, onIPv6 string // "" if there is no address to connect to
	}{
		"both":              {&directory.Relay{Address: "192.0.2.1", ORPort: 9001, IPv6: ip, IPv6ORPort: 443}, "192.0.2.1:9001", "[2001:db8::1]:443"},
		"only IPv4":         {&directory.Relay{Address: "192.0.2.1", ORPort: 9001}, "192.0.2.1:9001", ""},
		"only IPv6":         {&directory.Relay{IPv6: ip, IPv6ORPort: 443}, "", "[2001:db8::1]:443"},
		"no ports":          {&directory.Relay{Address: "192.0.2.1", IPv6: ip}, "", ""},
		"IPv6 in its place": {&directory.Relay{Address: "::1", ORPort: 9001}, "", ""},
		"not listed":        {nil, "", ""},
	} {
		for overIPv6, want := range map[bool]string{false: test.overIPv4, true: test.onIPv6} {
			s, got := &Guards{overIPv6: overIPv6}, ""
			if s.reachable(&guard{relay: test.relay}) {
				got = s.address(test.relay).String()
			}
			if got != want {
				t.Errorf("%s, over IPv6: %v: got %q, want %q", name, overIPv6, got, want)
			}
		}
	}
}

// TestGuardsMoveBetweenNetworks is about a computer that is on another network every few
// hours. It must have the same guard on each network at once, and never collect more.
func TestGuardsMoveBetweenNetworks(t *testing.T) {
	for _, tc := range []struct {
		without  []int // Places of the guards without an IPv6 address
		overIPv6 bool  // At first
		guards   []int // Places of those that the client must use, over IPv4 and over IPv6
	}{
		{nil, false, []int{0, 0}},
		{[]int{0}, false, []int{0, 1}},
		{[]int{0, 1, 2, 3, 4}, false, []int{0, 5}},
		{[]int{0, 1}, true, []int{2, 2}}, // It was the first one to be used
	} {
		synctest.Test(t, func(t *testing.T) {
			n := newDualNet(t, tc.without...)
			var log strings.Builder
			n.guards.Logger = slog.New(slog.NewTextHandler(&log, nil))
			sample := n.sampled()
			n.overIPv6 = tc.overIPv6
			changes, last := 0, false
			for move := range 200 {
				if n.overIPv6 != last {
					changes++
				}
				last = n.overIPv6
				want := sample[tc.guards[0]]
				if n.overIPv6 {
					want = sample[tc.guards[1]]
				}
				for range 3 {
					n.mustUse(want)
				}
				time.Sleep(rand.N(6 * time.Hour))
				n.renewConsensus()
				if move%20 == 19 {
					n.restart()
					last = false
				}
				n.overIPv6 = rand.N(2) == 0
			}
			if want := len(slices.Compact(tc.guards)); len(n.tried) != want {
				t.Errorf("without IPv6: %v: client connected to %d guards, want %d", tc.without, len(n.tried), want)
			}
			if got := strings.Count(log.String(), "connecting to entry guards over"); got != changes {
				t.Errorf("client logged %d changes between IPv4 and IPv6, want %d", got, changes)
			}
		})
	}
}

// TestGuardsFreeWithoutIPv4 checks that without IPv4, the first three guards that have an
// IPv6 address take the place of the first three.
func TestGuardsFreeWithoutIPv4(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newDualNet(t, 0, 1, 2, 4)
		n.overIPv6 = true
		reachable := [][20]byte{n.sampled()[3], n.sampled()[5], n.sampled()[6]}
		n.works = func([20]byte) bool { return false }
		n.keepConnecting(newGuardDelay - time.Second)
		if !slices.Equal(n.tried, reachable) {
			t.Errorf("client tried %x, want the first three with IPv6 %x", n.tried, reachable)
		}
		n.keepConnecting(5 * time.Second)
		if len(n.tried) != 4 || n.tried[3] != n.sampled()[7] {
			t.Errorf("client tried %x, want the next one with IPv6 after %v", n.tried, newGuardDelay)
		}
	})
}

// TestGuardsSampleWithoutIPv4 checks that the client draws no more guards because few of its
// guards have an IPv6 address, and that it only uses those that have one.
func TestGuardsSampleWithoutIPv4(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newGuardNet(t, 400) // Enough for a larger sample
		n.guards.OverIPv6 = func() bool { return n.overIPv6 }
		n.connect(&exit)
		before := n.sampled()
		last := n.relay(before[len(before)-1])
		last.IPv6, last.IPv6ORPort = netip.MustParseAddr("2001:db8::1"), 443

		n.overIPv6 = true
		n.mustUse(last.Identity)
		if after := n.sampled(); len(after) != minSample || slices.ContainsFunc(after, func(id [20]byte) bool { return !slices.Contains(before, id) }) {
			t.Errorf("the sample was %x, and is %x without IPv4", before, after)
		}
		n.works = func([20]byte) bool { return false }
		n.keepConnecting(day)
		if len(n.guards.sample) != minSample || len(n.tried) != 2 {
			t.Errorf("client has a sample of %d and connected to %d guards, want %d and 2", len(n.guards.sample), len(n.tried), minSample)
		}
	})
}

// TestGuardsBrokenIPv4 checks that a client with a route for IPv4 never connects over IPv6,
// even if nothing gets through for days. connect checks the address.
func TestGuardsBrokenIPv4(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newDualNet(t)
		n.connect(&exit)
		n.works = func([20]byte) bool { return false }
		n.timeout = 10 * time.Second
		n.keepConnecting(3 * day)
		if len(n.tried) < primaryGuards {
			t.Errorf("client tried %d guards", len(n.tried))
		}
	})
}

// TestGuardsResistWalkBetweenNetworks is TestGuardsResistWalk for an attacker who also
// decides whether there is IPv4, and can change that at any time. Over each version of IP,
// the client keeps to the same limits, and it goes through the same guards in the same order.
// So the only ones to add are those among the first guards that have no IPv6 address.
func TestGuardsResistWalkBetweenNetworks(t *testing.T) {
	for _, workOnce := range []bool{false, true} {
		for _, every := range []time.Duration{0, 5 * time.Second, 40 * time.Second, 10 * time.Minute, 5 * time.Hour} {
			synctest.Test(t, func(t *testing.T) {
				without := []int{0, 1, 2, 6, 9, 12}
				n := newDualNet(t, without...)
				n.overIPv6 = true
				used := make(map[[20]byte]bool)
				n.works = func(id [20]byte) bool { return workOnce && !used[id] }
				start := time.Now()
				for _, tc := range []struct {
					after time.Duration
					most  int
				}{{29 * time.Second, 3}, {time.Minute, 4}, {time.Hour, 9}, {24 * time.Hour, 14}} {
					for time.Since(start) < tc.after {
						if every > 0 { // Otherwise there is never any IPv4
							n.overIPv6 = int(time.Since(start)/every)%2 == 0
						}
						if id, ok := n.connect(&exit); ok {
							used[id] = true
						}
						time.Sleep(max(500*time.Millisecond, tc.after/1000))
					}
					most := tc.most
					for _, place := range without {
						if every > 0 && place < tc.most {
							most++
						}
					}
					if len(n.tried) > most {
						t.Errorf("each guard works once: %v, IPv4 comes or goes every %v: client connected to %d guards within %v, want at most %d",
							workOnce, every, len(n.tried), tc.after, most)
					}
					n.renewConsensus()
				}
			})
		}
	}
}

// TestGuardsForgetOtherNetwork checks that what happened over one version of IP does not
// count over the other.
func TestGuardsForgetOtherNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newDualNet(t)
		first, second := n.sampled()[0], n.sampled()[1]
		for _, overIPv6 := range []bool{false, true, false, true} {
			n.overIPv6 = overIPv6
			n.works = func([20]byte) bool { return true }
			n.mustUse(first)

			// It fails for a day, so that the client leaves it alone for a long time. The day
			// ends when it has just failed, as the client may turn to it at any time before.
			n.works = func(id [20]byte) bool { return id != first }
			for start := time.Now(); ; time.Sleep(time.Minute) {
				n.renewConsensus()
				if id, _ := n.connect(&exit); id == first && time.Since(start) > day {
					break
				}
			}
			n.works = func([20]byte) bool { return true }
			n.mustUse(second)
		}
	})
}

// TestGuardsIgnoreLateReports is about reports from the network that the client was on before.
func TestGuardsIgnoreLateReports(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newDualNet(t)
		n.mustUse(n.sampled()[0])
		for _, overIPv6 := range []bool{true, false} {
			hop, err := n.guards.Select(n.consensus, &exit)
			if err != nil {
				t.Fatal(err)
			}
			began := time.Now()
			time.Sleep(time.Second)
			n.overIPv6 = overIPv6
			n.mustUse(hop.Identity)

			before := *n.guards.find(hop.Identity)
			n.guards.Failed(hop, began)
			n.guards.Silent(hop.Identity, hop.Addr.String(), began)
			n.guards.Silent(hop.Identity, hop.Addr.String(), began)
			time.Sleep(time.Second)
			if !n.guards.Succeeded(hop) {
				t.Errorf("over IPv6: %v: client does not use a circuit that works", overIPv6)
			}
			if after := *n.guards.find(hop.Identity); after != before {
				t.Errorf("over IPv6: %v: late reports changed the guard from %+v to %+v", overIPv6, before, after)
			}
		}
	})
}

// TestGuardsNewAddress checks that a failing guard gets another try when its address in the
// consensus changes, but only if that is the one that the client uses.
func TestGuardsNewAddress(t *testing.T) {
	for _, overIPv6 := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			n := newDualNet(t)
			n.overIPv6 = overIPv6
			first, second := n.sampled()[0], n.sampled()[1]
			n.mustUse(first)
			n.works = func(id [20]byte) bool { return id != first }
			for id := second; id != first || n.guards.find(first).retryDelay < 10*time.Minute; time.Sleep(time.Second) {
				id, _ = n.connect(&exit)
				n.renewConsensus()
			}
			n.works = func([20]byte) bool { return true }

			n.replaceConsensus(func() {
				if overIPv6 {
					n.relay(first).ORPort++
				} else {
					n.relay(first).IPv6ORPort++
				}
			})
			n.mustUse(second)
			time.Sleep(time.Second)
			n.replaceConsensus(func() {
				if overIPv6 {
					n.relay(first).IPv6ORPort++
				} else {
					n.relay(first).ORPort++
				}
			})
			n.mustUse(first)
		})
	}
}
