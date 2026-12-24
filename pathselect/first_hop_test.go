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

var (
	onlyIPv4 = Routes{IPv4: true}
	onlyIPv6 = Routes{IPv6: true}
	bothIPs  = Routes{IPv4: true, IPv6: true}
)

// newDualNet returns a guardNet for a computer that can have IPv4 and IPv6. All guards have
// an IPv6 address, except those at the given places of the client's sample.
func newDualNet(t *testing.T, without ...int) *guardNet {
	n := newGuardNet(t, 100)
	n.routes = bothIPs
	n.guards.Routes = func() Routes { return n.routes }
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

// mustUseOver is mustUse with the version of IP that the client must connect over.
func (n *guardNet) mustUseOver(want [20]byte, version ipVersion) {
	n.t.Helper()
	n.mustUse(want)
	if n.version != version {
		n.t.Fatalf("client connected to %x over %v, want %v", want[:2], n.version, version)
	}
}

func TestFirstHopAddress(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::1")
	ipv4Only := directory.Relay{Address: "192.0.2.1", ORPort: 9001}
	both := directory.Relay{Address: "192.0.2.1", ORPort: 9001, IPv6: ip, IPv6ORPort: 443}
	ipv6Only := directory.Relay{IPv6: ip, IPv6ORPort: 443}
	for _, test := range []struct {
		name   string
		relay  *directory.Relay
		routes Routes
		want   string // "" if there is no address to connect to
	}{
		{"IPv4", &ipv4Only, bothIPs, "192.0.2.1:9001"},
		{"both", &both, bothIPs, "192.0.2.1:9001"},
		{"IPv6", &ipv6Only, bothIPs, "[2001:db8::1]:443"},
		{"IPv4 on a network without IPv4", &ipv4Only, onlyIPv6, ""},
		{"both on a network without IPv4", &both, onlyIPv6, "[2001:db8::1]:443"},
		{"both on a network without IPv6", &both, onlyIPv4, "192.0.2.1:9001"},
		{"IPv6 on a network without IPv6", &ipv6Only, onlyIPv4, ""},
		{"IPv4 without a port", &directory.Relay{Address: "192.0.2.1", IPv6: ip, IPv6ORPort: 443}, bothIPs, "[2001:db8::1]:443"},
		{"IPv6 without a port", &directory.Relay{IPv6: ip}, bothIPs, ""},
		{"not an IPv4 address", &directory.Relay{Address: "::1", ORPort: 9001}, bothIPs, ""},
		{"none", &directory.Relay{}, bothIPs, ""},
		{"not listed", nil, bothIPs, ""},
	} {
		w, ok := (&Guards{routes: test.routes}).usual(&guard{relay: test.relay})
		got := ""
		if ok {
			got = address(test.relay, w.version).String()
		}
		if got != test.want {
			t.Errorf("%s: got %q, want %q", test.name, got, test.want)
		}
	}
}

// TestGuardsMoveBetweenNetworks is about a computer that is on another network every few
// hours. It must have the same guard on each network at once, and never collect more.
func TestGuardsMoveBetweenNetworks(t *testing.T) {
	for _, tc := range []struct {
		without []int // Places of the guards without an IPv6 address
		start   Routes
		guards  [2]int // Places of those that the client must use, over IPv4 and over IPv6
	}{
		{nil, bothIPs, [2]int{0, 0}},
		{[]int{0}, bothIPs, [2]int{0, 1}},
		{[]int{0, 1, 2, 3, 4}, onlyIPv4, [2]int{0, 5}},
		{[]int{0, 1}, onlyIPv6, [2]int{2, 2}}, // It was the first one to be used
	} {
		synctest.Test(t, func(t *testing.T) {
			n := newDualNet(t, tc.without...)
			var log strings.Builder
			n.guards.Logger = slog.New(slog.NewTextHandler(&log, nil))
			sample := n.sampled()
			n.routes = tc.start
			changes, last := 0, ipv4
			for move := range 200 {
				version := ipv4
				if !n.routes.IPv4 {
					version = ipv6
				}
				if version != last {
					changes++
				}
				last = version
				for range 3 {
					n.mustUseOver(sample[tc.guards[version]], version)
				}
				time.Sleep(rand.N(6 * time.Hour))
				n.renewConsensus()
				if move%20 == 19 {
					n.restart()
					last = ipv4
				}
				n.routes = []Routes{onlyIPv4, onlyIPv6, bothIPs}[rand.N(3)]
			}
			if want := len(slices.Compact(tc.guards[:])); len(n.tried) != want {
				t.Errorf("without IPv6: %v: client connected to %d guards, want %d", tc.without, len(n.tried), want)
			}
			if got := strings.Count(log.String(), "entry guards are now reached over"); got != changes {
				t.Errorf("client logged %d changes between IPv4 and IPv6, want %d", got, changes)
			}
		})
	}
}

// TestGuardsAfterOutageWithoutIPv4 is about a computer on a network without IPv4 that sleeps
// for a while. Without any network, the client tries IPv4.
func TestGuardsAfterOutageWithoutIPv4(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newDualNet(t, 0)
		n.connect(&exit)
		first, second := n.sampled()[0], n.sampled()[1]
		for _, outage := range []time.Duration{time.Second, 20 * time.Second, 5 * time.Minute, 3 * day} {
			for _, version := range []ipVersion{ipv6, ipv4} {
				want := [2][20]byte{first, second}[version]
				n.routes = Routes{IPv4: version == ipv4, IPv6: true}
				n.mustUseOver(want, version)
				n.routes = Routes{}
				n.keepConnecting(outage)
				n.renewConsensus()
				n.routes = Routes{IPv4: version == ipv4, IPv6: true}
				back := time.Now()
				if _, used := n.keepConnecting(time.Minute); !used || time.Since(back) > outageRetry+time.Second {
					t.Errorf("%v: after %v offline, it took %v to get a circuit", version, outage, time.Since(back))
				}
				n.keepConnecting(time.Second)
				time.Sleep(time.Second)
				n.mustUseOver(want, version)
			}
		}
		for _, id := range n.tried {
			if !slices.Contains(n.sampled()[:primaryGuards], id) {
				t.Errorf("client connected to the new guard %x", id[:2])
			}
		}
	})
}

// TestGuardsAfterOutageOfBoth is TestGuardsAfterOutage for a computer with both. The client
// must be back on IPv4 at once, even if the first address to work again is an IPv6 one.
func TestGuardsAfterOutageOfBoth(t *testing.T) {
	overIPv6 := 0
	for i := range 30 {
		synctest.Test(t, func(t *testing.T) {
			n := newDualNet(t)
			first, _ := n.connect(&exit)
			known := n.sampled()[:primaryGuards]
			n.broken = [2]bool{true, true}
			n.keepConnecting(time.Minute + time.Duration(i)*2300*time.Millisecond)

			n.broken = [2]bool{}
			back := time.Now()
			id, used := n.keepConnecting(time.Minute)
			if wait := time.Since(back); !used || wait > outageRetry+time.Second {
				t.Errorf("after an outage, it took %v to get a circuit", wait)
			}
			if !slices.Contains(known, id) {
				t.Error("client used a new guard after an outage")
			}
			if n.version == ipv6 {
				overIPv6++
			}
			n.keepConnecting(time.Second)
			time.Sleep(time.Second)
			n.mustUseOver(first, ipv4)
		})
	}
	if overIPv6 == 0 {
		t.Error("no address to work again was an IPv6 one, so this tested only half")
	}
}

// TestGuardsFreeWithoutIPv4 checks that without IPv4, the first three guards that have an
// IPv6 address take the place of the first three.
func TestGuardsFreeWithoutIPv4(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newDualNet(t, 0, 1, 2, 4)
		n.routes = onlyIPv6
		third := n.sampled()[6]
		n.works = func(id [20]byte) bool { return id == third }
		if id, used := n.keepConnecting(5 * time.Second); !used || id != third {
			t.Errorf("client uses %x (%v), want its third guard with IPv6 %x at once", id[:2], used, third[:2])
		}
	})
}

// TestGuardsBrokenIPv4 is about a computer with both, where nothing gets through over IPv4.
// The client must use its guards over IPv6, and notice when IPv4 is back.
func TestGuardsBrokenIPv4(t *testing.T) {
	for _, without := range [][]int{nil, {0}, {0, 1}} {
		for _, broken := range []time.Duration{2 * time.Minute, time.Hour, 2 * day} {
			synctest.Test(t, func(t *testing.T) {
				n := newDualNet(t, without...)
				n.connect(&exit)
				first, want := n.sampled()[0], n.sampled()[len(without)]
				n.timeout = 10 * time.Second
				n.broken[ipv4] = true

				start := time.Now()
				id, used := n.keepConnecting(time.Minute)
				if took := time.Since(start); !used || id != want || n.version != ipv6 || took > 35*time.Second {
					t.Fatalf("after %v, client uses %x over %v (%v), want %x over IPv6 within 35s", took, id[:2], n.version, used, want[:2])
				}
				attempts := 0
				for time.Since(start) < broken {
					time.Sleep(10 * time.Second)
					n.renewConsensus()
					if _, used := n.connect(&exit); !used {
						// It must not fail for each guard in turn, as that would take too long.
						attempts++
						n.mustUseOver(want, ipv6)
					}
				}
				if attempts > 400 {
					t.Errorf("client tried IPv4 %d times in %v", attempts, broken)
				}
				if len(n.tried) > primaryGuards {
					t.Errorf("client connected to %d guards", len(n.tried))
				}

				n.broken[ipv4] = false
				back := time.Now()
				for id != first || n.version != ipv4 {
					time.Sleep(10 * time.Second)
					n.renewConsensus()
					id, _ = n.connect(&exit)
					if time.Since(back) > 6*time.Hour {
						t.Fatal("client did not return to its first guard")
					}
				}
			})
		}
	}
}

// TestGuardsReturnTogether checks that the client is back on its first guard at once when
// another one shows that IPv4 works again, although it takes long until each is due.
func TestGuardsReturnTogether(t *testing.T) {
	for range 10 { // The waits are random, and so is the guard that is due first
		synctest.Test(t, func(t *testing.T) {
			n := newDualNet(t)
			n.connect(&exit)
			first := n.sampled()[0]
			n.broken[ipv4] = true
			for start := time.Now(); time.Since(start) < day; time.Sleep(time.Minute) {
				n.connect(&exit)
				n.renewConsensus()
			}
			n.broken[ipv4] = false
			for n.version = ipv6; n.version != ipv4; time.Sleep(time.Minute) {
				n.connect(&exit)
				n.renewConsensus()
			}
			n.mustUseOver(first, ipv4)
		})
	}
}

// TestGuardsBrokenIPv6 checks that nothing changes for a computer with IPv4 because it also
// has IPv6, even if that does not work and some guards do not either.
func TestGuardsBrokenIPv6(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newDualNet(t)
		n.connect(&exit)
		known := n.sampled()[:primaryGuards]
		n.timeout = 10 * time.Second
		n.broken[ipv6] = true
		for working := primaryGuards - 1; working >= 0; working-- {
			n.works = func(id [20]byte) bool { return !slices.Contains(known, id) || slices.Index(known, id) >= working }
			for start := time.Now(); time.Since(start) < day; time.Sleep(time.Minute) {
				n.renewConsensus()
				if n.connect(&exit); n.version != ipv4 {
					t.Fatalf("client uses IPv6 although guard %d works over IPv4", working+1)
				}
			}
		}

		// Without IPv6, the client would try IPv4 every 10 seconds. One attempt over IPv6
		// may come in between.
		for i := range 20 {
			n.works = func([20]byte) bool { return false }
			n.keepConnecting(time.Hour + time.Duration(i)*2300*time.Millisecond)
			n.works = func([20]byte) bool { return true }
			n.renewConsensus()
			back := time.Now()
			_, used := n.keepConnecting(time.Hour)
			if wait := time.Since(back); !used || wait > outageRetry+n.timeout+time.Second {
				t.Errorf("after an outage, it took %v to get a circuit", wait)
			}
			n.keepConnecting(time.Second)
			time.Sleep(time.Second)
			n.mustUseOver(known[0], ipv4)
		}
	})
}

// TestGuardsRememberFailures checks that the client does not forget that its first guard is
// dead when IPv6 comes or goes, or when there is no network for a moment.
func TestGuardsRememberFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newDualNet(t)
		n.connect(&exit)
		first := n.sampled()[0]
		attempts := 0
		n.works = func(id [20]byte) bool {
			if id == first {
				attempts++
			}
			return id != first
		}
		for i := range 24 * 60 {
			n.routes = []Routes{onlyIPv4, bothIPs}[i%2]
			n.connect(&exit)
			time.Sleep(time.Minute)
			n.renewConsensus()
		}
		if attempts > 400 { // as in TestGuardsUseNextWhileFirstFails
			t.Errorf("client tried its first guard %d times in the day that it was down", attempts)
		}

		for id := first; id != first || n.state(first).retryDelay < 10*time.Minute; time.Sleep(time.Minute) {
			id, _ = n.connect(&exit)
		}
		n.routes = Routes{}
		if id, _ := n.connect(&exit); id == ([20]byte{}) || n.version != ipv4 {
			t.Error("without a network, client should try IPv4, so that the user learns why it fails")
		}
		n.routes = bothIPs
		attempts = 0
		for range 5 {
			n.connect(&exit)
		}
		if attempts > 0 {
			t.Error("client tried its dead guard because the network was gone for a moment")
		}
	})
}

// TestGuardsResistWalkBetweenNetworks is TestGuardsResistWalk for an attacker who also
// decides whether there is IPv4 or IPv6, and can change that at any time. Over each of them,
// the client keeps to the same limits, and it goes through the same guards in the same order.
// So the only ones to add are those among the first guards that have no IPv6 address.
func TestGuardsResistWalkBetweenNetworks(t *testing.T) {
	for _, workOnce := range []bool{false, true} {
		for _, routes := range [][]Routes{
			{onlyIPv6}, {bothIPs}, {onlyIPv4, onlyIPv6}, {bothIPs, onlyIPv6}, {onlyIPv4, bothIPs, onlyIPv6, {}},
		} {
			for _, every := range []time.Duration{5 * time.Second, 40 * time.Second, 10 * time.Minute, 5 * time.Hour} {
				synctest.Test(t, func(t *testing.T) {
					without := []int{0, 1, 2, 6, 9, 12}
					n := newDualNet(t, without...)
					used := make(map[[20]byte]bool)
					n.works = func(id [20]byte) bool { return workOnce && !used[id] }
					start := time.Now()
					for _, tc := range []struct {
						after time.Duration
						most  int
					}{{29 * time.Second, 3}, {time.Minute, 4}, {time.Hour, 9}, {24 * time.Hour, 14}} {
						for time.Since(start) < tc.after {
							n.routes = routes[int(time.Since(start)/every)%len(routes)]
							if id, ok := n.connect(&exit); ok {
								used[id] = true
							}
							time.Sleep(max(500*time.Millisecond, tc.after/1000))
						}
						most := tc.most
						for _, place := range without {
							if len(routes) > 1 && place < tc.most {
								most++
							}
						}
						if len(n.tried) > most {
							t.Errorf("each guard works once: %v, routes %v change every %v: client connected to %d guards within %v, want at most %d",
								workOnce, routes, every, len(n.tried), tc.after, most)
						}
						n.renewConsensus()
					}
				})
			}
		}
	}
}

// TestGuardsBothFail checks that the client connects to a new guard only when those that it
// knows have been failing for a while, over IPv4 and over IPv6.
func TestGuardsBothFail(t *testing.T) {
	for _, tc := range []struct{ timeout, pause time.Duration }{
		{0, time.Second / 2}, {10 * time.Second, time.Second / 2}, {10 * time.Second, time.Minute},
	} {
		synctest.Test(t, func(t *testing.T) {
			n := newDualNet(t, 1)
			n.timeout = tc.timeout
			n.works = func([20]byte) bool { return false }
			type address struct {
				id      [20]byte
				version ipVersion
			}
			failing := make(map[address]time.Time)
			for began := time.Now(); ; began = time.Now() {
				id, _ := n.connect(&exit)
				if id != ([20]byte{}) && !slices.Contains(n.sampled()[:primaryGuards], id) {
					if len(failing) != 2*primaryGuards-1 {
						t.Errorf("%+v: client turned to a new guard after %d addresses of those it knows failed, want all 5", tc, len(failing))
					}
					for tried, since := range failing {
						if wait := began.Sub(since); wait < newGuardDelay {
							t.Errorf("%+v: client turned to a new guard %v after %x failed over %v", tc, wait, tried.id[:2], tried.version)
						}
					}
					return
				}
				if tried := (address{id, n.version}); id != ([20]byte{}) && failing[tried].IsZero() {
					failing[tried] = time.Now()
				}
				time.Sleep(tc.pause)
			}
		})
	}
}

// TestGuardsNewGuardNotNeeded is about a new guard that is the first to work after an outage.
// The client must use one that it knows, although these only work over IPv6 now.
func TestGuardsNewGuardNotNeeded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newDualNet(t, 0)
		n.connect(&exit)
		known := n.sampled()[:primaryGuards]
		isNew := false
		n.works = func(id [20]byte) bool {
			if !slices.Contains(known, id) && n.version == ipv4 {
				isNew = true
			}
			return isNew && (!slices.Contains(known, id) || n.version == ipv6)
		}
		for !isNew {
			n.connect(&exit)
			time.Sleep(500 * time.Millisecond)
		}
		if id, used := n.keepConnecting(time.Minute); !used || id != known[1] || n.version != ipv6 {
			t.Errorf("client uses %x over %v (%v), want %x over IPv6", id[:2], n.version, used, known[1][:2])
		}
	})
}

// TestGuardsNewGuardOverIPv6 is about a client whose known guards have no IPv6 address, on a
// computer with both where IPv4 fails. It needs a new guard, but only if IPv4 stays broken.
func TestGuardsNewGuardOverIPv6(t *testing.T) {
	for _, outage := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			n := newDualNet(t, 0, 1, 2)
			n.connect(&exit)
			known := n.sampled()[:primaryGuards]
			n.broken = [2]bool{true, true}
			for n.connect(&exit); n.version != ipv6; n.connect(&exit) { // It turns to a new guard
				time.Sleep(time.Second)
			}
			n.broken = [2]bool{!outage, false}

			start := time.Now()
			id, used := n.keepConnecting(30 * time.Minute)
			if slices.Contains(known, id) != outage || !used {
				t.Errorf("IPv4 back: %v: client uses %x (%v)", outage, id[:2], used)
			}
			if took := time.Since(start); took > 11*time.Minute {
				t.Errorf("IPv4 back: %v: it took %v to get a circuit", outage, took)
			}
		})
	}
}

// TestGuardsFailOverOneVersion is about a guard of which one address does not work.
func TestGuardsFailOverOneVersion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newDualNet(t)
		n.connect(&exit)
		first, second := n.sampled()[0], n.sampled()[1]
		n.routes = onlyIPv6
		for range 24 * 60 {
			if hop, err := n.guards.Select(n.consensus, &exit); err != nil {
				t.Fatal(err)
			} else if hop.Identity == first {
				n.guards.Failed(hop, time.Now())
			}
			n.connect(&exit)
			time.Sleep(time.Minute)
			n.renewConsensus()
		}
		n.works = func(id [20]byte) bool { return id != first }
		n.connect(&exit)
		n.mustUseOver(second, ipv6)
		n.works = func([20]byte) bool { return true }
		n.routes = bothIPs
		n.mustUseOver(first, ipv4)

		// Only the link over IPv6 goes silent.
		for range 2 {
			opened := time.Now()
			time.Sleep(time.Second)
			n.guards.Silent(first, n.relay(first).IPv6AddrPort().String(), opened)
		}
		n.mustUseOver(first, ipv4)

		// A new IPv6 address is worth another try, but no reason to try the old IPv4 one.
		n.routes = onlyIPv6
		n.works = func(id [20]byte) bool { return id != first }
		n.connect(&exit)
		n.mustUseOver(second, ipv6)
		n.works = func([20]byte) bool { return true }
		n.replaceConsensus(func() { n.relay(first).IPv6ORPort++ })
		n.mustUseOver(first, ipv6)
	})
}

// TestGuardsWithOnlyIPv6Addresses is for bridges, which unlike relays may have only an IPv6
// address. Where there is a route for both, they are as good as others.
func TestGuardsWithOnlyIPv6Addresses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newDualNet(t)
		first, second := n.sampled()[0], n.sampled()[1]
		n.relay(first).Address = ""
		n.mustUseOver(first, ipv6)
		n.routes = onlyIPv4
		n.mustUseOver(second, ipv4)
		n.routes = bothIPs
		n.mustUseOver(first, ipv6)
	})
}
