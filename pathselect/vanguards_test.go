package pathselect

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

var testGuard = [20]byte{200}

// vanguardNet returns a consensus with the given number of relays that suit every
// position, and testGuard.
func vanguardNet(relays int) *directory.Consensus {
	c := &directory.Consensus{ValidAfter: time.Now(), ValidUntil: time.Now().Add(time.Hour)}
	for i := range relays {
		c.Relays = append(c.Relays, testRelay(byte(i+1), 1000, directory.RelayFlags{Stable: true}))
	}
	c.Relays = append(c.Relays, testRelay(testGuard[0], 1000, directory.RelayFlags{Guard: true, Stable: true}))
	return c
}

// secondHops returns the relays that come second on many circuits, which is all of
// the second layer.
func secondHops(t *testing.T, v *Vanguards, c *directory.Consensus) map[byte]bool {
	t.Helper()
	hops := make(map[byte]bool)
	for range 200 {
		second, _, err := v.Select(c, [20]byte{255}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hops[second.Identity[0]] = true
	}
	return hops
}

// TestVanguardsHideGuard makes circuits to many targets, as a hostile onion service
// can. Only a few relays may ever be next to the guard.
func TestVanguardsHideGuard(t *testing.T) {
	var v Vanguards
	c := vanguardNet(60)
	seconds, thirds := make(map[[20]byte]int), make(map[[20]byte]int)
	for i := range 1000 {
		target := [20]byte{255, byte(i), byte(i >> 8)} // Not in the consensus
		second, third, err := v.Select(c, testGuard, &target)
		if err != nil {
			t.Fatal(err)
		}
		seconds[second.Identity]++
		thirds[third.Identity]++
	}
	if n := len(seconds); n < 3 || n > secondLayerSize { // 3 if the guard is one of them
		t.Errorf("%d relays were next to the guard, want %d", n, secondLayerSize)
	}
	for id, n := range seconds {
		if n < 1000/secondLayerSize/2 {
			t.Errorf("relay %d was next to the guard only %d times", id[0], n)
		}
	}
	if len(thirds) < 50 {
		t.Errorf("only %d relays were used as the third hop, want nearly all", len(thirds))
	}
}

// TestVanguardsPath checks that circuits can always be built, and that the target
// has no other influence on them.
func TestVanguardsPath(t *testing.T) {
	c := vanguardNet(6)
	for i := range c.Relays { // They are all in one network and one family
		c.Relays[i].Address = "10.0.0.1"
		c.Relays[i].FamilyIDs = []string{"ed25519:x"}
	}
	c.Relays = append(c.Relays, testRelay(100, 1<<40, directory.RelayFlags{Stable: true, MiddleOnly: true}))
	var v Vanguards
	for range 50 {
		for i := range c.Relays {
			target := &c.Relays[i].Identity // One of them is the guard
			if i%2 == 0 {
				target = nil
			}
			second, third, err := v.Select(c, testGuard, target)
			if err != nil {
				t.Fatalf("target %v: %v", target, err)
			}
			if third.Flags.MiddleOnly {
				t.Fatal("a relay that must not end a circuit was selected as a possible rendezvous point")
			}
			// A relay cannot extend a circuit to itself or to the relay before it.
			path := [][20]byte{testGuard, second.Identity, third.Identity}
			if target != nil {
				path = append(path, *target)
			}
			for i, id := range path {
				if slices.Contains(path[max(i-2, 0):i], id) {
					t.Fatalf("path %v cannot be built", path)
				}
			}
		}
	}
}

// TestVanguardsRendezvousPoint checks that it is chosen by middle weight, so that it
// is hardly ever an exit.
func TestVanguardsRendezvousPoint(t *testing.T) {
	c := &directory.Consensus{BandwidthWeights: map[string]int64{"Wmm": 10000, "Wmg": 4000, "Wme": 0, "Wmd": 0}}
	for i := range byte(20) {
		c.Relays = append(c.Relays,
			testRelay(i+1, 1000, directory.RelayFlags{Exit: true, Stable: true}),
			testRelay(i+51, 1000, directory.RelayFlags{Guard: true, Stable: true}),
			testRelay(i+101, 1000, directory.RelayFlags{Stable: true}))
	}
	var v Vanguards
	var exits, guards, middles int
	for range 1000 {
		_, third, err := v.Select(c, testGuard, nil)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case third.Flags.Exit:
			exits++
		case third.Flags.Guard:
			guards++
		default:
			middles++
		}
	}
	if exits > 0 || guards < 100 || middles <= guards {
		t.Errorf("rendezvous points: %d exits, %d guards, %d others; want none, some, most", exits, guards, middles)
	}
}

// TestVanguardsLifetime checks that a second-layer relay is kept for 1 to 12 days.
func TestVanguardsLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var v Vanguards
		c := vanguardNet(200)
		type draw struct { // A relay can be drawn again after its time
			id      [20]byte
			expires time.Time
		}
		since := make(map[draw]time.Time)
		replaced := 0
		for start := time.Now(); time.Since(start) < 300*day; time.Sleep(time.Hour) {
			if _, _, err := v.Select(c, testGuard, nil); err != nil {
				t.Fatal(err)
			}
			if n := len(v.secondLayer); n != secondLayerSize {
				t.Fatalf("second layer has %d relays, want %d", n, secondLayerSize)
			}
			current := make(map[draw]time.Time)
			for _, g := range v.secondLayer {
				d := draw{g.relay.Identity, g.expires}
				current[d] = time.Now()
				if first, ok := since[d]; ok {
					current[d] = first
				}
			}
			for d, first := range since {
				if _, ok := current[d]; !ok {
					replaced++
					if age := time.Since(first); age < day || age > 12*day+time.Hour {
						t.Errorf("relay was kept for %v, want 1 to 12 days", age)
					}
				}
			}
			since = current
		}
		if replaced < 50 {
			t.Errorf("only %d relays were replaced in 300 days", replaced)
		}
	})
}

func TestSecondLayerLifetime(t *testing.T) {
	// A time with a monotonic clock reading, which this prints as "m=", would not go on
	// while the computer is suspended.
	var v Vanguards
	if _, _, err := v.Select(vanguardNet(10), testGuard, nil); err != nil {
		t.Fatal(err)
	}
	if s := v.secondLayer[0].expires.String(); strings.Contains(s, "m=") {
		t.Errorf("relay expires at %s", s)
	}

	// The greater of two random times is 1 + 11 * 2/3 days on average.
	var sum time.Duration
	const samples = 5000
	for range samples {
		sum += secondLayerLifetime(&directory.Consensus{})
	}
	if mean := sum / samples; mean < 8*day || mean > 9*day {
		t.Errorf("average lifetime is %.1f days, want 8.3", mean.Hours()/24)
	}
}

// TestVanguardsFollowConsensus checks when a new consensus replaces second-layer
// relays: only those that it does not list as suitable.
func TestVanguardsFollowConsensus(t *testing.T) {
	var v Vanguards
	old := vanguardNet(30)
	before := secondHops(t, &v, old)
	if len(before) != secondLayerSize {
		t.Fatalf("second layer is %v, want %d relays", before, secondLayerSize)
	}

	for name, tc := range map[string]struct {
		change func(*directory.Relay)
		keep   bool
	}{
		"not listed":             {func(r *directory.Relay) { r.Identity = [20]byte{250} }, false},
		"not stable":             {func(r *directory.Relay) { r.Flags.Stable = false }, false},
		"not fast":               {func(r *directory.Relay) { r.Flags.Fast = false }, false},
		"no microdescriptor yet": {func(r *directory.Relay) { r.HasNtorKey = false }, true},
	} {
		before := secondHops(t, &v, v.consensus)
		lost := v.secondLayer[0].relay.Identity
		next := *v.consensus
		next.Relays, next.ValidAfter = slices.Clone(next.Relays), next.ValidAfter.Add(time.Hour)
		i := slices.IndexFunc(next.Relays, func(r directory.Relay) bool { return r.Identity == lost })
		tc.change(&next.Relays[i])

		after := secondHops(t, &v, &next)
		if after[lost[0]] {
			t.Errorf("%s: relay is still used", name)
		}
		for id := range before {
			if id != lost[0] && !after[id] {
				t.Errorf("%s: another relay was replaced too", name)
			}
		}
		kept := slices.ContainsFunc(v.secondLayer, func(g vanguard) bool { return g.relay.Identity == lost })
		if kept != tc.keep || len(v.secondLayer) != secondLayerSize {
			t.Errorf("%s: relay kept = %v, want %v; second layer has %d relays", name, kept, tc.keep, len(v.secondLayer))
		}

		// It can still be used when its microdescriptor arrives. Being listed as
		// suitable again does not bring one back that was replaced.
		restored := next
		restored.Relays, restored.ValidAfter = slices.Clone(old.Relays), next.ValidAfter.Add(time.Hour)
		if after := secondHops(t, &v, &restored); len(after) != secondLayerSize || tc.keep && !after[lost[0]] {
			t.Errorf("%s: second layer is %v after the relay was back", name, after)
		}
	}

	// A circuit that was begun earlier can still have the old consensus.
	layer := slices.Clone(v.secondLayer)
	stale := vanguardNet(0)
	stale.ValidAfter = old.ValidAfter.Add(-time.Hour)
	if _, err := v.selectSecond(stale, nil); err != nil {
		t.Error(err)
	}
	if !slices.Equal(layer, v.secondLayer) {
		t.Error("an older consensus changed the second layer")
	}
}

// TestVanguardsPreferWorking checks that relays which failed are used less for a while,
// but not replaced.
func TestVanguardsPreferWorking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var v Vanguards
		c := vanguardNet(30)
		all := secondHops(t, &v, c)
		var ids []byte
		for id := range all {
			ids = append(ids, id)
		}
		for i, id := range ids {
			v.Failed([20]byte{id})
			hops := secondHops(t, &v, c)
			if i < len(ids)-1 && (hops[id] || len(hops) != len(ids)-1-i) {
				t.Errorf("client uses %v after %v of %v have failed", hops, ids[:i+1], ids)
			}
			if i == len(ids)-1 && len(hops) != len(ids) {
				t.Errorf("client uses %v after all of %v have failed, want all", hops, ids)
			}
		}
		v.Failed([20]byte{99}) // Not in the second layer

		time.Sleep(avoidSecondLayer)
		v.Failed([20]byte{ids[0]})
		if hops := secondHops(t, &v, c); hops[ids[0]] || len(hops) != len(ids)-1 {
			t.Errorf("client uses %v an hour later, want all of %v but the first", hops, ids)
		}
	})
}

func TestVanguardsParams(t *testing.T) {
	c := vanguardNet(30)
	c.Params = map[string]int64{"guard-hs-l2-number": 7, "guard-hs-l2-lifetime-min": 100, "guard-hs-l2-lifetime-max": 200}
	var v Vanguards
	if n := len(secondHops(t, &v, c)); n != 7 {
		t.Errorf("second layer has %d relays, want 7", n)
	}
	for range 100 {
		if d := secondLayerLifetime(c); d < 100*time.Second || d > 200*time.Second {
			t.Fatalf("lifetime is %v, want 100 to 200 seconds", d)
		}
	}
	// Values that make no sense must do no harm.
	c.Params = map[string]int64{"guard-hs-l2-number": -1, "guard-hs-l2-lifetime-min": 500, "guard-hs-l2-lifetime-max": 200}
	if d := secondLayerLifetime(c); d != 500*time.Second {
		t.Errorf("lifetime is %v if the maximum is below the minimum, want the minimum", d)
	}
	if n := len(secondHops(t, new(Vanguards), c)); n != 1 {
		t.Errorf("second layer has %d relays, want 1", n)
	}
}

func TestVanguardsSmallNetwork(t *testing.T) {
	c := vanguardNet(2)
	if n := len(secondHops(t, new(Vanguards), c)); n != 3 {
		t.Errorf("second layer has %d relays, want all 3", n)
	}
	for i := range c.Relays {
		c.Relays[i].Flags.Stable = false
	}
	if second, _, err := new(Vanguards).Select(c, testGuard, nil); err == nil {
		t.Errorf("selected relay %d, which is not stable", second.Identity[0])
	}
}

func TestVanguardsConcurrentUse(t *testing.T) {
	var v Vanguards
	c := vanguardNet(30)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			next := *c
			next.ValidAfter = c.ValidAfter.Add(time.Duration(i%2) * time.Hour)
			for range 50 {
				if _, _, err := v.Select(&next, testGuard, nil); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if n := len(v.secondLayer); n != secondLayerSize {
		t.Errorf("second layer has %d relays, want %d", n, secondLayerSize)
	}
}

// TestVanguardsPreferFast checks that a relay is used less only while a circuit takes long
// to be extended to it.
func TestVanguardsPreferFast(t *testing.T) {
	var v Vanguards
	c := vanguardNet(30)
	all := secondHops(t, &v, c)
	for id := range all {
		relay := [20]byte{id}
		v.Slow(relay, 1)
		v.Slow(relay, 1)
		v.Slow(relay, -1)
		if hops := secondHops(t, &v, c); hops[id] || len(hops) != len(all)-1 {
			t.Errorf("client uses %v while %d is slow, want the others of %v", hops, id, all)
		}
		v.Slow(relay, -1)
		if hops := secondHops(t, &v, c); len(hops) != len(all) {
			t.Errorf("client uses %v after %d was slow, want all of %v", hops, id, all)
		}
	}
}
