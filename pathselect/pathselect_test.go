package pathselect

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/cvsouth/tor-go/directory"
)

func testConsensus() *directory.Consensus {
	c := &directory.Consensus{
		BandwidthWeights: map[string]int64{
			"Wgg": 5869, "Wgd": 5869, "Wgm": 5869,
			"Wmg": 4131, "Wmm": 10000, "Wme": 10000, "Wmd": 4131,
			"Wee": 10000, "Weg": 10000, "Wed": 10000, "Wem": 10000,
		},
	}

	// Guard+Exit relay
	r1 := directory.Relay{
		Nickname:   "GuardExit1",
		Address:    "1.2.3.4",
		ORPort:     9001,
		Bandwidth:  5000,
		HasNtorKey: true,
	}
	r1.Identity = [20]byte{1}
	r1.Flags.Guard = true
	r1.Flags.Exit = true
	r1.Flags.Fast = true
	r1.Flags.Running = true
	r1.Flags.Valid = true

	// Guard-only relay
	r2 := directory.Relay{
		Nickname:   "Guard2",
		Address:    "5.6.7.8",
		ORPort:     443,
		Bandwidth:  3000,
		HasNtorKey: true,
	}
	r2.Identity = [20]byte{2}
	r2.Flags.Guard = true
	r2.Flags.Fast = true
	r2.Flags.Running = true
	r2.Flags.Valid = true

	// Middle relay
	r3 := directory.Relay{
		Nickname:   "Middle3",
		Address:    "10.20.30.40",
		ORPort:     9001,
		Bandwidth:  2000,
		HasNtorKey: true,
	}
	r3.Identity = [20]byte{3}
	r3.Flags.Fast = true
	r3.Flags.Running = true
	r3.Flags.Valid = true

	// Exit-only relay
	r4 := directory.Relay{
		Nickname:   "Exit4",
		Address:    "20.30.40.50",
		ORPort:     443,
		Bandwidth:  4000,
		HasNtorKey: true,
	}
	r4.Identity = [20]byte{4}
	r4.Flags.Exit = true
	r4.Flags.Fast = true
	r4.Flags.Running = true
	r4.Flags.Valid = true

	// BadExit relay (should never be selected as exit)
	r5 := directory.Relay{
		Nickname:   "BadExit5",
		Address:    "30.40.50.60",
		ORPort:     9001,
		Bandwidth:  10000,
		HasNtorKey: true,
	}
	r5.Identity = [20]byte{5}
	r5.Flags.Exit = true
	r5.Flags.BadExit = true
	r5.Flags.Fast = true
	r5.Flags.Running = true
	r5.Flags.Valid = true

	c.Relays = []directory.Relay{r1, r2, r3, r4, r5}
	for i := range c.Relays {
		c.Relays[i].Ed25519ID = [32]byte{byte(i + 1)}
		c.Relays[i].HasEd25519 = true
	}
	return c
}

// testRelay returns a relay in a /16 and with an identity of its own.
func testRelay(id byte, bandwidth int64, flags directory.RelayFlags) directory.Relay {
	flags.Fast, flags.Running, flags.Valid = true, true, true
	return directory.Relay{
		Address: fmt.Sprintf("10.%d.0.1", id), ORPort: 9001, Identity: [20]byte{id}, Bandwidth: bandwidth, Flags: flags,
		HasNtorKey: true, HasEd25519: true, Ed25519ID: [32]byte{id},
	}
}

// huge is enough bandwidth to always be selected ahead of a relay that has 1.
const huge = 1 << 40

func TestSelectionObeysPathConstraints(t *testing.T) {
	const familyID = "ed25519:AAAA"
	hexID := func(id byte) string { return fmt.Sprintf("$%02X%038d", id, 0) }

	for name, join := range map[string]func(a, b *directory.Relay){
		"family ID": func(a, b *directory.Relay) {
			a.FamilyIDs = []string{"ed25519:BBBB", familyID}
			b.FamilyIDs = []string{familyID}
		},
		"family lists": func(a, b *directory.Relay) {
			a.Family = []string{hexID(a.Identity[0]), hexID(b.Identity[0])}
			b.Family = []string{hexID(a.Identity[0]), hexID(b.Identity[0])}
		},
		"IPv4 network": func(a, b *directory.Relay) {
			a.Address, b.Address = "192.0.2.1", "192.0.200.1"
		},
		"IPv6 network": func(a, b *directory.Relay) {
			a.IPv6, b.IPv6 = netip.MustParseAddr("2001:db8:1::1"), netip.MustParseAddr("2001:db8:2::1")
		},
	} {
		t.Run(name, func(t *testing.T) {
			relative := testRelay(1, huge, directory.RelayFlags{Guard: true})
			other := testRelay(2, 1, directory.RelayFlags{Guard: true})
			exit := testRelay(3, 1, directory.RelayFlags{Exit: true})
			join(&relative, &exit)
			unrelated := testRelay(4, 1, directory.RelayFlags{Exit: true})
			c := &directory.Consensus{Relays: []directory.Relay{relative, other}}

			if guard, err := SelectGuard(c, &exit); err != nil || guard.Identity != other.Identity {
				t.Errorf("SelectGuard = %v, %v; want the guard that is not related to the exit", guard, err)
			}
			if middle, err := SelectMiddle(c, &unrelated, &exit); err != nil || middle.Identity != other.Identity {
				t.Errorf("SelectMiddle = %v, %v; want the relay that is not related to the exit", middle, err)
			}
			if middle, err := SelectMiddle(c, &exit, &unrelated); err != nil || middle.Identity != other.Identity {
				t.Errorf("SelectMiddle = %v, %v; want the relay that is not related to the guard", middle, err)
			}
		})
	}
}

func TestSelectGuardNeedsEd25519Identity(t *testing.T) {
	unknown := testRelay(1, huge, directory.RelayFlags{Guard: true})
	unknown.HasEd25519 = false
	known := testRelay(2, 1, directory.RelayFlags{Guard: true})
	exit := testRelay(3, 1, directory.RelayFlags{Exit: true})

	guard, err := SelectGuard(&directory.Consensus{Relays: []directory.Relay{unknown, known}}, &exit)
	if err != nil || guard.Identity != known.Identity {
		t.Fatalf("SelectGuard = %v, %v; want the guard whose link can be authenticated", guard, err)
	}
}

func TestSelectExitByPort(t *testing.T) {
	irc := testRelay(1, huge, directory.RelayFlags{Exit: true})
	irc.ExitPolicy = "accept 443,6660-6669"
	web := testRelay(2, 1, directory.RelayFlags{Exit: true})
	web.ExitPolicy = "accept 80,443"
	c := &directory.Consensus{Relays: []directory.Relay{irc, web}}

	if exit, err := SelectExit(c); err != nil || exit.Identity != web.Identity {
		t.Errorf("SelectExit = %v, %v; want the exit that allows both web ports", exit, err)
	}
	if exit, err := SelectExitForPort(c, 80); err != nil || exit.Identity != web.Identity {
		t.Errorf("SelectExitForPort(80) = %v, %v; want the exit that allows it", exit, err)
	}
	if exit, err := SelectExitForPort(c, 6667); err != nil || exit.Identity != irc.Identity {
		t.Errorf("SelectExitForPort(6667) = %v, %v; want the exit that allows it", exit, err)
	}
	for _, avoid := range []*directory.Relay{&irc, {Address: irc.Address}} {
		if exit, err := SelectExitForPort(c, 6667, &web, avoid); err == nil {
			t.Errorf("SelectExitForPort(6667) = %v, want an error because the only exit is to be avoided", exit)
		}
	}
	if exit, err := SelectExitForPort(c, 25); err == nil {
		t.Errorf("SelectExitForPort(25) = %v, want an error because no exit allows it", exit)
	}
}

// TestSelectExitPrefersGoodOnes checks that connections which tend to stay open for long get a
// stable exit, and all of them a fast one, unless there is none.
func TestSelectExitPrefersGoodOnes(t *testing.T) {
	unstable := testRelay(1, huge, directory.RelayFlags{Exit: true})
	unstable.Flags.Fast, unstable.Flags.Stable = true, false
	good := testRelay(2, 1, directory.RelayFlags{Exit: true})
	good.Flags.Fast, good.Flags.Stable = true, true
	slow := testRelay(3, 16*huge, directory.RelayFlags{Exit: true})
	slow.Flags.Fast, slow.Flags.Stable = false, true
	for _, exit := range []*directory.Relay{&unstable, &good, &slow} {
		exit.ExitPolicy = "accept 1-65535"
	}

	c := &directory.Consensus{Relays: []directory.Relay{unstable, good, slow}}
	for port, want := range map[uint16]*directory.Relay{22: &good, 6697: &good, 23: &unstable, 443: &unstable} {
		if exit, err := SelectExitForPort(c, port); err != nil || exit.Identity != want.Identity {
			t.Errorf("SelectExitForPort(%d) = %v, %v; want relay %d", port, exit, err, want.Identity[0])
		}
		if !SuitsPort(&good, port) || SuitsPort(&unstable, port) != (want == &unstable) {
			t.Errorf("port %d: wrong exits suit it", port)
		}
	}
	if exit, err := SelectExit(c); err != nil || exit.Identity != unstable.Identity {
		t.Errorf("SelectExit = %v, %v; want the fast exit with the most bandwidth", exit, err)
	}

	for _, only := range []directory.Relay{unstable, slow} {
		c := &directory.Consensus{Relays: []directory.Relay{only}}
		if exit, err := SelectExitForPort(c, 22); err != nil || exit.Identity != only.Identity {
			t.Errorf("SelectExitForPort(22) = %v, %v; want the only exit there is", exit, err)
		}
	}

	good.ExitPolicy = "reject 22"
	if SuitsPort(&good, 22) {
		t.Error("an exit suits a port that it does not allow")
	}
}

func TestSelectExit(t *testing.T) {
	c := testConsensus()

	// Run many selections - should never pick BadExit
	for i := 0; i < 100; i++ {
		exit, err := SelectExit(c)
		if err != nil {
			t.Fatalf("SelectExit: %v", err)
		}
		if exit.Flags.BadExit {
			t.Fatal("selected BadExit relay")
		}
		if !exit.Flags.Exit {
			t.Fatal("selected non-Exit relay")
		}
	}
}

func TestSelectGuard(t *testing.T) {
	c := testConsensus()
	exit := &c.Relays[3] // Exit4

	for i := 0; i < 100; i++ {
		guard, err := SelectGuard(c, exit)
		if err != nil {
			t.Fatalf("SelectGuard: %v", err)
		}
		if !guard.Flags.Guard {
			t.Fatal("selected non-Guard relay")
		}
		if guard.Identity == exit.Identity {
			t.Fatal("guard is same as exit")
		}
	}
}

// TestSelectDirCache checks that only usable directory caches are selected, by
// the weights for directory requests.
func TestSelectDirCache(t *testing.T) {
	v2dir := directory.RelayFlags{V2Dir: true}
	guard := testRelay(1, huge, directory.RelayFlags{V2Dir: true, Guard: true})
	cache := testRelay(2, 1, v2dir)
	noDir := testRelay(3, huge, directory.RelayFlags{})
	stopped := testRelay(4, huge, v2dir)
	stopped.Flags.Running = false
	noKey := testRelay(5, huge, v2dir)
	noKey.HasNtorKey = false

	c := &directory.Consensus{Relays: []directory.Relay{guard, cache, noDir, stopped, noKey}}
	for wbg, want := range map[int64]*directory.Relay{10000: &guard, 0: &cache} {
		c.BandwidthWeights = map[string]int64{"Wbd": 10000, "Wbg": wbg, "Wbe": 10000, "Wbm": 10000}
		got, err := SelectDirCache(c)
		if err != nil {
			t.Fatal(err)
		}
		if got.Identity != want.Identity {
			t.Errorf("Wbg=%d: selected relay %d, want %d", wbg, got.Identity[0], want.Identity[0])
		}
	}

	c.Relays = c.Relays[2:]
	if got, err := SelectDirCache(c); err == nil {
		t.Errorf("selected relay %d, which cannot be used", got.Identity[0])
	}
}

func TestSelectMiddle(t *testing.T) {
	c := testConsensus()
	guard := &c.Relays[1] // Guard2
	exit := &c.Relays[3]  // Exit4

	for i := 0; i < 100; i++ {
		middle, err := SelectMiddle(c, guard, exit)
		if err != nil {
			t.Fatalf("SelectMiddle: %v", err)
		}
		if middle.Identity == guard.Identity {
			t.Fatal("middle is same as guard")
		}
		if middle.Identity == exit.Identity {
			t.Fatal("middle is same as exit")
		}
	}
}

// TestSelectionByWeight checks that the choice for a position goes by its own weights: of two
// relays, the one that has a weight there is always chosen.
func TestSelectionByWeight(t *testing.T) {
	both := testRelay(1, 1000, directory.RelayFlags{Guard: true, Exit: true, V2Dir: true})
	guard := testRelay(2, 1000, directory.RelayFlags{Guard: true, V2Dir: true})
	exit := testRelay(3, 1000, directory.RelayFlags{Exit: true, V2Dir: true})
	badExit := testRelay(4, 1000, directory.RelayFlags{Exit: true, BadExit: true, V2Dir: true})
	other := testRelay(5, 1000, directory.RelayFlags{V2Dir: true})
	far := testRelay(100, 1000, directory.RelayFlags{})

	selectExit := func(c *directory.Consensus) (*directory.Relay, error) { return SelectExit(c) }
	selectGuard := func(c *directory.Consensus) (*directory.Relay, error) { return SelectGuard(c, &far) }
	selectMiddle := func(c *directory.Consensus) (*directory.Relay, error) { return SelectMiddle(c, &far, &far) }
	selectDirCache := func(c *directory.Consensus) (*directory.Relay, error) { return SelectDirCache(c) }
	selectFirst := func(c *directory.Consensus) (*directory.Relay, error) {
		hop, err := new(Guards).Select(c, nil)
		if err != nil {
			return nil, err
		}
		return hop.Relay, nil
	}
	for _, tt := range []struct {
		position string
		choose   func(*directory.Consensus) (*directory.Relay, error)
		weight   string // The only one that is not 0
		want     directory.Relay
		others   []directory.Relay
	}{
		{"exit", selectExit, "Wed", both, []directory.Relay{exit}},
		{"exit", selectExit, "Wee", exit, []directory.Relay{both}},
		{"guard", selectGuard, "Wgd", both, []directory.Relay{guard}},
		{"guard", selectGuard, "Wgg", guard, []directory.Relay{both}},
		{"first hop", selectFirst, "Wgd", both, []directory.Relay{guard}},
		{"first hop", selectFirst, "Wgg", guard, []directory.Relay{both}},
		{"middle", selectMiddle, "Wmd", both, []directory.Relay{guard, exit, badExit, other}},
		{"middle", selectMiddle, "Wmg", guard, []directory.Relay{both, exit, badExit, other}},
		{"middle", selectMiddle, "Wme", exit, []directory.Relay{both, guard, badExit, other}},
		{"middle", selectMiddle, "Wmm", badExit, []directory.Relay{both, guard, exit}},
		{"directory", selectDirCache, "Wbd", both, []directory.Relay{guard, exit, badExit, other}},
		{"directory", selectDirCache, "Wbg", guard, []directory.Relay{both, exit, badExit, other}},
		{"directory", selectDirCache, "Wbe", exit, []directory.Relay{both, guard, badExit, other}},
		{"directory", selectDirCache, "Wbm", badExit, []directory.Relay{both, guard, exit}},
	} {
		c := &directory.Consensus{BandwidthWeights: make(map[string]int64), Relays: append(tt.others, tt.want)}
		for _, kind := range "dgem" {
			c.BandwidthWeights[tt.weight[:2]+string(kind)] = 0
		}
		c.BandwidthWeights[tt.weight] = 10000
		for range 20 {
			got, err := tt.choose(c)
			if err != nil {
				t.Fatalf("%s by %s: %v", tt.position, tt.weight, err)
			}
			if got.Identity != tt.want.Identity {
				t.Fatalf("%s by %s: chose relay %d, want %d", tt.position, tt.weight, got.Identity[0], tt.want.Identity[0])
			}
		}
	}
}

func TestSelectPath(t *testing.T) {
	c := testConsensus()

	for i := 0; i < 50; i++ {
		path, err := SelectPath(c)
		if err != nil {
			t.Fatalf("SelectPath: %v", err)
		}
		if path.Guard.Identity == path.Middle.Identity {
			t.Fatal("guard == middle")
		}
		if path.Guard.Identity == path.Exit.Identity {
			t.Fatal("guard == exit")
		}
		if path.Middle.Identity == path.Exit.Identity {
			t.Fatal("middle == exit")
		}
		if !path.Exit.Flags.Exit {
			t.Fatal("exit not Exit")
		}
		if !path.Guard.Flags.Guard {
			t.Fatal("guard not Guard")
		}
	}
}

func TestSameNetwork(t *testing.T) {
	relay := func(ipv4, ipv6 string) *directory.Relay {
		r := &directory.Relay{Address: ipv4}
		if ipv6 != "" {
			r.IPv6 = netip.MustParseAddr(ipv6)
		}
		return r
	}
	for _, tc := range []struct {
		name string
		a, b *directory.Relay
		want bool
	}{
		{"same /16", relay("1.2.3.4", ""), relay("1.2.99.100", ""), true},
		{"other /16", relay("1.2.3.4", ""), relay("1.3.3.4", ""), false},
		{"same /32", relay("1.2.3.4", "2001:db8:1::1"), relay("5.6.7.8", "2001:db8:ffff::1"), true},
		{"other /32", relay("1.2.3.4", "2001:db8::1"), relay("5.6.7.8", "2001:db9::1"), false},
		{"same /16, other /32", relay("1.2.3.4", "2001:db8::1"), relay("1.2.7.8", "2001:db9::1"), true},
		{"one without IPv6", relay("1.2.3.4", "2001:db8::1"), relay("5.6.7.8", ""), false},
		{"both without IPv6", relay("1.2.3.4", ""), relay("5.6.7.8", ""), false},
		{"no address at all", relay("", ""), relay("", ""), false},
	} {
		if got := sameNetwork(tc.a, tc.b); got != tc.want {
			t.Errorf("%s: sameNetwork = %v, want %v", tc.name, got, tc.want)
		}
		if got := sameNetwork(tc.b, tc.a); got != tc.want {
			t.Errorf("%s, reversed: sameNetwork = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestWeightedRandom(t *testing.T) {
	// With very skewed weights, the heavy one should be selected most of the time
	weights := []int64{1, 1000000}
	counts := [2]int{}
	for i := 0; i < 1000; i++ {
		idx, err := weightedRandom(weights)
		if err != nil {
			t.Fatal(err)
		}
		counts[idx]++
	}
	// Heavy weight should be selected >95% of the time
	if counts[1] < 950 {
		t.Fatalf("heavy weight selected %d/1000 times, expected >950", counts[1])
	}
}
