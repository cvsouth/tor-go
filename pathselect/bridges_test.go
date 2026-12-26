package pathselect

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// bridgeNet is a client with bridges. The consensus lists guards too, which it must not use.
type bridgeNet struct {
	t       *testing.T
	guards  *Guards
	dead    map[netip.AddrPort]bool
	timeout time.Duration // How long it takes a dead one to fail
	tried   []netip.AddrPort
}

// testBridges returns addresses of which every other one is for IPv6.
func testBridges(n int) (addrs []netip.AddrPort) {
	for i := range n {
		addr := fmt.Sprintf("192.0.2.%d:443", i+1)
		if i%2 == 1 {
			addr = fmt.Sprintf("[2001:db8::%x]:443", i+1)
		}
		addrs = append(addrs, netip.MustParseAddrPort(addr))
	}
	return addrs
}

func inBridgeTest(t *testing.T, bridges int, test func(t *testing.T, n *bridgeNet)) {
	synctest.Test(t, func(t *testing.T) {
		n := &bridgeNet{t: t, guards: &Guards{Dir: t.TempDir()}, dead: map[netip.AddrPort]bool{}, timeout: 10 * time.Second}
		n.restart(testBridges(bridges)...)
		test(t, n)
	})
}

// restart makes a new client with the same directory.
func (n *bridgeNet) restart(bridges ...netip.AddrPort) {
	n.guards = &Guards{Dir: n.guards.Dir, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Bridges: bridges}
	n.tried = nil
}

func validConsensus() *directory.Consensus {
	c := &directory.Consensus{ValidAfter: time.Now(), ValidUntil: time.Now().Add(3 * time.Hour)}
	for i := range 30 {
		r := testRelay(byte(i+1), 1000, directory.RelayFlags{Guard: true})
		r.Address = fmt.Sprintf("10.%d.0.1", i)
		c.Relays = append(c.Relays, r)
	}
	return c
}

// connect makes one connection. It returns the bridge and whether the client uses it.
func (n *bridgeNet) connect() (addr netip.AddrPort, works bool) {
	n.t.Helper()
	hop, err := n.guards.Select(validConsensus(), nil)
	if errors.Is(err, ErrNoGuard) {
		return addr, false
	}
	if err != nil {
		n.t.Fatal(err)
	}
	if !slices.Contains(n.guards.Bridges, hop.Addr) {
		n.t.Fatalf("the client connects to %v, which is not a bridge", hop.Addr)
	}
	n.tried = append(n.tried, hop.Addr)
	hop.Relay = &directory.Relay{Identity: [20]byte{1}} // The client knows more from the descriptor
	if n.dead[hop.Addr] {
		began := time.Now()
		time.Sleep(n.timeout)
		n.guards.Failed(hop, began)
		return hop.Addr, false
	}
	if !n.guards.Succeeded(hop) {
		n.t.Errorf("%v works, but the client does not use it", hop.Addr)
	}
	return hop.Addr, true
}

// order returns the bridges in the order in which a client connects to them if all are dead.
func (n *bridgeNet) order() (addrs []netip.AddrPort) {
	for _, hop := range n.guards.DueBridges() {
		addrs = append(addrs, hop.Addr)
	}
	return addrs
}

func TestBridgesKeepOrder(t *testing.T) {
	inBridgeTest(t, 6, func(t *testing.T, n *bridgeNet) {
		all := n.guards.Bridges
		order := n.order()
		if !slices.Equal(slices.SortedFunc(slices.Values(order), netip.AddrPort.Compare), slices.SortedFunc(slices.Values(all), netip.AddrPort.Compare)) {
			t.Fatalf("the client would try %v, want all of %v", order, all)
		}
		slices.Reverse(all)
		n.restart(all...)
		if got := n.order(); !slices.Equal(got, order) {
			t.Errorf("the order changed with a restart from %v to %v", order, got)
		}

		// One that was used comes first from then on. The others stay in their order.
		n.dead[order[0]], n.dead[order[1]] = true, true
		for range 3 {
			n.connect()
		}
		if !slices.Equal(n.tried, order[:3]) {
			t.Errorf("the client tried %v, want %v", n.tried, order[:3])
		}
		n.dead = nil
		order = slices.Concat(order[2:3], order[:2], order[3:])
		n.restart(all...)
		if got := n.order(); !slices.Equal(got, order) {
			t.Errorf("after one was used the order is %v, want %v", got, order)
		}

		// New ones come last. One that was taken out for some time gets its place back.
		added := netip.MustParseAddrPort("198.51.100.1:9001")
		n.restart(append(all, added)[1:]...)
		if got, want := n.order(), append(order[:6:6], added); !slices.Equal(got, slices.DeleteFunc(want, func(a netip.AddrPort) bool { return a == all[0] })) {
			t.Errorf("with other bridges the order is %v, want %v without %v", got, want, all[0])
		}
		n.restart(append(all, added)...)
		if got, want := n.order(), append(order[:6:6], added); !slices.Equal(got, want) {
			t.Errorf("with all bridges the order is %v, want %v", got, want)
		}
	})
}

// TestBridgesOrderIsRandom checks that clients with the same list do not all use the same
// bridge, and that it does not matter whether it has an IPv4 or an IPv6 address.
func TestBridgesOrderIsRandom(t *testing.T) {
	first := make(map[netip.AddrPort]int)
	for range 400 {
		n := &bridgeNet{t: t, guards: &Guards{Bridges: testBridges(4)}}
		first[n.order()[0]]++
	}
	for _, addr := range testBridges(4) {
		if first[addr] < 60 || first[addr] > 140 { // 100 are expected, with a standard deviation of 9
			t.Errorf("%v comes first for %d of 400 clients", addr, first[addr])
		}
	}
}

// TestBridgesTriesAll checks that a client finds the only one that works at once. With
// guards it would have to wait longer and longer before it turns to new ones.
func TestBridgesTriesAll(t *testing.T) {
	inBridgeTest(t, 20, func(t *testing.T, n *bridgeNet) {
		order := n.order()
		for _, addr := range order[:19] {
			n.dead[addr] = true
		}
		start := time.Now()
		for range order {
			n.connect()
		}
		if !slices.Equal(n.tried, order) || time.Since(start) != 19*n.timeout {
			t.Errorf("the client tried %v in %v, want %v without a pause", n.tried, time.Since(start), order)
		}
	})
}

// TestBridgesRememberFailures checks that a dead bridge does not hold up every start, also
// if it was the one that the client had used. When it works again, the client returns to it.
func TestBridgesRememberFailures(t *testing.T) {
	inBridgeTest(t, 3, func(t *testing.T, n *bridgeNet) {
		order := n.order()
		n.connect()
		n.dead[order[0]] = true
		for range 20 { // The first failure can be an outage, the next one while order[1] works cannot
			n.connect()
			time.Sleep(time.Second)
		}
		for range 5 {
			n.restart(testBridges(3)...)
			if got, works := n.connect(); got != order[1] || !works {
				t.Fatalf("after a restart the client connected to %v, want %v, which worked", got, order[1])
			}
			if n.connect(); !slices.Equal(n.tried, []netip.AddrPort{order[1], order[1]}) {
				t.Errorf("the client went on with %v, want %v only", n.tried, order[1])
			}
		}

		// If the one that worked fails, there is no reason to wait.
		n.restart(testBridges(3)...)
		n.timeout = time.Second
		n.dead[order[1]], n.dead[order[2]] = true, true
		for range 3 {
			n.connect()
		}
		if want := []netip.AddrPort{order[1], order[2], order[0]}; !slices.Equal(n.tried, want) {
			t.Errorf("the client tried %v, want %v", n.tried, want)
		}

		n.dead = map[netip.AddrPort]bool{}
		n.restart(testBridges(3)...)
		start := time.Now()
		for addr := netip.AddrPort(order[1]); addr != order[0]; addr, _ = n.connect() {
			if time.Since(start) > 7*time.Hour {
				t.Fatal("the client did not return to the first bridge")
			}
			time.Sleep(time.Minute)
		}
		n.connect() // This saves it
		n.restart(testBridges(3)...)
		if got, _ := n.connect(); got != order[0] {
			t.Errorf("after a restart the client connected to %v, want %v, which works again", got, order[0])
		}
	})
}

// TestBridgesOutage checks that the client goes on trying all bridges while none works, does
// after the first half minute not try any more often than guards, and that an outage does not
// count against a bridge.
func TestBridgesOutage(t *testing.T) {
	inBridgeTest(t, 3, func(t *testing.T, n *bridgeNet) {
		n.timeout = time.Second
		order := n.order()
		n.connect()
		if n.guards.BridgesFail() {
			t.Error("BridgesFail while the first one works")
		}
		for i, addr := range order {
			n.dead[addr] = true
			n.connect()
			if got, want := n.guards.BridgesFail(), i == len(order)-1; got != want {
				t.Errorf("BridgesFail is %v after %d of %d have failed", got, i+1, len(order))
			}
		}
		for i := range 90 {
			if i == 30 {
				n.tried = nil
			}
			n.connect()
			time.Sleep(time.Second)
		}
		tries := make(map[netip.AddrPort]int)
		for _, addr := range n.tried {
			tries[addr]++
		}
		for _, addr := range order {
			if tries[addr] < 4 || tries[addr] > 8 {
				t.Errorf("%v was tried %d times in a minute, want once every 10 seconds", addr, tries[addr])
			}
		}

		n.dead = nil
		time.Sleep(outageRetry)
		for range 5 {
			n.connect()
		}
		if got, _ := n.connect(); got != order[0] || n.guards.BridgesFail() {
			t.Errorf("after the outage the client uses %v, want %v; BridgesFail: %v", got, order[0], n.guards.BridgesFail())
		}
		n.restart(testBridges(3)...)
		if got := n.order(); got[0] != order[0] {
			t.Errorf("after the outage and a restart the client uses %v, want %v", got[0], order[0])
		}
	})
}

// TestBridgesOverAnyVersion checks that it makes no difference for bridges over which version
// of IP the client would connect to guards: neither to which one it uses, nor to what it
// knows about them.
func TestBridgesOverAnyVersion(t *testing.T) {
	const always, never, changes = "always", "never", "changes"
	for _, over := range []string{always, never, changes} {
		inBridgeTest(t, 6, func(t *testing.T, n *bridgeNet) {
			overIPv6 := over == always
			n.guards.OverIPv6 = func() bool {
				overIPv6 = overIPv6 != (over == changes)
				return overIPv6
			}
			order := n.order()
			for _, addr := range order[:5] {
				n.dead[addr] = true
			}
			n.timeout = time.Second
			for range 20 { // In less time than after which it would try the dead ones again
				n.connect()
				time.Sleep(time.Second)
			}
			if !slices.Equal(n.tried[:min(len(n.tried), 6)], order) || slices.ContainsFunc(n.tried[min(len(n.tried), 6):], func(addr netip.AddrPort) bool { return addr != order[5] }) {
				t.Errorf("over IPv6: %s: client tried %v, want each of %v once and then the last one", over, n.tried, order)
			}
		})
	}
}

// TestBridgesSilent checks that a bridge counts as failed when its links keep going silent.
func TestBridgesSilent(t *testing.T) {
	inBridgeTest(t, 2, func(t *testing.T, n *bridgeNet) {
		order := n.order()
		for range 2 {
			n.connect()
			opened := time.Now()
			time.Sleep(time.Second)
			n.guards.Silent([20]byte{1}, order[0].String(), opened)
		}
		if got, _ := n.connect(); got != order[1] {
			t.Errorf("the client went on with %v, which does not answer", got)
		}

		// If that goes on, the client still tries it again after a short time, also after a restart.
		silent := n.guards.find(bridgeID(order[0]))
		for range 20 {
			time.Sleep(silent.retryDelay)
			n.guards.Silent([20]byte{1}, order[0].String(), time.Now())
			if silent.LeaveAlone == 0 || silent.LeaveAlone > maxSilentDelay {
				t.Errorf("the client leaves the bridge alone for %v after a restart", silent.LeaveAlone)
			}
		}
	})
}

// TestBridgesExpire checks that bridges are drawn again after the same time as guards, but
// not if the clock may be wrong.
func TestBridgesExpire(t *testing.T) {
	inBridgeTest(t, 8, func(t *testing.T, n *bridgeNet) {
		first, _ := n.connect()
		time.Sleep(usedLifetime + day)
		if _, err := n.guards.Select(&directory.Consensus{}, nil); err != nil || n.order()[0] != first {
			t.Errorf("without a valid consensus: %v, first bridge %v, want %v", err, n.order()[0], first)
		}
		n.restart(testBridges(8)...)
		if got, _ := n.connect(); got == first || len(n.order()) != 8 {
			t.Errorf("after %v the client uses %v of %d bridges, want another one of 8", usedLifetime+day, got, len(n.order()))
		}
	})
}

// TestBridgesLeaveGuardsAlone checks that the client has the same guards after it has used
// bridges, and that the two have nothing to do with each other.
func TestBridgesLeaveGuardsAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGuardNet(t, 100)
		guard, _ := g.connect(&exit)
		order := g.sampled()
		path := filepath.Join(g.guards.Dir, "guards.json")
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		n := &bridgeNet{t: t, guards: g.guards, dead: map[netip.AddrPort]bool{}, timeout: 10 * time.Second}
		n.restart(testBridges(3)...)
		n.dead[n.order()[0]] = true
		for range 100 {
			n.connect()
			time.Sleep(time.Hour)
		}
		checkPrivateFile(t, filepath.Join(g.guards.Dir, "bridges.json"))
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
			t.Errorf("the client has changed the file with its guards: %v\n%s", err, after)
		}

		g.restart()
		g.renewConsensus()
		g.mustUse(guard)
		if !slices.Equal(g.sampled(), order) {
			t.Error("the client has other guards after it used bridges")
		}
	})
}

// TestBridgesStateFile checks that the client reads a file with many bridges, starts anew
// with a damaged one, and does not write any address into it.
func TestBridgesStateFile(t *testing.T) {
	inBridgeTest(t, 200, func(t *testing.T, n *bridgeNet) {
		order := n.order()
		n.restart(testBridges(200)...)
		if !slices.Equal(n.order(), order) {
			t.Error("the order of 200 bridges changed with a restart")
		}
		path := filepath.Join(n.guards.Dir, "bridges.json")
		data, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(data), "192.0.2") || strings.Contains(string(data), "2001:db8") {
			t.Errorf("reading the file: %v; it has an address: %.200s", err, data)
		}
		if err := os.WriteFile(path, data[:len(data)/2], 0600); err != nil {
			t.Fatal(err)
		}
		n.restart(testBridges(200)...)
		if got := len(n.order()); got != 200 {
			t.Errorf("the client uses %d bridges after its file was damaged, want 200", got)
		}
	})
}

// extend builds one circuit with a new second relay, for which it asks at once. deadEnds are
// the bridges that cannot extend it, after a second.
func (n *bridgeNet) extend(deadEnds ...netip.AddrPort) (addr netip.AddrPort, works bool) {
	n.t.Helper()
	if addr, works = n.connect(); !works {
		return addr, false
	}
	hop, began := &FirstHop{Relay: &directory.Relay{}, Addr: addr}, time.Now()
	n.guards.Extending(hop)
	if slices.Contains(deadEnds, addr) {
		time.Sleep(time.Second)
		n.guards.CannotExtend(hop, [20]byte{byte(len(n.tried)), byte(len(n.tried) >> 8)}, began)
		return addr, false
	}
	n.guards.Extended(hop)
	time.Sleep(time.Millisecond)
	return addr, true
}

// TestBridgesDeadEnd checks that the client leaves a bridge alone from which it does not get
// through to other relays.
func TestBridgesDeadEnd(t *testing.T) {
	inBridgeTest(t, 2, func(t *testing.T, n *bridgeNet) {
		order := n.order()
		n.extend()
		for range deadEndRelays {
			if n.guards.DeadEnds() {
				t.Errorf("DeadEnds before %d relays have failed", deadEndRelays)
			}
			if got, _ := n.extend(order[0]); got != order[0] {
				t.Errorf("the client uses %v, want %v until %d relays have failed", got, order[0], deadEndRelays)
			}
		}
		if !n.guards.DeadEnds() || n.guards.BridgesFail() {
			t.Errorf("DeadEnds: %v; BridgesFail: %v, but the second bridge was not tried", n.guards.DeadEnds(), n.guards.BridgesFail())
		}
		for range 5 {
			if got, works := n.extend(order[0]); got != order[1] || !works {
				t.Errorf("the client uses %v, want %v", got, order[1])
			}
		}
	})
}

// TestBridgesDeadEndReturns checks that the client still leaves such a bridge alone after a
// restart, and that it returns to it when that has changed.
func TestBridgesDeadEndReturns(t *testing.T) {
	inBridgeTest(t, 2, func(t *testing.T, n *bridgeNet) {
		order := n.order()
		for range deadEndRelays + 1 {
			n.extend(order[0])
		}
		n.restart(testBridges(2)...)
		if got, works := n.extend(order[0]); got != order[1] || !works {
			t.Errorf("after a restart the client uses %v, want %v", got, order[1])
		}

		// The first one comes back. A directory request to it does not show that.
		start := time.Now()
		for got := order[1]; got != order[0]; got, _ = n.extend() {
			if n.guards.Succeeded(&FirstHop{Relay: &directory.Relay{}, Addr: order[0]}); time.Since(start) > 10*time.Minute {
				t.Fatal("the client did not return to the first bridge")
			}
			time.Sleep(time.Second)
		}
		if waited := time.Since(start); waited < 15*time.Second {
			t.Errorf("the client returned to the first bridge after %v, want it to wait", waited)
		}
		hop, _ := n.guards.Select(validConsensus(), nil) // This saves it
		n.guards.Extending(hop)
		if got, _ := n.connect(); got != order[0] {
			t.Errorf("while a circuit is extended the client uses %v, want %v, which works again", got, order[0])
		}
		n.restart(testBridges(2)...)
		if got, _ := n.extend(); got != order[0] || n.guards.DeadEnds() {
			t.Errorf("after a restart the client uses %v, want %v, which works again", got, order[0])
		}
	})
}

// TestBridgeIsSuperseded checks when circuits over a bridge are no longer to be used: only
// while it is a dead end and another bridge has turned out to be better.
func TestBridgeIsSuperseded(t *testing.T) {
	inBridgeTest(t, 3, func(t *testing.T, n *bridgeNet) {
		order := n.order()
		check := func(when string, want ...bool) {
			t.Helper()
			for i, addr := range order[:len(want)] {
				if got := n.guards.Superseded(&FirstHop{Relay: &directory.Relay{}, Addr: addr}); got != want[i] {
					t.Errorf("%s: bridge %d is superseded: %v, want %v", when, i+1, got, want[i])
				}
			}
		}
		n.extend()
		check("the first one works", false, false)
		for range deadEndRelays {
			n.extend(order[0])
		}
		check("the first one is a dead end", false, false)
		if got, works := n.extend(order[0]); got != order[1] || !works {
			t.Fatalf("the client uses %v, want %v", got, order[1])
		}
		check("the second one works", true, false)
		for range deadEndRelays {
			n.extend(order[:2]...)
		}
		check("the second one is a dead end too", false, false)
		if got, works := n.extend(order[:2]...); got != order[2] || !works {
			t.Fatalf("the client uses %v, want %v", got, order[2])
		}
		check("the third one works", true, true, false)
		for got := order[2]; got != order[0]; got, _ = n.extend(order[1]) {
			time.Sleep(time.Second)
		}
		check("the first one works again", false, true, false)
	})
}

// TestBridgesDoNotFlap checks that the client does not go back and forth between two bridges
// if the first one is a dead end, always or most of the time.
func TestBridgesDoNotFlap(t *testing.T) {
	for name, works := range map[string]func(minute int) bool{ // from the first bridge
		"never works": func(int) bool { return false },
		"sometimes":   func(minute int) bool { return minute%10 == 0 },
		"mostly":      func(minute int) bool { return minute%10 < 7 },
	} {
		t.Run(name, func(t *testing.T) {
			inBridgeTest(t, 2, func(t *testing.T, n *bridgeNet) {
				order, start, failed := n.order(), time.Now(), 0
				for time.Since(start) < day {
					bad := order[:1]
					if works(int(time.Since(start).Minutes())) {
						bad = nil
					}
					if _, works := n.extend(bad...); !works {
						failed++
					}
					time.Sleep(9 * time.Second)
				}
				if failed < deadEndRelays || failed > 200 {
					t.Errorf("%d of about 9000 circuits failed in a day, want at most 200", failed)
				}
			})
		})
	}
}

// TestBridgesOnlyDeadEnds checks that the client goes on trying if it gets through from none
// of the bridges, with one circuit at a time, and that it does not wait long afterwards.
func TestBridgesOnlyDeadEnds(t *testing.T) {
	inBridgeTest(t, 2, func(t *testing.T, n *bridgeNet) {
		order := n.order()
		for !n.guards.BridgesFail() {
			n.extend(order...)
		}
		n.tried = nil
		for start := time.Now(); time.Since(start) < 10*time.Minute; {
			n.extend(order...)
			time.Sleep(time.Second)
		}
		if tries := len(n.tried); tries < 80 || tries > 140 {
			t.Errorf("the client tried 2 bridges %d times in 10 minutes, want each once every 10 seconds or so", tries)
		}
		if !n.guards.BridgesFail() || !n.guards.DeadEnds() {
			t.Errorf("BridgesFail: %v; DeadEnds: %v", n.guards.BridgesFail(), n.guards.DeadEnds())
		}

		for got := order[1]; got != order[0]; got, _ = n.extend() {
			if time.Sleep(time.Second); len(n.tried) > 200 {
				t.Fatal("the client did not return to the first bridge")
			}
		}

		// Another thing is wrong if the client cannot even connect.
		for !n.guards.BridgesFail() {
			n.extend(order...)
		}
		n.dead[order[0]], n.dead[order[1]] = true, true
		time.Sleep(outageRetry)
		n.extend()
		n.extend()
		if n.guards.DeadEnds() {
			t.Error("DeadEnds, but the client cannot connect to any bridge")
		}
	})
}

// TestBridgesDeadEndOutage checks that a bridge from which the client does not get through is
// still not used first after an outage.
func TestBridgesDeadEndOutage(t *testing.T) {
	inBridgeTest(t, 2, func(t *testing.T, n *bridgeNet) {
		n.timeout = time.Second
		order := n.order()
		for range deadEndRelays + 1 {
			n.extend(order[0])
		}
		n.dead[order[0]], n.dead[order[1]] = true, true
		for range 60 {
			n.extend()
			time.Sleep(time.Second)
		}
		n.dead, n.tried = nil, nil
		time.Sleep(outageRetry)
		for range 30 {
			n.extend(order[0])
		}
		tries := 0
		for _, addr := range n.tried {
			if addr == order[0] {
				tries++
			}
		}
		if tries > 2 || len(n.tried) < 30 {
			t.Errorf("%d of %d circuits go over the first bridge, want 2 at most", tries, len(n.tried))
		}
	})
}

// TestNoDeadEnd checks what says nothing against a bridge, and that guards are left alone.
func TestNoDeadEnd(t *testing.T) {
	relays := func(n int) (ids [][20]byte) {
		for i := range byte(n) {
			ids = append(ids, [20]byte{i + 1})
		}
		return ids
	}
	inBridgeTest(t, 2, func(t *testing.T, n *bridgeNet) {
		addr, _ := n.connect()
		hop := &FirstHop{Relay: &directory.Relay{}, Addr: addr}
		check := func(what string) {
			t.Helper()
			if got, _ := n.connect(); got != addr || n.guards.DeadEnds() {
				t.Errorf("%s, but the client turns to %v", what, got)
			}
		}

		for range 100 {
			n.guards.CannotExtend(hop, [20]byte{1}, time.Now())
		}
		check("only one relay fails")
		for _, relay := range relays(100) {
			n.guards.Extending(hop)
			if n.guards.CannotExtend(hop, relay, time.Now()); relay[0]%(deadEndRelays-1) == 0 {
				n.guards.Extended(hop)
				time.Sleep(time.Second)
			}
		}
		check("every third circuit works")

		began := time.Now()
		time.Sleep(10 * time.Second)
		n.guards.Extended(hop)
		time.Sleep(10 * time.Second)
		for _, relay := range relays(100) {
			n.guards.CannotExtend(hop, relay, began)
		}
		check("all the circuits that fail are older than one that works")

		gone := &FirstHop{Relay: &directory.Relay{}, Addr: netip.MustParseAddrPort("192.0.2.99:1")}
		n.guards.Extending(gone)
		n.guards.Extended(gone)
		n.guards.CannotExtend(gone, [20]byte{1}, time.Now())
		check("another bridge fails")

		guards := &Guards{Dir: t.TempDir(), Logger: n.guards.Logger}
		guard, err := guards.Select(validConsensus(), nil)
		if err != nil || !guards.Succeeded(guard) {
			t.Fatal(err)
		}
		for _, relay := range relays(100) {
			guards.Extending(guard)
			guards.CannotExtend(guard, relay, time.Now())
		}
		if again, err := guards.Select(validConsensus(), nil); err != nil || again.Identity != guard.Identity {
			t.Errorf("the client turns to another guard (%v)", err)
		}
	})
}
