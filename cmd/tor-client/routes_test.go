package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

var noNetwork, onlyIPv4, onlyIPv6, bothIPs = network{}, network{ipv4: true}, network{ipv6: true}, network{ipv4: true, ipv6: true}

// forbidsIPv4 is a network with both after a VPN has forbidden IPv4.
var forbidsIPv4 = network{ipv6: true, forbidden: true}

// routes is for routeWatch.find.
func (n network) routes() network { return n }

// moving has the watch report the routes of a computer that is on the given network, until
// moveTo is called.
func moving(w *routeWatch, at network) (moveTo func(network)) {
	var now atomic.Value
	now.Store(at)
	w.find = func() network { return now.Load().(network) }
	return func(next network) { now.Store(next) }
}

// watched is what a routeWatch reports.
type watched struct{ online, overIPv6 bool }

// TestRouteWatch moves a computer between networks. It checks when the client is online, and
// when it uses IPv6.
func TestRouteWatch(t *testing.T) {
	const wait = ipv4Patience
	offline, overIPv4, overIPv6, offlineIPv6 := watched{}, watched{online: true}, watched{online: true, overIPv6: true}, watched{overIPv6: true}
	type step struct {
		network network
		stays   time.Duration
		want    watched // all that time
	}
	for name, steps := range map[string][]step{
		"IPv4": {{noNetwork, time.Hour, offline}, {onlyIPv4, time.Hour, overIPv4}},
		"both": {{noNetwork, time.Hour, offline}, {bothIPs, time.Hour, overIPv4}},
		"IPv6 is there first": {
			{onlyIPv6, 3 * time.Second, offline}, {bothIPs, time.Hour, overIPv4},
			{noNetwork, time.Hour, offline}, {onlyIPv6, wait - time.Second, offline}, {bothIPs, time.Hour, overIPv4},
		},
		"no IPv4": {
			{onlyIPv6, wait, offline}, {onlyIPv6, time.Hour, overIPv6},
			{noNetwork, time.Hour, offlineIPv6}, {onlyIPv6, time.Hour, overIPv6},
		},
		"IPv4 comes and goes": {
			{onlyIPv6, wait, offline}, {onlyIPv6, time.Hour, overIPv6}, {bothIPs, time.Second, overIPv4},
			{onlyIPv6, wait, offline}, {onlyIPv6, time.Hour, overIPv6}, {onlyIPv4, time.Hour, overIPv4},
		},
		"the wait starts again": {
			{onlyIPv6, wait - time.Second, offline}, {onlyIPv4, time.Second, overIPv4},
			{onlyIPv6, wait - time.Second, offline}, {noNetwork, time.Second, offline},
			{onlyIPv6, wait, offline}, {onlyIPv6, time.Hour, overIPv6},
		},
		"IPv4 is forbidden": {
			{bothIPs, time.Hour, overIPv4}, {forbidsIPv4, time.Hour, offline}, {bothIPs, time.Hour, overIPv4},
			{network{forbidden: true}, time.Hour, offline}, {onlyIPv4, time.Hour, overIPv4},
		},
		"IPv4 is forbidden on a network without it": {
			{onlyIPv6, wait, offline}, {onlyIPv6, time.Hour, overIPv6}, {forbidsIPv4, time.Hour, offline},
			{onlyIPv6, wait - time.Second, offline}, {forbidsIPv4, time.Hour, offline},
			{onlyIPv6, wait, offline}, {onlyIPv6, time.Hour, overIPv6},
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := &routeWatch{}
				moveTo := moving(w, noNetwork)
				for i, step := range steps {
					moveTo(step.network)
					for passed := time.Duration(0); passed < step.stays; passed += time.Second {
						if got := (watched{w.online(), w.overIPv6()}); got != step.want {
							t.Fatalf("step %d, after %v: got %+v, want %+v", i+1, passed, got, step.want)
						}
						time.Sleep(time.Second)
						synctest.Wait()
					}
				}
			})
		})
	}
}

// TestRouteWatchNotAsked checks that the client does not take it for a network without IPv4
// if there was only IPv6 twice, and it did not ask in between.
func TestRouteWatchNotAsked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &routeWatch{}
		moveTo := moving(w, noNetwork)
		for range 2 {
			moveTo(onlyIPv6)
			if w.overIPv6() || w.online() {
				t.Error("client did not wait for IPv4")
			}
			time.Sleep(3 * time.Second)
			moveTo(bothIPs)
			time.Sleep(24 * time.Hour)
		}
	})
}

// TestRouteWatchAfterSleep checks that the client waits for IPv4 again if the computer sleeps
// during the wait, as it may wake up on another network.
func TestRouteWatchAfterSleep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var slept atomic.Int64
		defer func(real func() time.Time) { timeOfDay = real }(timeOfDay)
		timeOfDay = func() time.Time { return time.Now().Round(0).Add(time.Duration(slept.Load())) }
		w := &routeWatch{find: onlyIPv6.routes}
		for range 5 { // Each time, it is awake for less than the wait
			w.online()
			time.Sleep(10*time.Second + time.Second/2)
			slept.Add(int64(8 * time.Hour))
		}
		if w.overIPv6() {
			t.Error("client did not wait for IPv4 after the computer has slept")
		}
		time.Sleep(ipv4Patience + time.Second)
		if !w.overIPv6() {
			t.Error("client does not use IPv6")
		}
	})
}

// TestWaitAtStart checks that the client only waits at its start if there is only IPv6, and
// no longer than needed.
func TestWaitAtStart(t *testing.T) {
	const change = 3 * time.Second
	for name, tc := range map[string]struct {
		before, after network
		want          time.Duration
		overIPv6      bool
	}{
		"IPv4":              {onlyIPv4, onlyIPv4, 0, false},
		"both":              {bothIPs, bothIPs, 0, false},
		"no network":        {noNetwork, noNetwork, 0, false}, // startUp tells the user, and waits
		"only IPv6":         {onlyIPv6, onlyIPv6, ipv4Patience, true},
		"IPv4 comes up":     {onlyIPv6, bothIPs, change, false},
		"network goes away": {onlyIPv6, noNetwork, change, false},
		"IPv4 is forbidden": {forbidsIPv4, forbidsIPv4, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := &routeWatch{}
				moveTo := moving(w, tc.before)
				time.AfterFunc(change-time.Millisecond, func() { moveTo(tc.after) })
				start := time.Now()
				w.waitAtStart()
				if took := time.Since(start); took < tc.want || took > tc.want+time.Second {
					t.Errorf("waited %v, want %v", took, tc.want)
				}
				if got := w.overIPv6(); got != tc.overIPv6 {
					t.Errorf("over IPv6: %v, want %v", got, tc.overIPv6)
				}
			})
		})
	}
}

// TestUsable checks which addresses of a computer show that a network has given it one.
func TestUsable(t *testing.T) {
	for _, tc := range []struct {
		name, from4, from6 string
		ipv4, ipv6         bool // want, if no route forbids connections
	}{
		{"no network", "", "", false, false},
		{"IPv4 behind a router", "192.168.1.2", "", true, false},
		{"only IPv6", "", "2001:db8::2", false, true},
		{"IPv6 behind a translator", "", "fd00::2", false, true},
		{"both", "198.51.100.2", "2001:db8::2", true, true},
		{"IPv4 over a network that has only IPv6", "192.0.0.2", "2001:db8::2", true, true}, // 464XLAT
		{"IPv6 that ends at the router", "", "fe80::2%eth0", false, false},
		{"the same with IPv4", "192.168.1.2", "fe80::2%eth0", true, false},
		{"no answer to DHCP", "169.254.1.2", "", true, false}, // There is nothing better to try
		{"no answer to DHCP, but IPv6", "169.254.1.2", "2001:db8::2", false, true},
	} {
		from4, _ := netip.ParseAddr(tc.from4)
		from6, _ := netip.ParseAddr(tc.from6)
		if got, want := usable(from4, from6, false), (network{ipv4: tc.ipv4, ipv6: tc.ipv6}); got != want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, want)
		}
		ipv4 := tc.ipv4 && !from4.IsLinkLocalUnicast()
		if got, want := usable(from4, from6, true), (network{ipv4: ipv4, ipv6: tc.ipv6, forbidden: !ipv4}); got != want {
			t.Errorf("%s, and a route that forbids connections: got %+v, want %+v", tc.name, got, want)
		}
	}
}

func TestRoutesTo(t *testing.T) {
	ipv4, ipv6 := netip.MustParseAddrPort("127.0.0.1:9"), netip.MustParseAddrPort("[::1]:9")
	hasIPv6 := false
	if ln, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		_ = ln.Close()
		hasIPv6 = true
	}
	for _, tc := range []struct {
		addrs    []netip.AddrPort
		is4, is6 bool
	}{
		{nil, false, false},
		{[]netip.AddrPort{ipv4}, true, false},
		{[]netip.AddrPort{ipv6}, false, hasIPv6},
		{[]netip.AddrPort{ipv4, ipv6, ipv4}, true, hasIPv6},
	} {
		if got, want := routesTo(tc.addrs, routeFrom), (network{ipv4: tc.is4, ipv6: tc.is6}); got != want {
			t.Errorf("%v: got %+v, want %+v", tc.addrs, got, want)
		}
	}
}

// TestNetworkFromRoutes checks what the client makes of the routes of several computers.
func TestNetworkFromRoutes(t *testing.T) {
	const none, forbids, home, tunnel, own6 = "none", "forbids", "192.168.1.2", "10.8.0.2", "2001:db8:5::2"
	const linkLocal, linkLocal6 = "169.254.7.7", "fe80::7%eth0"
	authority, other, authority6 := netip.MustParseAddrPort("198.51.100.1:443"), netip.MustParseAddrPort("198.51.100.2:443"), netip.MustParseAddrPort("[2001:db8:7::1]:443")
	for _, tc := range []struct {
		name                       string
		example4, authority, other string // where the routes start
		own6                       string
		want                       network
	}{
		{"no VPN", home, home, home, own6, bothIPs},
		{"VPN is up", tunnel, tunnel, tunnel, own6, bothIPs},
		{"VPN is down", forbids, forbids, forbids, own6, forbidsIPv4},
		{"VPN is down, no IPv6", forbids, forbids, forbids, none, network{forbidden: true}},
		{"no IPv4", none, none, none, own6, onlyIPv6},
		{"blocks addresses for documentation, no IPv4", forbids, none, none, own6, onlyIPv6},
		{"blocks addresses for documentation", forbids, home, home, own6, bothIPs},
		{"blocks an authority", home, forbids, forbids, own6, bothIPs},
		{"blocks an authority and addresses for documentation", forbids, forbids, home, own6, bothIPs},
		{"no network", none, none, none, none, noNetwork},
		{"link-local route to one address", linkLocal, tunnel, tunnel, own6, bothIPs},
		{"link-local route to two addresses", linkLocal, linkLocal, tunnel, own6, bothIPs},
		{"link-local route to the last address", tunnel, tunnel, linkLocal, own6, bothIPs},
		{"link-local route to one address, VPN is down", linkLocal, forbids, forbids, own6, forbidsIPv4},
		{"link-local route to one address, no IPv4", linkLocal, none, none, own6, onlyIPv6},
		{"only link-local routes", linkLocal, linkLocal, linkLocal, linkLocal6, onlyIPv4},
	} {
		routes := map[netip.AddrPort]string{exampleIPv4: tc.example4, authority: tc.authority, other: tc.other, exampleIPv6: tc.own6, authority6: tc.own6}
		got := routesTo([]netip.AddrPort{exampleIPv4, exampleIPv6, authority, authority6, other}, func(addr netip.AddrPort) (netip.Addr, bool) {
			from, _ := netip.ParseAddr(routes[addr])
			return from, routes[addr] == forbids
		})
		if got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// TestMeansNoRoute checks which errors mean that there is no route.
func TestMeansNoRoute(t *testing.T) {
	for no, want := range map[syscall.Errno]bool{
		syscall.ENETUNREACH: true, syscall.EAFNOSUPPORT: true,
		syscall.EACCES: false, syscall.EINVAL: false, syscall.EHOSTUNREACH: false, syscall.EPERM: false,
	} {
		err := &net.OpError{Op: "dial", Net: "udp", Err: os.NewSyscallError("connect", no)}
		if got := meansNoRoute(err); got != want {
			t.Errorf("%v: got %v, want %v", err, got, want)
		}
	}

	// See what this system says, if it has no route. That of macOS has other errors for IPv6.
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(exampleIPv6))
	if err == nil {
		_ = conn.Close()
	} else if runtime.GOOS != "darwin" && !meansNoRoute(err) {
		t.Errorf("%#v counts as a route", err)
	}
}

// TestGuardWithoutIPv4 checks that the client uses the IPv6 address of its guard on a network
// without IPv4, but not while IPv4 may still come up.
func TestGuardWithoutIPv4(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cb := newCircuitBuilder(testLogger())
		moveTo := moving(&cb.network, onlyIPv6)
		guard := pathRelay(1, "10.1.0.1", directory.RelayFlags{Guard: true})
		guard.IPv6, guard.IPv6ORPort = netip.MustParseAddr("2001:db8::1"), 443
		consensus := &directory.Consensus{ValidUntil: time.Now().Add(time.Hour), Relays: []directory.Relay{guard}}
		mustUse := func(want netip.AddrPort) {
			t.Helper()
			if hop, err := cb.guards.Select(consensus, nil); err != nil || hop.Addr != want {
				t.Fatalf("got %+v (%v), want %s", hop, err, want)
			}
		}
		mustUse(guard.IPv4AddrPort()) // It fails at once
		time.Sleep(ipv4Patience + time.Second)
		mustUse(guard.IPv6AddrPort())
		moveTo(bothIPs)
		mustUse(guard.IPv4AddrPort())
	})
}

// brokenIPv6 returns a function for an attempt to reach a directory that only works over IPv4.
func brokenIPv6(w *routeWatch) func() error {
	return func() error {
		if w.overIPv6() {
			time.Sleep(19 * time.Second) // as long as it takes to try some directories
			return errNotConnected
		}
		return nil
	}
}

// TestStartWhenIPv4ComesUp checks that a client that cannot start over IPv6 does so soon after
// IPv4 has come up, no matter how long that took.
func TestStartWhenIPv4ComesUp(t *testing.T) {
	for _, late := range []time.Duration{40 * time.Second, 5 * time.Minute, time.Hour, 4 * time.Hour} {
		for range 10 { // The waits are random
			synctest.Test(t, func(t *testing.T) {
				w := &routeWatch{}
				moveTo := moving(w, onlyIPv6)
				up := time.Now().Add(late)
				time.AfterFunc(late, func() { moveTo(bothIPs) })
				w.waitAtStart()
				startUp(brokenIPv6(w), w.look, newAppRequests(), withoutBridges)
				if took := time.Since(up); took < 0 || took > 19*time.Second+changeCheckInterval {
					t.Errorf("IPv4 came up after %v: the client started %v later", late, took)
				}
			})
		}
	}
}

// TestRefreshWhenIPv4ComesUp is the same for a client that runs, and cannot replace its
// consensus over IPv6.
func TestRefreshWhenIPv4ComesUp(t *testing.T) {
	for range 10 {
		w := &routeWatch{}
		moveTo := moving(w, onlyIPv6)
		inRefreshTestWithNetwork(t, w.look, fetching(brokenIPv6(w)), func(t *testing.T, cb *circuitBuilder) {
			time.Sleep(9 * time.Hour) // The consensus was good for 3
			moveTo(bothIPs)
			time.Sleep(minRefreshRetry + 20*time.Second)
			if until := cb.currentConsensus().ValidUntil; until.Before(time.Now()) {
				t.Errorf("client still has a consensus that expired %v ago", time.Since(until))
			}
		})
	}
}

// fetching makes a function to get a consensus from one that says whether it works.
func fetching(attempt func() error) func() (*directory.Consensus, error) {
	return func() (*directory.Consensus, error) {
		if err := attempt(); err != nil {
			return nil, err
		}
		return latestConsensus(), nil
	}
}

// TestNetworkThatKeepsChanging checks that a client does not ask the directories all the time if
// its network changes between IPv4 and only IPv6, and it cannot reach any.
func TestNetworkThatKeepsChanging(t *testing.T) {
	const lasts = 12 * time.Hour
	for _, period := range []time.Duration{17 * time.Second, 40 * time.Second, 3 * time.Minute, 20 * time.Minute} {
		start := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC) // of the clock in each test
		w := &routeWatch{find: func() network {
			if time.Since(start)/period%2 == 0 {
				return onlyIPv6
			}
			return bothIPs
		}}
		var made []time.Time
		attempt := func() error {
			if w.online() { // The others reach nobody
				made = append(made, time.Now())
			}
			return errNotConnected
		}
		check := func(what string, within int, after time.Duration) {
			if len(made) < 20 {
				t.Errorf("%s, network changes every %v: only %d attempts", what, period, len(made))
			}
			for i := within; i < len(made); i++ {
				if pause := made[i].Sub(made[i-within]); pause < minRefreshRetry && made[i].Sub(made[0]) >= after {
					t.Fatalf("%s, network changes every %v: %d attempts within %v", what, period, within+1, pause)
				}
			}
			made = nil
		}

		synctest.Test(t, func(t *testing.T) {
			startUp(func() error {
				if err := attempt(); time.Since(start) < lasts {
					return err
				}
				return nil
			}, w.look, newAppRequests(), withoutBridges)
			time.Sleep(ipv4Patience + time.Second) // until it does not wait for IPv4 any more
		})
		check("start", 2, 0) // One can be due just before the network changes

		w = &routeWatch{find: w.find}
		inRefreshTestWithNetwork(t, w.look, fetching(attempt), func(*testing.T, *circuitBuilder) { time.Sleep(lasts) })
		check("refresh", 1, 5*time.Minute) // It begins with shorter waits, on any network
	}
}

// TestAdviceAboutIPv6 checks that the user learns why the client does not use IPv6 if it cannot
// connect over IPv4, and only then.
func TestAdviceAboutIPv6(t *testing.T) {
	const advice = "does not use it while there is a route for IPv4"
	notConnected, other := notSupplied([]error{errNotConnected}), notSupplied([]error{errNothingNewer})
	for _, tc := range []struct {
		network network
		err     error
		want    bool
	}{
		{bothIPs, notConnected, true},
		{bothIPs, other, false},
		{bothIPs, nil, false},
		{onlyIPv4, notConnected, false},
		{onlyIPv6, notConnected, false},
		{network{}, notConnected, false},
	} {
		cb := newCircuitBuilder(testLogger())
		cb.network.find = tc.network.routes
		err := cb.withAdvice(tc.err)
		if text := notReady(err, false, time.Minute, time.Minute); strings.Contains(text, advice) != tc.want {
			t.Errorf("on a network with %+v, after %v, the client says %q", tc.network, tc.err, text)
		}
		if !errors.Is(err, tc.err) {
			t.Errorf("%v became %v", tc.err, err)
		}
	}
}
