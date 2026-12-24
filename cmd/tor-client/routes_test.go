package main

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// network is one that the computer can be on.
type network struct{ ipv4, ipv6 bool }

var noNetwork, onlyIPv4, onlyIPv6, bothIPs = network{}, network{ipv4: true}, network{ipv6: true}, network{ipv4: true, ipv6: true}

// routes is for routeWatch.find.
func (n network) routes() (ipv4, ipv6 bool) { return n.ipv4, n.ipv6 }

// moving has the watch report the routes of a computer that is on the given network, until
// moveTo is called.
func moving(w *routeWatch, at network) (moveTo func(network)) {
	var now atomic.Value
	now.Store(at)
	w.find = func() (ipv4, ipv6 bool) { return now.Load().(network).routes() }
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
		ipv4, ipv6         bool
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
		if ipv4, ipv6 := usable(from4, from6); ipv4 != tc.ipv4 || ipv6 != tc.ipv6 {
			t.Errorf("%s: IPv4 %v, IPv6 %v; want %v, %v", tc.name, ipv4, ipv6, tc.ipv4, tc.ipv6)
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
		if is4, is6 := routesTo(tc.addrs); is4 != tc.is4 || is6 != tc.is6 {
			t.Errorf("%v: IPv4 %v, IPv6 %v; want %v, %v", tc.addrs, is4, is6, tc.is4, tc.is6)
		}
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
