package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// ipv4Patience is how long the client waits for IPv4 when there is only IPv6. After a computer
// has started, woken up or joined a network, IPv6 is often there some seconds earlier. Without
// the wait, a client whose guard has no IPv6 address would connect to another one each time.
//
// DHCP asks again after 4 seconds and after 8 more, give or take one. So this is long enough
// if one of the first three messages gets through.
const ipv4Patience = 15 * time.Second

// network is what the routes of the computer say about its connection to the Internet.
type network struct {
	ipv4, ipv6 bool // whether there is a route
	forbidden  bool // whether there are only routes for IPv4 that forbid connections
}

// routeWatch finds out whether the client connects to relays over IPv4 or IPv6. That is IPv4
// if there is any route for it. The file first_hop.go of package pathselect says why. The
// zero value is ready for use.
//
// A route that forbids connections can be what is left of a VPN that is down, so that nothing
// goes around it. Then the client is offline, also if there is IPv6.
type routeWatch struct {
	find func() network // routesToInternet if nil

	mu       sync.Mutex
	waiting  bool // for IPv4, as there is only IPv6
	onlyIPv6 bool // whether that was in vain, and there has been no IPv4 since
}

func (w *routeWatch) routes() network {
	if w.find != nil {
		return w.find()
	}
	return routesToInternet()
}

// online reports whether there is a network connection that the client can use. If there is
// only IPv6, it is not until the client has waited for IPv4.
func (w *routeWatch) online() bool {
	online, _ := w.look()
	return online
}

// overIPv6 reports whether the client has to connect over IPv6. This does not change while
// there is no network at all.
func (w *routeWatch) overIPv6() bool {
	_, overIPv6 := w.look()
	return overIPv6
}

func (w *routeWatch) look() (online, overIPv6 bool) {
	now := w.routes()
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case now.ipv4 || now.forbidden:
		w.onlyIPv6 = false
	case now.ipv6 && !w.onlyIPv6 && !w.waiting:
		w.waiting = true
		go w.waitForIPv4()
	}
	return now.ipv4 || now.ipv6 && w.onlyIPv6, w.onlyIPv6
}

// withAdvice adds to an error that the client does not use IPv6, if it could not connect and
// that may be why. A container can have a route for IPv4 although its host has only IPv6.
func (w *routeWatch) withAdvice(err error) error {
	if now := w.routes(); !errors.Is(err, errNotConnected) || !now.ipv4 || !now.ipv6 {
		return err
	}
	return fmt.Errorf("%w. This computer also has IPv6, but the client does not use it while there is a route for IPv4", err)
}

// versionChanged returns a function that reports whether the client now connects over another
// version of IP than when versionChanged was called, according to look. If so, what has failed
// in between may work now.
func versionChanged(look func() (online, overIPv6 bool)) func() bool {
	_, before := look()
	return func() bool {
		_, now := look()
		return now != before
	}
}

// waitForIPv4 notes whether there is only IPv6 for ipv4Patience. It looks every second, and
// starts again if the computer has slept, as that may now be on another network.
func (w *routeWatch) waitForIPv4() {
	only, clock := true, watchClock()
	for left := ipv4Patience; only && left > 0; left -= time.Second {
		time.Sleep(time.Second)
		only = w.routes() == network{ipv6: true}
		if clock.jump() >= clockJump {
			left, clock = ipv4Patience, watchClock()
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.waiting, w.onlyIPv6 = false, only
}

// waitAtStart returns at once unless there is only IPv6. Then it tells the user, and returns
// when the client has waited for IPv4.
func (w *routeWatch) waitAtStart() {
	waiting := func() bool {
		w.look()
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.waiting
	}
	if now := w.routes(); now.forbidden && now.ipv6 {
		fmt.Println("This computer has a route that forbids IPv4 connections. The client does not use IPv6 then, as that could go around a VPN.")
	}
	if waiting() {
		fmt.Printf("There is no IPv4 network connection. The client uses IPv6 if there is still none in %.0f seconds.\n", ipv4Patience.Seconds())
	}
	for waiting() {
		time.Sleep(time.Second)
	}
}

// Addresses that are reserved for documentation, to look for routes to
var exampleIPv4, exampleIPv6 = netip.MustParseAddrPort("192.0.2.1:9"), netip.MustParseAddrPort("[2001:db8::1]:9")

// routesToInternet reports for which versions of IP there is a route to a directory authority
// or, in case only those are blocked, to the rest of the Internet.
func routesToInternet() network {
	addrs := []netip.AddrPort{exampleIPv4, exampleIPv6}
	for _, auth := range directory.DirAuthorities {
		if addr, err := netip.ParseAddr(auth.Address); err == nil {
			addrs = append(addrs, netip.AddrPortFrom(addr, auth.ORPort))
		}
		if auth.IPv6.IsValid() {
			addrs = append(addrs, auth.IPv6)
		}
	}
	return routesTo(addrs, routeFrom)
}

// routesTo reports for which versions of IP there is a route to any of the addresses, given
// routeFrom.
func routesTo(addrs []netip.AddrPort, routeFrom func(netip.AddrPort) (netip.Addr, bool)) network {
	var from4, from6 netip.Addr
	forbidden := false
	for _, addr := range addrs {
		best := &from6
		if addr.Addr().Is4() {
			best = &from4
		}
		if best.IsValid() && !best.IsLinkLocalUnicast() {
			continue
		}
		from, forbids := routeFrom(addr)
		if from.IsValid() { // Link-local if none is better: the local network can set such a route for a few addresses
			*best = from
		}
		if forbids && addr.Addr().Is4() && addr != exampleIPv4 { // Some block what nobody should use
			forbidden = true
		}
	}
	return usable(from4, from6, forbidden)
}

// routeFrom returns the address of this computer from which the route to addr starts. It is
// not valid if there is no route, or one that forbids connections. To connect a UDP socket
// looks that up without sending anything.
func routeFrom(addr netip.AddrPort) (from netip.Addr, forbidden bool) {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return netip.Addr{}, !meansNoRoute(err)
	}
	defer func() { _ = conn.Close() }()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), false
}

// meansNoRoute reports whether a socket could not be connected because there is no route, or
// this version of IP at all. Any other error counts as a route that forbids connections: if
// that is wrong, the client is offline, but if it was the other way round, it could go around
// a VPN. On Linux, such a route gives EACCES (prohibit), EINVAL (blackhole) or EHOSTUNREACH
// (unreachable), and only a routing rule of the type unreachable looks like no route.
func meansNoRoute(err error) bool {
	for _, no := range []syscall.Errno{
		syscall.ENETUNREACH, syscall.EAFNOSUPPORT,
		10051, 10047, // The same on Windows, where package syscall has numbers of its own for them
	} {
		if errors.Is(err, no) {
			return true
		}
	}
	return false
}

// usable reports which routes the client can use, given the addresses that they start from. An
// address that is not valid means that there is no route. forbidden is whether any route for
// IPv4 forbids connections.
//
// A computer that gets no address from the network can give itself a link-local one, and a
// route that leads nowhere. That does not count for IPv6, nor for IPv4 if there is IPv6 or
// another route forbids connections.
func usable(from4, from6 netip.Addr, forbidden bool) network {
	ipv6 := from6.IsValid() && !from6.IsLinkLocalUnicast()
	ipv4 := from4.IsValid() && (!from4.IsLinkLocalUnicast() || !ipv6 && !forbidden)
	return network{ipv4: ipv4, ipv6: ipv6, forbidden: forbidden && !ipv4}
}
