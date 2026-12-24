package main

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"sync"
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

// routeWatch finds out whether the client connects to relays over IPv4 or IPv6. That is IPv4
// if there is any route for it. The file first_hop.go of package pathselect says why. The
// zero value is ready for use.
type routeWatch struct {
	find func() (ipv4, ipv6 bool) // routesToInternet if nil

	mu       sync.Mutex
	waiting  bool // for IPv4, as there is only IPv6
	onlyIPv6 bool // whether that was in vain, and there has been no IPv4 since
}

func (w *routeWatch) routes() (ipv4, ipv6 bool) {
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
	ipv4, ipv6 := w.routes()
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case ipv4:
		w.onlyIPv6 = false
	case ipv6 && !w.onlyIPv6 && !w.waiting:
		w.waiting = true
		go w.waitForIPv4()
	}
	return ipv4 || ipv6 && w.onlyIPv6, w.onlyIPv6
}

// waitForIPv4 notes whether there is only IPv6 for ipv4Patience. It looks every second, and
// starts again if the computer has slept, as that may now be on another network.
func (w *routeWatch) waitForIPv4() {
	only, clock := true, watchClock()
	for left := ipv4Patience; only && left > 0; left -= time.Second {
		time.Sleep(time.Second)
		ipv4, ipv6 := w.routes()
		only = ipv6 && !ipv4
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
	if waiting() {
		fmt.Printf("There is no IPv4 network connection. The client uses IPv6 if there is still none in %.0f seconds.\n", ipv4Patience.Seconds())
	}
	for waiting() {
		time.Sleep(time.Second)
	}
}

// routesToInternet reports for which versions of IP there is a route to a directory authority
// or, in case only those are blocked, to the rest of the Internet.
func routesToInternet() (ipv4, ipv6 bool) {
	addrs := []netip.AddrPort{ // reserved for documentation
		netip.MustParseAddrPort("192.0.2.1:9"),
		netip.MustParseAddrPort("[2001:db8::1]:9"),
	}
	for _, auth := range directory.DirAuthorities {
		if addr, err := netip.ParseAddr(auth.Address); err == nil {
			addrs = append(addrs, netip.AddrPortFrom(addr, auth.ORPort))
		}
		if auth.IPv6.IsValid() {
			addrs = append(addrs, auth.IPv6)
		}
	}
	return routesTo(addrs)
}

// routesTo reports for which versions of IP there is a route to any of the addresses.
func routesTo(addrs []netip.AddrPort) (ipv4, ipv6 bool) {
	var from4, from6 netip.Addr
	for _, addr := range addrs {
		from := &from6
		if addr.Addr().Is4() {
			from = &from4
		}
		if !from.IsValid() || from.IsLinkLocalUnicast() {
			*from = cmp.Or(routeFrom(addr), *from)
		}
	}
	return usable(from4, from6)
}

// routeFrom returns the address of this computer from which the route to addr starts. It is
// not valid if there is no route. To connect a UDP socket looks that up without sending
// anything.
func routeFrom(addr netip.AddrPort) netip.Addr {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return netip.Addr{}
	}
	defer func() { _ = conn.Close() }()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// usable reports which routes the client can use, given the addresses that they start from. An
// address that is not valid means that there is no route.
//
// A computer that gets no address from the network can give itself a link-local one, and a
// route that leads nowhere. That does not count for IPv6, nor for IPv4 if there is IPv6.
func usable(from4, from6 netip.Addr) (ipv4, ipv6 bool) {
	ipv6 = from6.IsValid() && !from6.IsLinkLocalUnicast()
	return from4.IsValid() && !(ipv6 && from4.IsLinkLocalUnicast()), ipv6
}
