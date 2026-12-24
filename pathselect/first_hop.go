package pathselect

import (
	"cmp"
	"net/netip"

	"github.com/cvsouth/tor-go/directory"
)

// This file decides which address of a guard to connect to. The rules:
//
//   - If there is a route for IPv4, the client uses the IPv4 addresses, as C Tor does. This is
//     also so if there is IPv6 as well, and if nothing answers over IPv4. Otherwise it would
//     connect past a VPN that only carries IPv4 while that is down.
//   - If there is none, it uses the IPv6 addresses. The guards and their order stay the same.
//     It only passes over those without an IPv6 address, about a third. They have not failed,
//     and keep their place.
//   - A change from one to the other means that this is another network, so what happened to
//     connections before is forgotten. The client returns to its usual guard at once.
//
// A client that moves between networks with and without IPv4 therefore uses one guard, or
// two if the first one has no IPv6 address. Whoever runs a network can take IPv4 away, but
// that only lets the client connect freely to three more guards at most: the first three
// that have an IPv6 address. To reach any others takes as long as with IPv4.

// FirstHop is the first relay of circuits, which is the only one that the client connects
// to itself, and the address to do that at. It is decided in one place, here, as a relay
// can have several addresses, of which the client may only reach some.
type FirstHop struct {
	*directory.Relay
	Addr netip.AddrPort
}

// address returns the relay's address for the version of IP in use. It is not valid if there
// is none, or if the relay is nil. A bridge has one address, whichever version that is for.
func (s *Guards) address(relay *directory.Relay) netip.AddrPort {
	switch {
	case relay == nil:
		return netip.AddrPort{}
	case len(s.Bridges) > 0:
		return cmp.Or(relay.IPv4AddrPort(), relay.IPv6AddrPort())
	case s.overIPv6:
		return relay.IPv6AddrPort()
	default:
		return relay.IPv4AddrPort()
	}
}

// firstHop returns a copy of the guard's relay with the address to connect to.
func (s *Guards) firstHop(g *guard) *FirstHop {
	relay := *g.relay
	return &FirstHop{Relay: &relay, Addr: s.address(&relay)}
}

// reachable reports whether the guard is listed, with an address for the version of IP in use.
func (s *Guards) reachable(g *guard) bool { return s.address(g.relay).IsValid() }

// findAt is find for reports about a connection to addr. It returns nil if that is not of the
// version of IP in use, as such a report is about the network that the client was on before.
func (s *Guards) findAt(identity [20]byte, addr netip.AddrPort) *guard {
	if len(s.Bridges) > 0 {
		return s.find(bridgeID(addr))
	}
	if addr.Addr().Is4() == s.overIPv6 {
		return nil
	}
	return s.find(identity)
}

// checkVersion finds out which version of IP to use now, which makes no difference for
// bridges. Caller must hold s.mu.
func (s *Guards) checkVersion() {
	if len(s.Bridges) > 0 {
		return
	}
	overIPv6 := s.OverIPv6 != nil && s.OverIPv6()
	if overIPv6 == s.overIPv6 {
		return
	}
	s.overIPv6 = overIPv6
	for _, g := range s.sample {
		g.contact = contact{}
	}
	if overIPv6 {
		s.logger().Info("there is no IPv4 network connection, so connecting to entry guards over IPv6")
	} else {
		s.logger().Info("connecting to entry guards over IPv4 again")
	}
}
