package pathselect

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// This file decides which address of a guard to connect to. The rules:
//
//   - With IPv4, the client uses the IPv4 addresses, as C Tor does. Whether there is IPv6 as
//     well makes no difference.
//   - Without IPv4, it uses the IPv6 addresses. The guards and their order stay the same. It
//     only passes over those without an IPv6 address, about a third. They have not failed,
//     and keep their place.
//   - If there is a route for both, but no guard that the client knows can be reached over
//     IPv4, it tries the same guards over IPv6 before it turns to a new one. It goes on
//     trying IPv4.
//   - What happens over one version of IP says nothing about the other. If there was no route
//     for a version and now there is, this is another network, and what happened on the last
//     one is forgotten. So the client returns to its usual guard at once.
//
// A client that moves between networks with and without IPv4 therefore uses one guard, or
// two if the first one has no IPv6 address. Whoever runs a network can take IPv4 away, but
// that only lets the client connect freely to three more guards at most: the first three
// that have an IPv6 address. To reach any others takes as long as with IPv4.

// Routes says over which versions of IP this computer can send anything. That does not mean
// that relays can be reached.
type Routes struct{ IPv4, IPv6 bool }

func (r Routes) has(version ipVersion) bool {
	if version == ipv4 {
		return r.IPv4
	}
	return r.IPv6
}

// FirstHop is the first relay of circuits, which is the only one that the client connects
// to itself, and the address to do that at. It is decided in one place, here, as a relay
// can have several addresses, of which the client may only reach some.
type FirstHop struct {
	*directory.Relay
	Addr netip.AddrPort
}

// ipVersion is a version of IP, as an index of arrays.
type ipVersion int

const (
	ipv4 ipVersion = iota
	ipv6
)

func (v ipVersion) String() string { return [...]string{"IPv4", "IPv6"}[v] }

func versionOf(addr netip.AddrPort) ipVersion {
	if addr.Addr().Unmap().Is4() {
		return ipv4
	}
	return ipv6
}

// address returns the relay's address for the version of IP. It is not valid if there is
// none, or if the relay is nil.
func address(relay *directory.Relay, version ipVersion) netip.AddrPort {
	switch {
	case relay == nil:
		return netip.AddrPort{}
	case version == ipv4:
		return relay.IPv4AddrPort()
	default:
		return relay.IPv6AddrPort()
	}
}

// way is a guard and the version of IP to reach it over.
type way struct {
	*guard
	*contact
	version ipVersion
}

func (g *guard) over(version ipVersion) way { return way{g, &g.contacts[version], version} }

// firstHop returns a copy of the relay with its address. That of a bridge can be an IPv6
// address in any case.
func (w way) firstHop() *FirstHop {
	relay := *w.relay
	return &FirstHop{Relay: &relay, Addr: cmp.Or(address(&relay, w.version), address(&relay, ipv6))}
}

// usual returns the way to reach a guard if everything works. ok is false if there is none,
// or if the guard is not listed.
func (s *Guards) usual(g *guard) (w way, ok bool) {
	if len(s.Bridges) > 0 { // They have one address, and the version of IP makes no difference
		return g.over(ipv4), g.relay != nil
	}
	for _, version := range []ipVersion{ipv4, ipv6} {
		if s.routes.has(version) && address(g.relay, version).IsValid() {
			return g.over(version), true
		}
	}
	return way{}, false
}

// others returns the ways to reach the same guards over IPv6 that are usually reached over
// IPv4.
func (s *Guards) others(usual []way) (others []way) {
	for _, g := range usual {
		if g.version == ipv4 && s.routes.IPv6 && address(g.relay, ipv6).IsValid() {
			others = append(others, g.over(ipv6))
		}
	}
	return others
}

// addOthers adds other ways to reach the candidates if the usual ones fail for all that the
// client knows. These come before new guards, which have to wait until they fail too.
func (s *Guards) addOthers(candidates []way, now time.Time) []way {
	known, unknown := candidates, []way(nil)
	if i := slices.IndexFunc(candidates, func(g way) bool { return !s.known(g.guard) }); i >= 0 {
		known, unknown = candidates[:i], candidates[i:]
	}
	if slices.ContainsFunc(known, func(g way) bool { return g.failedAt.IsZero() }) {
		return candidates
	}
	others := s.others(known)
	if slices.ContainsFunc(others, func(g way) bool { return g.failedAt.IsZero() || now.Sub(g.failingSince) < newGuardDelay }) {
		unknown = nil
	}
	return slices.Concat(known, others, unknown, s.others(unknown))
}

// updateRoutes finds out over which versions of IP there is a route now. Without any it is
// IPv4, as connections then fail at once. Caller must hold s.mu.
func (s *Guards) updateRoutes() {
	if len(s.Bridges) > 0 {
		return
	}
	routes := Routes{IPv4: true}
	if s.Routes != nil {
		if found := s.Routes(); found.IPv6 {
			routes = found
		}
	}
	for _, version := range []ipVersion{ipv4, ipv6} {
		if routes.has(version) && !s.routes.has(version) {
			for _, g := range s.sample {
				g.contacts[version] = contact{}
			}
		}
	}
	s.routes = routes
}
