package pathselect

import (
	"net/netip"

	"github.com/cvsouth/tor-go/directory"
)

// FirstHop is the first relay of circuits, which is the only one that the client connects
// to itself, and the address to do that at. It is decided in one place, here, as a relay
// can have several addresses, of which the client may only reach some.
type FirstHop struct {
	*directory.Relay
	Addr netip.AddrPort // Not valid if the relay has no address that it can be reached at
}

// firstHop returns the relay with the address to connect to. That is the one for IPv4, as
// in C Tor, unless the relay has none, which a relay in the consensus always has.
func firstHop(relay *directory.Relay) *FirstHop {
	addr := relay.IPv4AddrPort()
	if !addr.IsValid() {
		addr = relay.IPv6AddrPort()
	}
	return &FirstHop{Relay: relay, Addr: addr}
}
