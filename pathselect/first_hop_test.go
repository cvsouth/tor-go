package pathselect

import (
	"net/netip"
	"testing"

	"github.com/cvsouth/tor-go/directory"
)

func TestFirstHopAddress(t *testing.T) {
	ipv6 := netip.MustParseAddr("2001:db8::1")
	for name, test := range map[string]struct {
		relay directory.Relay
		want  string // "" if there is no address to connect to
	}{
		"IPv4":                {directory.Relay{Address: "192.0.2.1", ORPort: 9001}, "192.0.2.1:9001"},
		"both":                {directory.Relay{Address: "192.0.2.1", ORPort: 9001, IPv6: ipv6, IPv6ORPort: 443}, "192.0.2.1:9001"},
		"IPv6":                {directory.Relay{IPv6: ipv6, IPv6ORPort: 443}, "[2001:db8::1]:443"},
		"IPv4 without a port": {directory.Relay{Address: "192.0.2.1", IPv6: ipv6, IPv6ORPort: 443}, "[2001:db8::1]:443"},
		"IPv6 without a port": {directory.Relay{IPv6: ipv6}, ""},
		"not an IPv4 address": {directory.Relay{Address: "::1", ORPort: 9001}, ""},
		"none":                {directory.Relay{}, ""},
	} {
		hop := firstHop(&test.relay)
		if hop.Addr.IsValid() != (test.want != "") || test.want != "" && hop.Addr.String() != test.want {
			t.Errorf("%s: got %v, want %q", name, hop.Addr, test.want)
		}
	}
}
