package socks

import (
	"net/netip"
	"regexp"
	"strings"
)

// hostName matches the names that C Tor accepts, which may contain underscores. The
// last label has to start with a letter, as in every name that exists. Otherwise it
// can be an unusual form of an IPv4 address, such as 0x7f.1.
var hostName = regexp.MustCompile(`^([0-9A-Za-z][0-9A-Za-z_-]*\.)*[A-Za-z][0-9A-Za-z_-]*\.*$`)

// onionInside matches the names that have the address of an onion service in them, but not at
// the end. Programs make such names when they add a search domain, like "fritz.box", to a
// .onion name that they could not look up. The exit relay would learn the address.
var onionInside = regexp.MustCompile(`(^|\.)[a-z2-7]{56}\.onion\.+[^.]`)

// maxHostLen is how long a name can be in DNS, in SOCKS5 and in C Tor.
const maxHostLen = 255

// internalPrefixes are the addresses that are not on the Internet, as in C Tor's
// tor_addr_is_internal.
var internalPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::/127"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
}

// checkHost returns the host of a request in the form to use from here on, or an
// error, which does not contain the host, if it must not be sent into Tor. Names are
// in lower case, as from C Tor, so that the exit cannot tell applications apart by it.
//
// An exit relay reads the host up to a NUL, and may read it up to other characters
// too. So a .onion name followed by one would not look like a .onion name here, but
// the exit would learn it. A colon could change the port.
func checkHost(host string) (string, error) {
	// Some applications send the NUL at the end of a C string along with it.
	host = strings.TrimSuffix(host, "\x00")

	literal := host
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		literal = host[1 : len(host)-1]
	}
	if addr, err := netip.ParseAddr(literal); err == nil {
		return checkAddr(addr.Unmap())
	}

	if len(host) > maxHostLen || !hostName.MatchString(host) {
		return "", errBadHost
	}
	host = strings.ToLower(host)
	name := "." + strings.TrimRight(host, ".")
	if strings.HasSuffix(name, ".localhost") || strings.HasSuffix(name, ".local") {
		return "", errInternalHost
	}
	if onionInside.MatchString(host) {
		return "", errOnionInside
	}
	return host, nil
}

func checkAddr(addr netip.Addr) (string, error) {
	if addr.Zone() != "" { // can be any text, and has no meaning elsewhere
		return "", errBadHost
	}
	for _, prefix := range internalPrefixes {
		if prefix.Contains(addr) {
			return "", errInternalHost
		}
	}
	if addr.Is6() {
		return "[" + addr.String() + "]", nil
	}
	return addr.String(), nil
}
