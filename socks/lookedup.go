package socks

import (
	"net/netip"
	"strings"
	"sync"
)

// maxLookedUp is how many addresses a server remembers.
const maxLookedUp = 1000

// lookedUp has the addresses that were lately looked up through Tor. It does not have to
// be exact: it only decides about a warning.
type lookedUp struct {
	mu    sync.Mutex
	addrs map[netip.Addr]struct{}
}

func (l *lookedUp) add(addr netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.addrs == nil || len(l.addrs) >= maxLookedUp {
		l.addrs = make(map[netip.Addr]struct{})
	}
	l.addrs[addr] = struct{}{}
}

func (l *lookedUp) has(addr netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.addrs[addr]
	return ok
}

// checkTarget is checkHost for a SOCKS request, which can have a name in it or an address.
//
// If an application wants to connect to an address, it often has asked a DNS server for
// it, without Tor. The user should know, so there is a warning, as in C Tor. Applications
// such as torsocks look names up through Tor first, which is fine.
func (s *Server) checkTarget(cmd byte, host string, isName bool) (string, error) {
	host, err := checkHost(host)
	if err != nil || isName || cmd != cmdConnect {
		return host, err
	}
	const reason = "an application gives an IP address, not a name: if it has looked up the name itself, " +
		"your DNS server knows it. Set it to send names to the proxy, with SOCKS5 or SOCKS4a"
	if addr := netip.MustParseAddr(strings.Trim(host, "[]")); !s.lookedUp.has(addr) && s.refusals.Allow(reason) {
		s.Logger.Warn(reason)
	}
	return host, nil
}
