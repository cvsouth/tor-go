package main

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// listenLoopback listens at an address that only this computer can reach.
func listenLoopback(addr string) (net.Listener, error) {
	local, err := parseLoopback(addr)
	if err != nil {
		return nil, err
	}
	return net.ListenTCP("tcp", net.TCPAddrFromAddrPort(local))
}

// listenDNS listens for DNS questions at an address that only this computer can reach. If
// addr is empty, it returns nil.
func listenDNS(addr string) (*net.UDPConn, error) {
	if addr == "" {
		return nil, nil
	}
	local, err := parseLoopback(addr)
	if err != nil {
		return nil, err
	}
	return net.ListenUDP("udp", net.UDPAddrFromAddrPort(local))
}

// parseLoopback parses an address to listen at, which only this computer must be able to
// reach. It does not look up names, or the DNS server of the network would learn that the
// client is started, even if the user has set bridges to hide that.
func parseLoopback(addr string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return netip.AddrPort{}, fmt.Errorf("%s is not a loopback address, such as 127.0.0.1:9050", addr)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%s has no valid port number", addr)
	}
	return netip.AddrPortFrom(ip, uint16(n)), nil
}
