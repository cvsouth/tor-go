package main

import (
	"fmt"
	"net"
)

// listenDNS listens for DNS questions at an address that only this computer can reach. If
// addr is empty, it returns nil.
func listenDNS(addr string) (*net.UDPConn, error) {
	if addr == "" {
		return nil, nil
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	if !udpAddr.IP.IsLoopback() {
		return nil, fmt.Errorf("%s is not a loopback address", addr)
	}
	return net.ListenUDP("udp", udpAddr)
}
