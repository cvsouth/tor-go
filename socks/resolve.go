package socks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/onion"
	"github.com/cvsouth/tor-go/stream"
)

// handleResolve answers a RESOLVE request, with which applications such as torsocks
// look up names through Tor.
func (s *Server) handleResolve(conn net.Conn, req circpool.Request) {
	s.Logger.Debug("SOCKS5 RESOLVE")

	// torsocks also asks for the addresses of addresses.
	if addr, err := netip.ParseAddr(strings.Trim(req.Host, "[]")); err == nil {
		sendAddr(conn, addr)
		return
	}
	// A .onion name has no address, and must never reach an exit relay.
	if onion.IsOnionAddress(req.Host) {
		s.logNoRequest("resolve failed", errOnionLookup)
		sendReply(conn, replyHostUnreachable)
		return
	}

	var addr netip.Addr
	gone, stopWatching := watch(conn)
	reply, err := s.tryCircuits(gone, req, func(ctx context.Context, circ *circuit.Circuit) error {
		addrs, err := stream.ResolveContext(ctx, circ, req.Host)
		if err != nil {
			return err
		}
		addr, err = firstExternal(addrs)
		return err
	})
	stopWatching()
	if err != nil {
		s.logFailure("resolve failed", err)
		sendReply(conn, reply)
		return
	}
	sendAddr(conn, addr)
}

// firstExternal returns the first address that is on the Internet. An exit relay must
// not be able to lead applications to a computer in the user's own network.
func firstExternal(addrs []netip.Addr) (netip.Addr, error) {
	for _, addr := range addrs {
		addr = addr.Unmap()
		if _, err := checkAddr(addr); err == nil {
			return addr, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: %w", errInternalHost, &stream.EndError{Reason: endReasonResolveFailed})
}

// sendAddr sends the successful reply to a RESOLVE request.
func sendAddr(conn net.Conn, addr netip.Addr) {
	kind := byte(addrIPv4)
	if addr.Is6() {
		kind = addrIPv6
	}
	reply := append([]byte{0x05, replySuccess, 0x00, kind}, addr.AsSlice()...)
	_, _ = conn.Write(append(reply, 0, 0)) // The port has no meaning
}

// logFailure logs why a request failed. It is no error if the application gave up.
func (s *Server) logFailure(msg string, err error) {
	if errors.Is(err, errAppGone) {
		s.Logger.Debug(msg, "error", err)
		return
	}
	s.Logger.Error(msg, "error", err)
}
