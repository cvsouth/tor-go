package socks

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	s.Logger.Debug("RESOLVE")

	// torsocks also asks for the addresses of addresses.
	if addr, err := netip.ParseAddr(strings.Trim(req.Host, "[]")); err == nil {
		s.sendAddr(conn, addr)
		return
	}
	// A .onion name has no address, and must never reach an exit relay.
	if onion.IsOnionAddress(req.Host) {
		s.logNoRequest("resolve failed", errOnionLookup)
		sendReply(conn, replyHostUnreachable)
		return
	}

	var addr netip.Addr
	up := s.startReading(conn, req)
	defer s.untrackUpload(up)
	reply, err := s.tryCircuits(up.gone, req, func(ctx context.Context, circ *circuit.Circuit) error {
		addrs, err := stream.ResolveContext(ctx, circ, req.Host)
		if err != nil {
			return err
		}
		if addrs, err = external(addrs); err == nil {
			addr = addrs[0]
		}
		return err
	})
	up.stop()
	if err != nil {
		s.logFailure("resolve failed", reply, err)
		sendReply(conn, reply)
		return
	}
	s.sendAddr(conn, addr)
}

// external returns the addresses that are on the Internet, or an error if there are none.
// An exit relay must not be able to lead applications to a computer in the user's own
// network.
func external(addrs []netip.Addr) ([]netip.Addr, error) {
	var found []netip.Addr
	for _, addr := range addrs {
		addr = addr.Unmap()
		if _, err := checkAddr(addr); err == nil {
			found = append(found, addr)
		}
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("%w: %w", errInternalHost, &stream.EndError{Reason: endReasonResolveFailed})
	}
	return found, nil
}

// sendAddr sends the successful reply to a RESOLVE request.
func (s *Server) sendAddr(conn net.Conn, addr netip.Addr) {
	s.lookedUp.add(addr)
	answer(conn, replySuccess, addr)
}

// logFailure logs why a request failed. It is no error if the application gave up. As
// applications can repeat such a request all the time, the others are only an error once a
// minute for each reply.
func (s *Server) logFailure(msg string, reply byte, err error) {
	level := slog.LevelDebug
	if !errors.Is(err, errAppGone) && s.refusals.Allow(fmt.Sprint(msg, reply)) {
		level = slog.LevelError
	}
	s.Logger.Log(context.Background(), level, msg, "error", err)
}
