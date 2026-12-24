package directory

import (
	"fmt"
	"log/slog"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/link"
)

// BootstrapCircuit builds a circuit to a directory authority, its only hop, to fetch the
// first documents from it: the consensus, the key certificates and the microdescriptors. If
// overIPv6 is set, it connects to auth.IPv6 instead of auth.Address. The circuit is ready for
// FetchViaBeginDir. The caller must close both the circuit and the link when done.
//
// It does as C Tor clients do. They do not have the authority's onion key yet, so they create
// the circuit without one. Therefore the link has to prove who the relay is, with the key that
// has auth.Fingerprint. That is not the key of auth.V3Ident, which certifies the signatures
// of the consensus.
func BootstrapCircuit(auth *DirAuthority, overIPv6 bool, logger *slog.Logger) (*circuit.Circuit, *link.Link, error) {
	addr := fmt.Sprintf("%s:%d", auth.Address, auth.ORPort)
	if overIPv6 {
		addr = auth.IPv6.String()
	}
	l, err := link.HandshakeWithRelay(link.Relay{Addr: addr, Identity: auth.Fingerprint}, logger)
	if err != nil {
		return nil, nil, fmt.Errorf("handshake with %s (%s): %w", auth.Nickname, addr, err)
	}
	l.StartReadLoop()

	circ, err := circuit.CreateFast(circuit.CreateTimeout, l, addr, logger)
	if err != nil {
		_ = l.Close()
		return nil, nil, fmt.Errorf("create circuit to %s: %w", auth.Nickname, err)
	}
	circ.StartReadLoop()
	return circ, l, nil
}
