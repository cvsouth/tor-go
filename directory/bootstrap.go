package directory

import (
	"fmt"
	"log/slog"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/link"
)

// BootstrapCircuit builds a 1-hop circuit to a directory authority for
// bootstrapping (fetching consensus, key certificates, microdescriptors).
// The caller must close both the circuit and the link when done.
//
// relayInfo contains the authority's relay identity (NodeID) and ntor-onion-key,
// and must be authentic: the ntor handshake proves only that the relay holds the
// private half of that onion key. FetchAuthorityDescriptor returns one checked
// against the authority's fingerprint. Note: the relay's NodeID differs from the
// authority's V3Ident (voting key) — the ntor handshake requires the relay NodeID.
//
// The circuit's read loop is started before returning because bootstrap
// circuits are used immediately for FetchViaBeginDir, which requires the
// read loop to dispatch relay cells to streams.
func BootstrapCircuit(auth *DirAuthority, relayInfo *descriptor.RelayInfo, logger *slog.Logger) (*circuit.Circuit, *link.Link, error) {
	if logger == nil {
		logger = slog.Default()
	}

	addr := fmt.Sprintf("%s:%d", auth.Address, auth.ORPort)

	// Pin the link to the authority's Ed25519 identity when it is known, which it
	// is once FetchAuthorityDescriptor has read it from the signed descriptor.
	// Without it the link itself is unauthenticated and only the ntor handshake
	// below proves who the relay is.
	var pin []byte
	var zeroEd [32]byte
	if auth.Ed25519ID != zeroEd {
		pin = auth.Ed25519ID[:]
	}

	l, err := link.HandshakeWithPinning(addr, pin, logger)
	if err != nil {
		return nil, nil, fmt.Errorf("handshake with %s (%s): %w", auth.Nickname, addr, err)
	}

	l.StartReadLoop()

	circ, err := circuit.Create(l, relayInfo, logger)
	if err != nil {
		_ = l.Close()
		return nil, nil, fmt.Errorf("create circuit to %s: %w", auth.Nickname, err)
	}

	circ.StartReadLoop()

	return circ, l, nil
}

// BootstrapCircuitIPv6 is BootstrapCircuit for the IPv6 address of the authority. It does as C
// Tor clients do: they do not have the authority's onion key yet, so they create the circuit
// without one. The link then has to prove who the relay is, with the key that has
// auth.Fingerprint.
func BootstrapCircuitIPv6(auth *DirAuthority, logger *slog.Logger) (*circuit.Circuit, *link.Link, error) {
	addr := auth.IPv6.String()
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
