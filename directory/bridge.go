package directory

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
)

// maxDescriptorBytes is the upper bound on the size of the descriptor of a bridge (256 KB).
const maxDescriptorBytes = 256 * 1024

// FetchBridgeDescriptor gets the keys and the family of a bridge, which is in no consensus,
// from the bridge itself. It is the only hop of circ. The identities are those that it has
// proved on the link, and addr is where the client reaches it. The document is small, so
// unlike other requests this one has a timeout of its own.
func FetchBridgeDescriptor(
	circ *circuit.Circuit, addr netip.AddrPort, identity [20]byte, ed25519ID [32]byte, timeout time.Duration,
) (*Relay, error) {
	body, err := fetchViaBeginDir(circ, "/tor/server/authority.z", heldConsensus{}, maxDescriptorBytes, time.Now().Add(timeout))
	if err != nil {
		return nil, fmt.Errorf("fetch descriptor of bridge: %w", err)
	}
	info, err := descriptor.ParseBridge(string(body))
	if err != nil {
		return nil, fmt.Errorf("parse descriptor of bridge: %w", err)
	}
	if info.NodeID != identity || info.Ed25519ID != ed25519ID {
		return nil, errors.New("the bridge sent the descriptor of another relay")
	}
	return bridgeRelay(info, addr), nil
}

// bridgeRelay returns the bridge in the form of a relay from the consensus. As in C Tor,
// addr replaces the address of its kind in the descriptor.
func bridgeRelay(info *descriptor.BridgeInfo, addr netip.AddrPort) *Relay {
	r := &Relay{
		Identity:     info.NodeID,
		Address:      info.Address,
		ORPort:       info.ORPort,
		IPv6:         info.IPv6.Addr(),
		IPv6ORPort:   info.IPv6.Port(),
		NtorOnionKey: info.NtorOnionKey,
		HasNtorKey:   true,
		Ed25519ID:    info.Ed25519ID,
		HasEd25519:   true,
		Family:       parseFamily(info.Family),
		FamilyIDs:    info.FamilyIDs,
	}
	if addr.Addr().Is4() {
		r.Address, r.ORPort = addr.Addr().String(), addr.Port()
	} else {
		r.IPv6, r.IPv6ORPort = addr.Addr(), addr.Port()
	}
	return r
}
