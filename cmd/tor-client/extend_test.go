package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"

	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/onion"
)

// extend2Specs returns the link specifiers with which a C Tor client extends a circuit
// to a relay (extend_cell_format in its src/core/or/onion.c).
func extend2Specs(relay *descriptor.RelayInfo, byEd25519ID bool) []byte {
	addr := netip.MustParseAddr(relay.Address).As4()
	specs := binary.BigEndian.AppendUint16(append([]byte{2, 0, 6}, addr[:]...), relay.ORPort)
	specs = append(append(specs, 2, 20), relay.NodeID[:]...)
	if byEd25519ID && relay.Ed25519ID != [32]byte{} {
		specs[0]++
		specs = append(append(specs, 3, 32), relay.Ed25519ID[:]...)
	}
	return specs
}

// TestExtendByEd25519ID checks how the client names each kind of relay that it extends
// circuits to: by its Ed25519 identity too, if that is known and the consensus says so.
func TestExtendByEd25519ID(t *testing.T) {
	for name, tc := range map[string]struct {
		params      map[string]int64
		byEd25519ID bool
	}{
		"no parameter":   {nil, false},
		"parameter is 0": {map[string]int64{"ExtendByEd25519ID": 0}, false},
		"parameter is 1": {map[string]int64{"ExtendByEd25519ID": 1}, true},
	} {
		t.Run(name, func(t *testing.T) {
			relay := newLoopbackRelay(t)
			var mu sync.Mutex
			extended := make(map[[20]byte][]byte) // Link specifiers by RSA identity
			relay.onExtend2 = func(msg []byte) {
				mu.Lock()
				defer mu.Unlock()
				extended[[20]byte(msg[11:31])] = msg[:len(msg)-(2+2+84)]
			}
			cb := relay.circuitBuilder()
			cb.consensus.Params = tc.params
			for i := range cb.consensus.Relays {
				r := &cb.consensus.Relays[i]
				r.IPv6, r.IPv6ORPort = netip.AddrFrom16([16]byte{0x20, 1, 0xd, byte(i)}), 9001
			}

			middle, exit := relayInfoFromConsensus(&cb.consensus.Relays[1]), relayInfoFromConsensus(&cb.consensus.Relays[2])
			target := &descriptor.RelayInfo{NodeID: [20]byte{3}, Ed25519ID: [32]byte{33}, Address: "10.3.0.1", ORPort: 443, NtorOnionKey: middle.NtorOnionKey}
			// Like one with the flag NoEdConsensus, or that a service names without it.
			withoutEd25519 := &descriptor.RelayInfo{NodeID: [20]byte{4}, Address: "10.4.0.1", ORPort: 443, NtorOnionKey: middle.NtorOnionKey}

			for _, c := range []struct {
				kind  string
				build func() (*onion.BuiltCircuit, error)
				to    []*descriptor.RelayInfo
			}{
				{"ordinary", cb.tryBuildCircuit, []*descriptor.RelayInfo{middle, exit}},
				{"rendezvous", func() (*onion.BuiltCircuit, error) { return cb.BuildCircuit(nil) }, []*descriptor.RelayInfo{middle, exit}},
				{"HSDir or introduction", func() (*onion.BuiltCircuit, error) { return cb.BuildCircuit(target) }, []*descriptor.RelayInfo{middle, exit, target}},
				{"no Ed25519 identity", func() (*onion.BuiltCircuit, error) { return cb.BuildCircuit(withoutEd25519) }, []*descriptor.RelayInfo{middle, exit, withoutEd25519}},
			} {
				mu.Lock()
				clear(extended)
				mu.Unlock()
				built, err := c.build()
				if err != nil {
					t.Fatalf("%s: %v", c.kind, err)
				}
				// A service is told the identity of its rendezvous point in any case.
				if id := built.LastHop.Ed25519ID; id == [32]byte{} && built.LastHop != withoutEd25519 {
					t.Errorf("%s: LastHop has no Ed25519 identity", c.kind)
				}
				_ = built.LinkCloser.Close()

				mu.Lock()
				for _, relay := range c.to {
					if got, want := extended[relay.NodeID], extend2Specs(relay, tc.byEd25519ID); !bytes.Equal(got, want) {
						t.Errorf("%s circuit, relay %s: link specifiers\n%x, want\n%x", c.kind, relay.Address, got, want)
					}
				}
				mu.Unlock()
			}
		})
	}
}
