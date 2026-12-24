package onion

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math/big"
	"sort"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// Which HSDirs a client asks, if the consensus does not say so: hsdirSpreadFetch after each
// of hsdirNReplicas places on the ring.
const (
	hsdirNReplicas   = 2
	hsdirSpreadFetch = 3
)

// hsdirEntry pairs a relay with its computed hash ring index.
type hsdirEntry struct {
	Relay *directory.Relay
	Index [32]byte
}

// SelectHSDirs selects the HSDirs to fetch a descriptor from for the given
// blinded public key and time period, per rend-spec-v3 §2.2.3.
func SelectHSDirs(consensus *directory.Consensus, blindedKey [32]byte, periodNum, periodLength int64, srv []byte) ([]*directory.Relay, error) {
	if len(srv) == 0 {
		return nil, fmt.Errorf("no shared random value available")
	}

	// Build the hash ring of HSDir relays.
	var ring []hsdirEntry
	for i := range consensus.Relays {
		r := &consensus.Relays[i]
		if !r.Flags.HSDir || !r.Flags.Running || !r.Flags.Valid || !r.HasEd25519 {
			continue
		}
		idx := relayIndex(r.Ed25519ID[:], srv, periodNum, periodLength)
		ring = append(ring, hsdirEntry{Relay: r, Index: idx})
	}
	if len(ring) == 0 {
		return nil, fmt.Errorf("no HSDir relays in consensus")
	}

	sort.Slice(ring, func(i, j int) bool {
		return bytes.Compare(ring[i].Index[:], ring[j].Index[:]) < 0
	})

	// For each replica, compute the service index and pick hsdir_spread_fetch
	// relays starting from that position in the ring.
	selected := make(map[*directory.Relay]bool)
	var result []*directory.Relay

	replicas := consensusParam(consensus, "hsdir_n_replicas", hsdirNReplicas, 1, 16)
	spread := consensusParam(consensus, "hsdir_spread_fetch", hsdirSpreadFetch, 1, 128)
	for replica := int64(1); replica <= replicas; replica++ {
		svcIdx := serviceIndex(blindedKey, replica, periodLength, periodNum)

		// Find the first relay in the ring whose index >= svcIdx.
		start := sort.Search(len(ring), func(i int) bool {
			return bytes.Compare(ring[i].Index[:], svcIdx[:]) >= 0
		})

		count := int64(0)
		for offset := 0; offset < len(ring) && count < spread; offset++ {
			r := ring[(start+offset)%len(ring)].Relay
			if selected[r] {
				continue
			}
			selected[r] = true
			result = append(result, r)
			count++
		}
	}

	if len(result) == 0 {
		return nil, fmt.Errorf("no HSDirs selected")
	}

	// Pick one randomly from the result set.
	return result, nil
}

// PickRandomHSDir picks a random HSDir from the candidate list.
func PickRandomHSDir(candidates []*directory.Relay) (*directory.Relay, error) {
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no HSDir candidates")
	}
	idx, err := uniformRandom(len(candidates))
	if err != nil {
		return nil, err
	}
	return candidates[idx], nil
}

// serviceIndex computes hs_service_index per rend-spec-v3 §2.2.3.
// SHA3-256("store-at-idx" | blinded_public_key | INT_8(replicanum) | INT_8(period_length) | INT_8(period_num))
func serviceIndex(blindedKey [32]byte, replicanum, periodLength, periodNum int64) [32]byte {
	h := sha3.New256()
	_, _ = h.Write([]byte("store-at-idx"))
	_, _ = h.Write(blindedKey[:])
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(replicanum))
	_, _ = h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], uint64(periodLength))
	_, _ = h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], uint64(periodNum))
	_, _ = h.Write(buf[:])
	var idx [32]byte
	copy(idx[:], h.Sum(nil))
	return idx
}

// relayIndex computes hs_relay_index per rend-spec-v3 §2.2.3.
// SHA3-256("node-idx" | node_identity | shared_random_value | INT_8(period_num) | INT_8(period_length))
func relayIndex(nodeIdentity, srv []byte, periodNum, periodLength int64) [32]byte {
	h := sha3.New256()
	_, _ = h.Write([]byte("node-idx"))
	_, _ = h.Write(nodeIdentity)
	_, _ = h.Write(srv)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(periodNum))
	_, _ = h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], uint64(periodLength))
	_, _ = h.Write(buf[:])
	var idx [32]byte
	copy(idx[:], h.Sum(nil))
	return idx
}

// GetSRVForClient returns the appropriate SRV for a client to use, per
// rend-spec-v3 §2.2.4.1. Between a new TP and a new SRV, use current SRV.
// Between a new SRV and a new TP, use previous SRV. If the consensus lacks that
// value, use the disaster value for the time period.
func GetSRVForClient(consensus *directory.Consensus) ([]byte, error) {
	period, length := TimePeriodFromConsensus(consensus), timePeriodLength(consensus)
	srv := consensus.SharedRandCurrentValue
	if TimePeriod(srvStart(consensus.ValidAfter), length) == period {
		srv = consensus.SharedRandPreviousValue // There was no new TP since
	}
	if len(srv) == 0 {
		srv = disasterSRV(period, length)
	}
	return srv, nil
}

// srvStart returns when the newest shared random value at that time became the current one.
func srvStart(at time.Time) time.Time {
	return at.Truncate(24 * time.Hour) // 00:00 UTC
}

// disasterSRV computes the value that clients and services use when the
// authorities have published no shared random value, per rend-spec-v3 §2.3.1.
// SHA3-256("shared-random-disaster" | INT_8(period_length) | INT_8(period_num))
func disasterSRV(periodNum, periodLength int64) []byte {
	h := sha3.New256()
	_, _ = h.Write([]byte("shared-random-disaster"))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(periodLength))
	_, _ = h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], uint64(periodNum))
	_, _ = h.Write(buf[:])
	return h.Sum(nil)
}

// modulo bias is negligible for 1-byte random over small lists but let's
// be precise: use big.Int for uniform selection if needed.
func uniformRandom(n int) (int, error) {
	if n <= 0 {
		return 0, fmt.Errorf("n must be positive")
	}
	max := new(big.Int).SetInt64(int64(n))
	r, err := rand.Int(rand.Reader, max)
	if err != nil {
		return 0, err
	}
	return int(r.Int64()), nil
}
