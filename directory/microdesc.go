package directory

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

// ParseMicrodescriptor extracts ntor-onion-key and Ed25519 identity from a microdescriptor.
func ParseMicrodescriptor(text string) (ntorKey [32]byte, ed25519Key [32]byte, hasNtor, hasEd bool) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")

		if strings.HasPrefix(line, "ntor-onion-key ") {
			keyB64 := strings.TrimSpace(line[len("ntor-onion-key "):])
			keyBytes, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(keyB64, "="))
			if err != nil || len(keyBytes) != 32 {
				continue
			}
			copy(ntorKey[:], keyBytes)
			hasNtor = true
		}

		if strings.HasPrefix(line, "id ed25519 ") {
			keyB64 := strings.TrimSpace(line[len("id ed25519 "):])
			keyBytes, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(keyB64, "="))
			if err != nil || len(keyBytes) != 32 {
				continue
			}
			copy(ed25519Key[:], keyBytes)
			hasEd = true
		}
	}
	return
}

// UpdateRelaysWithMicrodescriptors fetches microdescriptors for those of the
// given relays that have no ntor key yet, via BEGIN_DIR streams on the provided
// circuit, and updates their ntor keys and Ed25519 identities.
//
// It returns nil if the directory supplied any of them at all. A directory can
// leave out relays it does not want the client to use, so check PathFraction
// before building circuits and ask another directory if it is too low.
func UpdateRelaysWithMicrodescriptors(circ *circuit.Circuit, relays []Relay) error {
	// Build digest → relay index map
	digestToIdx := make(map[string]int)
	var digests []string
	for i, r := range relays {
		if r.MicrodescDigest == "" || r.HasNtorKey {
			continue
		}
		digest := r.MicrodescDigest
		digestToIdx[digest] = i
		digests = append(digests, digest)
	}

	if len(digests) == 0 {
		return nil
	}

	deadline := time.Now().Add(fetchTimeout) // for all the batches together
	populated := 0
	for i := 0; i < len(digests) && time.Now().Before(deadline); i += 92 {
		end := i + 92
		if end > len(digests) {
			end = len(digests)
		}
		batch := digests[i:end]

		body, err := fetchViaBeginDir(circ, "/tor/micro/d/"+strings.Join(batch, "-"), 50*1024*1024, deadline)
		if errors.Is(err, errFetchTimeout) {
			break
		}
		if err != nil {
			continue
		}

		// Parse each microdescriptor and match by SHA-256 digest
		entries := splitMicrodescriptors(string(body))
		for _, entry := range entries {
			// Compute SHA-256 digest and base64-encode to match consensus format
			hash := sha256.Sum256([]byte(entry))
			digestB64 := base64.RawStdEncoding.EncodeToString(hash[:])

			idx, ok := digestToIdx[digestB64]
			if !ok {
				continue
			}

			ntorKey, ed25519Key, hasNtor, hasEd := ParseMicrodescriptor(entry)
			if !hasNtor {
				continue
			}

			relays[idx].NtorOnionKey = ntorKey
			relays[idx].HasNtorKey = true
			if hasEd {
				relays[idx].Ed25519ID = ed25519Key
				relays[idx].HasEd25519 = true
			}
			populated++
		}
	}

	if populated == 0 {
		return fmt.Errorf("all microdescriptor batches failed: no relays populated")
	}

	return nil
}

// MinPathFraction is the PathFraction a client needs before it builds circuits
// (path-spec, "We don't build circuits until we have enough directory info").
const MinPathFraction = 0.6

// PathFraction returns the fraction of bandwidth-weighted paths through the
// consensus that can be built from the relays whose ntor keys are known. It is
// the product of the known fractions of guard, middle and exit bandwidth, each
// counted over the relays that pathselect considers for that position.
func PathFraction(c *Consensus) float64 {
	weight := func(position, class string) float64 {
		if w, ok := c.BandwidthWeights["W"+position+class]; ok {
			return float64(w)
		}
		return 10000
	}
	var guards, middles, exits coverage
	for i := range c.Relays {
		r := &c.Relays[i]
		if !r.Flags.Running || !r.Flags.Valid {
			continue
		}
		class := relayClass(r.Flags)
		if r.Flags.Guard && r.Flags.Fast {
			guards.add(r, weight("g", class))
		}
		if r.Flags.Fast {
			middles.add(r, weight("m", class))
		}
		if r.Flags.Exit && !r.Flags.BadExit {
			exits.add(r, weight("e", class))
		}
	}
	return guards.fraction() * middles.fraction() * exits.fraction()
}

// relayClass returns the letter that bandwidth-weights use for a relay's flags.
func relayClass(f RelayFlags) string {
	switch {
	case f.Guard && f.Exit:
		return "d"
	case f.Guard:
		return "g"
	case f.Exit:
		return "e"
	default:
		return "m"
	}
}

// coverage counts how much of the bandwidth for one path position belongs to
// relays whose ntor keys are known.
type coverage struct {
	knownBandwidth, bandwidth float64
	knownRelays, relays       float64
}

func (v *coverage) add(r *Relay, weight float64) {
	bandwidth := float64(r.Bandwidth) * weight
	v.bandwidth += bandwidth
	v.relays++
	if r.HasNtorKey {
		v.knownBandwidth += bandwidth
		v.knownRelays++
	}
}

func (v *coverage) fraction() float64 {
	switch {
	case v.bandwidth > 0:
		return v.knownBandwidth / v.bandwidth
	case v.relays > 0:
		return v.knownRelays / v.relays // no bandwidth listed: count relays, as the spec says
	default:
		return 0
	}
}

func splitMicrodescriptors(body string) []string {
	const marker = "onion-key\n"
	var entries []string
	for {
		idx := strings.Index(body, marker)
		if idx < 0 {
			break
		}
		// Find the next marker after this one
		rest := body[idx+len(marker):]
		nextIdx := strings.Index(rest, marker)
		var entry string
		if nextIdx < 0 {
			entry = body[idx:]
		} else {
			entry = body[idx : idx+len(marker)+nextIdx]
		}
		if strings.TrimSpace(entry) != "" {
			entries = append(entries, entry)
		}
		if nextIdx < 0 {
			break
		}
		body = body[idx+len(marker)+nextIdx:]
	}
	return entries
}
