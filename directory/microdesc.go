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

// applyMicrodescriptor sets the relay's fields that come from its
// microdescriptor. It returns false if the microdescriptor has no ntor key.
func (r *Relay) applyMicrodescriptor(text string) bool {
	ntorKey, ed25519Key, hasNtor, hasEd := ParseMicrodescriptor(text)
	if !hasNtor {
		return false
	}
	r.NtorOnionKey, r.HasNtorKey = ntorKey, true
	if hasEd && !r.Flags.NoEdConsensus {
		r.Ed25519ID, r.HasEd25519 = ed25519Key, true
	}

	r.ExitPolicy = "reject 1-65535" // what a missing "p" line means
	for line := range strings.Lines(text) {
		// Cloned because text is part of a response with hundreds of microdescriptors,
		// which would stay in memory as long as the relay does.
		keyword, args, _ := strings.Cut(strings.Clone(strings.TrimSpace(line)), " ")
		switch keyword {
		case "family":
			r.Family = parseFamily(args)
		case "family-ids":
			r.FamilyIDs = strings.Fields(args)
		case "p":
			r.ExitPolicy = args
		case "p6":
			r.IPv6Policy = args
		}
	}
	return true
}

// parseFamily returns the relays in a family list that are named by identity. It
// drops nicknames, which anyone can use.
func parseFamily(args string) []string {
	const length = 1 + 40 // "$" and a hex SHA-1, which "=name" or "~name" may follow
	var family []string
	for _, member := range strings.Fields(args) {
		if len(member) >= length && member[0] == '$' {
			family = append(family, strings.ToUpper(member[:length]))
		}
	}
	return family
}

// MicrodescsPerRequest is how many microdescriptors are asked for at once. The
// limit of 92 in dir-spec is for requests that may pass through an HTTP proxy;
// over BEGIN_DIR, C Tor also asks for up to 500.
const MicrodescsPerRequest = 500

// maxMicrodescsBytes limits the answer to one such request, without compression. Relays
// may publish 20 kB each, but the 500 longest microdescriptors have about 500 kB in all.
const maxMicrodescsBytes = 10 * 1024 * 1024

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
	lastErr := errors.New("the directory sent none of those asked for")
	for i := 0; i < len(digests) && time.Now().Before(deadline); i += MicrodescsPerRequest {
		end := i + MicrodescsPerRequest
		if end > len(digests) {
			end = len(digests)
		}
		batch := digests[i:end]

		body, err := fetchViaBeginDir(circ, "/tor/micro/d/"+strings.Join(batch, "-"), heldConsensus{}, maxMicrodescsBytes, deadline)
		if err != nil {
			lastErr = err
			if errors.Is(err, errFetchTimeout) {
				break
			}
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

			if relays[idx].applyMicrodescriptor(entry) {
				populated++
			}
		}
	}

	if populated == 0 {
		return fmt.Errorf("all microdescriptor batches failed: %w", lastErr)
	}

	return nil
}

// MinPathFraction returns the PathFraction a client needs before it builds circuits
// (path-spec, "We don't build circuits until we have enough directory info"). The
// authorities can set it as a percentage in the consensus, from 25 to 95.
func (c *Consensus) MinPathFraction() float64 {
	percent, ok := c.Params["min_paths_for_circs_pct"]
	if !ok {
		percent = 60
	}
	return float64(min(max(percent, 25), 95)) / 100
}

// ExtendByEd25519ID reports whether clients are to name relays by their Ed25519 identity
// too when they extend circuits. Without the parameter they are not, as in C Tor.
func (c *Consensus) ExtendByEd25519ID() bool {
	return c.Params["ExtendByEd25519ID"] > 0
}

// PathFraction returns the fraction of bandwidth-weighted paths through the
// consensus that can be built from the relays whose ntor keys are known. It is
// the product of the known fractions of guard, middle and exit bandwidth, each
// counted over the relays that pathselect considers for that position. A relay
// that turns out not to qualify, such as a guard whose microdescriptor has no
// Ed25519 identity, is left out, but until then it counts as one that is missing.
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
		if r.mayBeGuard() {
			guards.add(r, weight("g", class))
		}
		if r.Flags.Fast {
			middles.add(r, weight("m", class))
		}
		if r.Flags.Exit && !r.Flags.BadExit && r.AllowsPort(80) && r.AllowsPort(443) {
			exits.add(r, weight("e", class))
		}
	}
	return guards.fraction() * middles.fraction() * exits.fraction()
}

// mayBeGuard reports whether the relay is one that pathselect uses as a guard, or
// could be once its microdescriptor is known.
func (r *Relay) mayBeGuard() bool {
	return r.Flags.Guard && r.Flags.Fast && !r.Flags.NoEdConsensus && (r.HasEd25519 || !r.HasNtorKey)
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
