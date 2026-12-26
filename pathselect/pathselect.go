// Package pathselect chooses the relays for circuits. Use Guards for the first one: it
// keeps to the same few relays, on which the anonymity of a client depends.
package pathselect

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net/netip"
	"slices"

	"github.com/cvsouth/tor-go/directory"
)

// Path represents a selected guard → middle → exit path.
type Path struct {
	Guard  directory.Relay
	Middle directory.Relay
	Exit   directory.Relay
}

// SelectPath selects a 3-hop path from the consensus. Each call draws a new guard, so a
// client that uses it for its circuits soon shows its address to a hostile one. Use
// Guards, SelectExit and SelectMiddle instead.
func SelectPath(consensus *directory.Consensus) (*Path, error) {
	exit, err := SelectExit(consensus)
	if err != nil {
		return nil, fmt.Errorf("select exit: %w", err)
	}

	guard, err := SelectGuard(consensus, exit)
	if err != nil {
		return nil, fmt.Errorf("select guard: %w", err)
	}

	middle, err := SelectMiddle(consensus, guard, exit)
	if err != nil {
		return nil, fmt.Errorf("select middle: %w", err)
	}

	return &Path{Guard: *guard, Middle: *middle, Exit: *exit}, nil
}

// SelectExit selects an exit relay with the Exit flag and no BadExit, for use when
// the destination port is not known yet. The exit allows at least the web ports. It is
// not in the same network range or family as any of the relays to avoid.
//
// A client should select the guard first and avoid that here. The other way round, an
// exit near its guard would make it turn to another guard.
func SelectExit(consensus *directory.Consensus, avoid ...*directory.Relay) (*directory.Relay, error) {
	return selectExit(consensus, avoid, 80, 443)
}

// SelectExitForPort is SelectExit for a known destination port, which the exit
// allows. Check SuitsPort before using that exit for another port.
func SelectExitForPort(consensus *directory.Consensus, port uint16, avoid ...*directory.Relay) (*directory.Relay, error) {
	return selectExit(consensus, avoid, port)
}

// longLivedPorts are those whose connections tend to stay open for long. It is the default of
// LongLivedPorts in C Tor.
var longLivedPorts = []uint16{21, 22, 706, 1863, 5050, 5190, 5222, 5223, 6523, 6667, 6697, 8300}

// SuitsPort reports whether an exit is good for connections to a port: it allows the port and,
// if they tend to stay open for long, the relay is a stable one.
func SuitsPort(exit *directory.Relay, port uint16) bool {
	return exit.AllowsPort(port) && (exit.Flags.Stable || !slices.Contains(longLivedPorts, port))
}

// selectExit selects an exit that allows all of the ports. As in C Tor, one that is not fast,
// or not stable although a port needs that, is better than none.
func selectExit(consensus *directory.Consensus, avoid []*directory.Relay, ports ...uint16) (*directory.Relay, error) {
	candidates := exitsForPorts(consensus, avoid, ports)
	stable := slices.ContainsFunc(ports, func(port uint16) bool { return slices.Contains(longLivedPorts, port) })
	var good []*directory.Relay
	for _, r := range candidates {
		if r.Flags.Fast && (r.Flags.Stable || !stable) {
			good = append(good, r)
		}
	}
	if len(good) > 0 {
		candidates = good
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no suitable exit relays found for ports %v", ports)
	}

	weight := consensus.WeightedBandwidth(directory.AsExit)
	weights := make([]int64, len(candidates))
	for i, r := range candidates {
		weights[i] = weight(r)
	}
	idx, err := weightedRandom(weights)
	if err != nil {
		return nil, err
	}
	selected := *candidates[idx]
	return &selected, nil
}

// exitsForPorts returns the exits that allow all of the ports, except those near a relay to
// avoid.
func exitsForPorts(consensus *directory.Consensus, avoid []*directory.Relay, ports []uint16) (exits []*directory.Relay) {
	allowed := make(map[string]bool) // by policy: thousands of exits share a few hundred

	for i := range consensus.Relays {
		r := &consensus.Relays[i]
		if !r.Flags.Exit || r.Flags.BadExit || !r.Flags.Running || !r.Flags.Valid || !r.HasNtorKey {
			continue
		}
		ok, known := allowed[r.ExitPolicy]
		if !known {
			ok = !slices.ContainsFunc(ports, func(port uint16) bool { return !r.AllowsPort(port) })
			allowed[r.ExitPolicy] = ok
		}
		if ok && !conflictAny(r, avoid) {
			exits = append(exits, r)
		}
	}
	return exits
}

// SelectGuard selects a guard relay with Guard+Fast+Running flags, not in the same network range
// (/16 for IPv4, /32 for IPv6) or family as the exit. It has an Ed25519 identity, without which the link to it could not be authenticated.
// Each call draws a new guard. A client should use Guards instead, which keeps to the same few.
func SelectGuard(consensus *directory.Consensus, exit *directory.Relay) (*directory.Relay, error) {
	var candidates []*directory.Relay
	var weights []int64

	weight := consensus.WeightedBandwidth(directory.AsGuard)
	for i := range consensus.Relays {
		r := &consensus.Relays[i]
		if !r.Flags.Guard || !r.Flags.Fast || !r.Flags.Running || !r.Flags.Valid || !r.HasNtorKey || !r.HasEd25519 {
			continue
		}
		if conflict(r, exit) {
			continue
		}
		candidates = append(candidates, r)
		weights = append(weights, weight(r))
	}

	if len(candidates) == 0 {
		return nil, fmt.Errorf("no suitable guard relays found")
	}

	idx, err := weightedRandom(weights)
	if err != nil {
		return nil, err
	}
	selected := *candidates[idx]
	return &selected, nil
}

// SelectMiddle selects a middle relay with Fast+Running flags, not in the same network range (/16 for
// IPv4, /32 for IPv6) or family as guard or exit.
func SelectMiddle(consensus *directory.Consensus, guard, exit *directory.Relay) (*directory.Relay, error) {
	return selectMiddle(consensus, func(r *directory.Relay) bool { return !conflict(r, guard) && !conflict(r, exit) })
}

// selectMiddle selects a relay by middle weight among those that suit the caller.
func selectMiddle(consensus *directory.Consensus, suits func(*directory.Relay) bool) (*directory.Relay, error) {
	var candidates []*directory.Relay
	var weights []int64

	weight := consensus.WeightedBandwidth(directory.AsMiddle)
	for i := range consensus.Relays {
		r := &consensus.Relays[i]
		if !r.Flags.Fast || !r.Flags.Running || !r.Flags.Valid || !r.HasNtorKey || !suits(r) {
			continue
		}
		candidates = append(candidates, r)
		weights = append(weights, weight(r))
	}

	if len(candidates) == 0 {
		return nil, fmt.Errorf("no suitable middle relays found")
	}

	idx, err := weightedRandom(weights)
	if err != nil {
		return nil, err
	}
	selected := *candidates[idx]
	return &selected, nil
}

// SelectDirCache selects a directory cache with V2Dir+Fast+Running flags, to be used as the last hop
// of a circuit for directory requests. It avoids relays in the same way as SelectExit.
func SelectDirCache(consensus *directory.Consensus, avoid ...*directory.Relay) (*directory.Relay, error) {
	var candidates []*directory.Relay
	var weights []int64

	weight := consensus.WeightedBandwidth(directory.AsDirCache)
	for i := range consensus.Relays {
		r := &consensus.Relays[i]
		if !r.Flags.V2Dir || !r.Flags.Fast || !r.Flags.Running || !r.Flags.Valid || !r.HasNtorKey || conflictAny(r, avoid) {
			continue
		}
		candidates = append(candidates, r)
		weights = append(weights, weight(r))
	}

	if len(candidates) == 0 {
		return nil, fmt.Errorf("no suitable directory caches found")
	}

	idx, err := weightedRandom(weights)
	if err != nil {
		return nil, err
	}
	selected := *candidates[idx]
	return &selected, nil
}

// sameNetwork reports whether two relays have IPv4 addresses in the same /16 or IPv6
// addresses in the same /32. An address that is missing matches no other.
func sameNetwork(a, b *directory.Relay) bool {
	aIPv4, _ := netip.ParseAddr(a.Address)
	bIPv4, _ := netip.ParseAddr(b.Address)
	return samePrefix(aIPv4, bIPv4, 16) || samePrefix(a.IPv6, b.IPv6, 32)
}

func samePrefix(a, b netip.Addr, bits int) bool {
	prefix, _ := a.Prefix(bits) // Zero, which contains nothing, if a is not valid
	return prefix.Contains(b)
}

// weightedRandom selects an index proportional to the given weights using crypto/rand.
func weightedRandom(weights []int64) (int, error) {
	if len(weights) == 0 {
		return 0, fmt.Errorf("empty weights")
	}

	var total int64
	for _, w := range weights {
		if w < 0 {
			w = 0
		}
		total += w
	}

	if total <= 0 {
		// All zero weights - uniform random (unbiased)
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(weights))))
		if err != nil {
			return 0, fmt.Errorf("crypto/rand: %w", err)
		}
		return int(n.Int64()), nil
	}

	// Generate random value in [0, total) without modulo bias
	n, err := rand.Int(rand.Reader, big.NewInt(total))
	if err != nil {
		return 0, fmt.Errorf("crypto/rand: %w", err)
	}
	r := n.Int64()

	var cumulative int64
	for i, w := range weights {
		if w < 0 {
			w = 0
		}
		cumulative += w
		if r < cumulative {
			return i, nil
		}
	}

	return len(weights) - 1, nil
}
