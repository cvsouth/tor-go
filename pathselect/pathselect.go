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
// allows. Check directory.Relay.AllowsPort before using that exit for another port.
func SelectExitForPort(consensus *directory.Consensus, port uint16, avoid ...*directory.Relay) (*directory.Relay, error) {
	return selectExit(consensus, avoid, port)
}

func selectExit(consensus *directory.Consensus, avoid []*directory.Relay, ports ...uint16) (*directory.Relay, error) {
	var candidates []*directory.Relay
	var weights []int64

	wee := getWeight(consensus, "Wee", 10000)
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
		if !ok || conflictAny(r, avoid) {
			continue
		}
		candidates = append(candidates, r)
		weights = append(weights, r.Bandwidth*wee/10000)
	}

	if len(candidates) == 0 {
		return nil, fmt.Errorf("no suitable exit relays found for ports %v", ports)
	}

	idx, err := weightedRandom(weights)
	if err != nil {
		return nil, err
	}
	selected := *candidates[idx]
	return &selected, nil
}

// SelectGuard selects a guard relay with Guard+Fast+Running flags, not in the same network range
// (/16 for IPv4, /32 for IPv6) or family as the exit. It has an Ed25519 identity, without which the link to it could not be authenticated.
// Each call draws a new guard. A client should use Guards instead, which keeps to the same few.
func SelectGuard(consensus *directory.Consensus, exit *directory.Relay) (*directory.Relay, error) {
	var candidates []*directory.Relay
	var weights []int64

	for i := range consensus.Relays {
		r := &consensus.Relays[i]
		if !r.Flags.Guard || !r.Flags.Fast || !r.Flags.Running || !r.Flags.Valid || !r.HasNtorKey || !r.HasEd25519 {
			continue
		}
		if conflict(r, exit) {
			continue
		}
		candidates = append(candidates, r)
		weights = append(weights, guardWeight(consensus, r))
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

// guardWeight returns the weight for drawing the relay as a guard.
func guardWeight(consensus *directory.Consensus, r *directory.Relay) int64 {
	key := "Wgg"
	if r.Flags.Exit {
		key = "Wgd"
	}
	return r.Bandwidth * getWeight(consensus, key, 10000) / 10000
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

	mw := middleWeights{
		wmm: getWeight(consensus, "Wmm", 10000),
		wmg: getWeight(consensus, "Wmg", 10000),
		wme: getWeight(consensus, "Wme", 10000),
		wmd: getWeight(consensus, "Wmd", 10000),
	}

	for i := range consensus.Relays {
		r := &consensus.Relays[i]
		if !r.Flags.Fast || !r.Flags.Running || !r.Flags.Valid || !r.HasNtorKey || !suits(r) {
			continue
		}
		candidates = append(candidates, r)
		weights = append(weights, r.Bandwidth*mw.forRelay(r)/10000)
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

	weight := middleWeights{
		wmm: getWeight(consensus, "Wbm", 10000),
		wmg: getWeight(consensus, "Wbg", 10000),
		wme: getWeight(consensus, "Wbe", 10000),
		wmd: getWeight(consensus, "Wbd", 10000),
	}
	for i := range consensus.Relays {
		r := &consensus.Relays[i]
		if !r.Flags.V2Dir || !r.Flags.Fast || !r.Flags.Running || !r.Flags.Valid || !r.HasNtorKey || conflictAny(r, avoid) {
			continue
		}
		candidates = append(candidates, r)
		weights = append(weights, r.Bandwidth*weight.forRelay(r)/10000)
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

type middleWeights struct {
	wmm, wmg, wme, wmd int64
}

func (mw middleWeights) forRelay(r *directory.Relay) int64 {
	switch {
	case r.Flags.Guard && r.Flags.Exit:
		return mw.wmd
	case r.Flags.Guard:
		return mw.wmg
	case r.Flags.Exit:
		return mw.wme
	default:
		return mw.wmm
	}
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

func getWeight(c *directory.Consensus, key string, defaultVal int64) int64 {
	if v, ok := c.BandwidthWeights[key]; ok {
		return v
	}
	return defaultVal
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
