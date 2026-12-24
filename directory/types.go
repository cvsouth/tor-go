// Package directory gets the lists of relays that circuits are built from.
//
// A consensus comes from a server that is not trusted. Pass it to ValidateSignatures,
// ParseConsensus and ValidateFreshness before use: the functions that fetch or load one
// do not check it.
package directory

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Consensus represents a parsed Tor microdescriptor consensus.
type Consensus struct {
	ValidAfter              time.Time
	FreshUntil              time.Time
	ValidUntil              time.Time
	SharedRandCurrentValue  []byte
	SharedRandPreviousValue []byte
	Relays                  []Relay
	BandwidthWeights        map[string]int64 // Wgg, Wgm, Wmg, Wmm, etc.
	Params                  map[string]int64 // Network parameters from the "params" line

	signed string // The text that the signatures cover, which a diff to the next consensus is for
}

// Relay represents a router entry in the consensus.
type Relay struct {
	Nickname        string
	Identity        [20]byte   // SHA-1 of RSA identity key (base64-decoded from "r" line)
	Address         string     // IPv4 address
	IPv6            netip.Addr // From the "a" line; zero if the relay has no IPv6 address
	IPv6ORPort      uint16     // OR port at the IPv6 address
	ORPort          uint16
	DirPort         uint16
	Flags           RelayFlags
	Bandwidth       int64  // From "w Bandwidth=" line
	MicrodescDigest string // Base64 microdesc digest from "m" line

	// Populated after microdescriptor fetch
	NtorOnionKey [32]byte
	Ed25519ID    [32]byte
	HasNtorKey   bool
	HasEd25519   bool
	Family       []string // Relays it claims as family, as "$" and an upper-case hex identity
	FamilyIDs    []string // Families it has proved to belong to
	ExitPolicy   string   // Port summary such as "accept 80,443"; empty until known
	IPv6Policy   string   // The same for IPv6 addresses; empty if it allows none, or until known
}

// IPv4AddrPort returns the address and OR port for connections over IPv4. The result is
// not valid if the relay has none.
func (r *Relay) IPv4AddrPort() netip.AddrPort {
	if ip, err := netip.ParseAddr(r.Address); err == nil && ip.Is4() && r.ORPort != 0 {
		return netip.AddrPortFrom(ip, r.ORPort)
	}
	return netip.AddrPort{}
}

// IPv6AddrPort is IPv4AddrPort for IPv6.
func (r *Relay) IPv6AddrPort() netip.AddrPort {
	if r.IPv6.IsValid() && r.IPv6ORPort != 0 {
		return netip.AddrPortFrom(r.IPv6, r.IPv6ORPort)
	}
	return netip.AddrPort{}
}

// SameFamily reports whether two relays are in the same family, meaning that one
// operator runs both, so they must not share a path. A family ID proves this. A
// family list does not, so it only counts if each relay lists the other.
func (r *Relay) SameFamily(other *Relay) bool {
	for _, id := range r.FamilyIDs {
		if slices.Contains(other.FamilyIDs, id) {
			return true
		}
	}
	return r.listsAsFamily(other) && other.listsAsFamily(r)
}

func (r *Relay) listsAsFamily(other *Relay) bool {
	return len(r.Family) > 0 && slices.Contains(r.Family, fmt.Sprintf("$%X", other.Identity))
}

// AllowsPort reports whether the relay's exit policy allows the port at most
// addresses. The relay may still refuse a particular address.
func (r *Relay) AllowsPort(port uint16) bool {
	if r.ExitPolicy == "" {
		// All that is known is the Exit flag, which takes both web ports.
		return r.Flags.Exit && (port == 80 || port == 443)
	}
	return policyAllows(r.ExitPolicy, port)
}

// AllowsIPv6Port is AllowsPort for destinations with IPv6 addresses. It is false if the
// policy is not known, as in C Tor. See circuit.Circuit.ExitAllowsIPv6.
func (r *Relay) AllowsIPv6Port(port uint16) bool {
	return policyAllows(r.IPv6Policy, port)
}

func policyAllows(policy string, port uint16) bool {
	action, ports, _ := strings.Cut(policy, " ")
	listed, ok := portListContains(ports, port)
	return ok && (action == "accept" && listed || action == "reject" && !listed)
}

// portListContains looks up a port in a list such as "80,443,6660-6669". It
// returns ok = false if the list is malformed.
func portListContains(list string, port uint16) (found, ok bool) {
	for item := range strings.SplitSeq(list, ",") {
		first, last, isRange := strings.Cut(item, "-")
		if !isRange {
			last = first
		}
		low, err := strconv.ParseUint(first, 10, 16)
		if err != nil {
			return false, false
		}
		high, err := strconv.ParseUint(last, 10, 16)
		if err != nil {
			return false, false
		}
		if uint64(port) >= low && uint64(port) <= high {
			found = true
		}
	}
	return found, true
}

// RelayFlags represents the flags assigned to a relay in the consensus.
type RelayFlags struct {
	Authority     bool
	BadExit       bool
	Exit          bool
	Fast          bool
	Guard         bool
	HSDir         bool
	MiddleOnly    bool // Not to be used at the end of a circuit
	NoEdConsensus bool // The authorities do not agree on its Ed25519 identity
	Running       bool
	Stable        bool
	V2Dir         bool // Serves directory documents to clients
	Valid         bool
}
