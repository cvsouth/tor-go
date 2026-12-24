package pathselect

import (
	"cmp"
	"crypto/sha1"
	"errors"
	"io/fs"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// With Guards.Bridges set, Guards chooses among these instead of the relays that the
// consensus lists as guards. As in C Tor their order is random and stays the same, except
// that those which were used come first, and the rules for failures and for dropping old
// ones are those for guards. There are two differences. The client may try all of them at
// any time: they are the choice of the user, so nobody can lead the client to a bridge of
// theirs by making the others fail. And failures are remembered across restarts: guards
// that are gone disappear from the consensus, but bridges stay in the user's list.
//
// They have a state file of their own, so the guards are the same as before when the user
// no longer needs bridges.

// UsedBridges reports whether Guards with the same Dir have used bridges, and ForgetBridges
// was not called since then. If it is not sure, it reports true.
func (s *Guards) UsedBridges() bool {
	if s.Dir == "" {
		return false
	}
	_, err := os.Stat(s.bridgesPath())
	return !errors.Is(err, fs.ErrNotExist)
}

// ForgetBridges removes what is known of the bridges that were used before.
func (s *Guards) ForgetBridges() error {
	if !s.UsedBridges() {
		return nil
	}
	return os.Remove(s.bridgesPath())
}

func (s *Guards) bridgesPath() string { return filepath.Join(s.Dir, "bridges.json") }

// bridgeID is what a bridge has in place of the identity of a guard, because the client may
// not know that. As in C Tor, bridges are told apart by their address.
func bridgeID(addr netip.AddrPort) relayID { return sha1.Sum([]byte(addr.String())) }

// listBridges returns the bridges with all that is known of them here: their address.
func (s *Guards) listBridges() map[relayID]*directory.Relay {
	listed := make(map[relayID]*directory.Relay)
	for _, addr := range s.Bridges {
		r := &directory.Relay{Identity: bridgeID(addr), HasNtorKey: true} // The key is in its descriptor
		if ip := addr.Addr(); ip.Is4() {
			r.Address, r.ORPort = ip.String(), addr.Port()
		} else {
			r.IPv6, r.IPv6ORPort = ip, addr.Port()
		}
		listed[r.Identity] = r
	}
	return listed
}

// fillWithBridges adds the listed bridges that are not in the sample yet, and has those
// that were failing at the end of the last run wait until the others have been tried.
func (s *Guards) fillWithBridges(listed map[relayID]*directory.Relay, now time.Time) {
	first := len(s.sample)
	for id, relay := range listed {
		if !slices.ContainsFunc(s.sample, func(g *guard) bool { return g.Identity == id }) {
			s.sample = append(s.sample, &guard{Identity: id, SampledOn: randomPast(now, sampledLifetime/10), relay: relay})
			s.unsaved = true
		}
	}
	added := s.sample[first:]
	rand.Shuffle(len(added), func(i, j int) { added[i], added[j] = added[j], added[i] })

	for _, g := range s.sample {
		if c := &g.contacts[ipv4]; g.LeaveAlone > 0 && c.failedAt.IsZero() {
			*c = contact{failedAt: now.Add(-outageRetry), retryDelay: g.LeaveAlone, networkWasUp: [2]bool{true, true}}
		}
	}
}

// DueBridges returns the bridges that the client may try now, in the order in which Select
// would return them if each one fails.
func (s *Guards) DueBridges() (hops []*FirstHop) {
	s.mu.Lock()
	defer s.mu.Unlock()
	due, _ := s.due(cmp.Or(s.consensus, &directory.Consensus{}), nil) // Only drawing guards can fail
	for _, b := range due {
		hops = append(hops, b.firstHop())
	}
	return hops
}

// BridgesFail reports whether all bridges have failed and none has worked since.
func (s *Guards) BridgesFail() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !slices.ContainsFunc(s.candidates(nil, time.Now()), func(b way) bool { return b.failedAt.IsZero() })
}
