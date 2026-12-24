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

// RememberBridges notes that the client uses bridges, and reports whether UsedBridges will
// know that at the next start.
func (s *Guards) RememberBridges() bool {
	next := Guards{Dir: s.Dir}
	s.DueBridges() // This saves them
	return next.UsedBridges()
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
		if g.LeaveAlone > 0 && g.failedAt.IsZero() {
			g.contact = contact{failedAt: now.Add(-outageRetry), retryDelay: g.LeaveAlone, networkWasUp: true}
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
		hops = append(hops, s.firstHop(b))
	}
	return hops
}

// A bridge can create circuits and still be of no use, if it does not get through to other
// relays. C Tor keeps such a bridge for ever. This client treats it as one that fails.

// deadEndRelays is how many relays a bridge must have failed to extend circuits to, without
// a success in between, to count as a dead end. If they are fewer, it can be their fault. It
// is not more because a client that only visits onion services has just as many second relays.
const deadEndRelays = 4

// deadEnd is what is known of a bridge that may be a dead end.
type deadEnd struct {
	extendedAt time.Time // when it last extended a circuit
	misses     int       // how many relays it has failed to extend circuits to since then
	missed     [deadEndRelays]relayID
	foundAt    time.Time     // when it last turned out to be a dead end
	retryDelay time.Duration // the one from then, which a success does not reset
}

// Extended reports that the bridge has extended a circuit to a second relay. It does nothing
// for guards, like CannotExtend and Extending.
func (s *Guards) Extended(hop *FirstHop) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.findBridge(hop)
	if g == nil {
		return
	}
	g.deadEnd.extendedAt, g.deadEnd.misses = time.Now(), 0
	if g.DeadEnd {
		g.workedAt = g.deadEnd.extendedAt
		g.forgetFailures()
		g.DeadEnd, g.LeaveAlone, s.unsaved = false, 0, true
	}
}

// CannotExtend reports that the bridge has not extended a circuit to a second relay, which
// was asked for at the given time. Only report what can be the bridge's fault: not that the
// second relay has refused, or that the link to the bridge has failed.
func (s *Guards) CannotExtend(hop *FirstHop, second [20]byte, began time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.findBridge(hop)
	if g == nil || g.DeadEnd || !began.After(g.deadEnd.extendedAt) || slices.Contains(g.deadEnd.missed[:g.deadEnd.misses], second) {
		return
	}
	g.deadEnd.missed[g.deadEnd.misses] = second
	if g.deadEnd.misses++; g.deadEnd.misses < deadEndRelays {
		return
	}
	var waited time.Duration
	if time.Since(g.deadEnd.foundAt) < day {
		waited = g.deadEnd.retryDelay // The client must not go back and forth all the time
	}
	s.avoidDeadEnd(g, waited)
	s.logger().Warn("a bridge does not get through to other relays")
}

// Extending reports that the client is about to extend a circuit from the bridge. If that is
// a dead end, this one circuit shows whether it still is. The others go over other bridges.
func (s *Guards) Extending(hop *FirstHop) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := s.findBridge(hop); g != nil && g.DeadEnd {
		s.avoidDeadEnd(g, max(g.retryDelay, time.Since(g.failedAt)))
	}
}

// Superseded reports whether the bridge is a dead end and another one that is not has
// extended a circuit since this one last did. The client then has better circuits than those
// over this bridge, which may no longer get through either, without any sign of it.
func (s *Guards) Superseded(hop *FirstHop) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.findBridge(hop)
	return g != nil && g.DeadEnd && slices.ContainsFunc(s.sample, func(other *guard) bool {
		return !other.DeadEnd && other.deadEnd.extendedAt.After(g.deadEnd.extendedAt)
	})
}

// avoidDeadEnd has the client prefer other bridges, for longer than the given time, for which
// it has done so before. Caller must hold s.mu.
func (s *Guards) avoidDeadEnd(g *guard, waited time.Duration) {
	now := time.Now()
	s.fail(g, now, waited)
	g.networkWasUp = true // or Succeeded for another one would end the wait
	g.DeadEnd, g.LeaveAlone, s.unsaved = true, g.retryDelay, true
	g.deadEnd.misses, g.deadEnd.foundAt, g.deadEnd.retryDelay = 0, now, g.retryDelay
}

// findBridge returns nil if there are no bridges but guards.
func (s *Guards) findBridge(hop *FirstHop) *guard {
	if len(s.Bridges) == 0 {
		return nil
	}
	return s.find(bridgeID(hop.Addr))
}

// DeadEnds reports whether the client can connect to one of the bridges, or could when it
// last tried, but does not get through to other relays from there.
func (s *Guards) DeadEnds() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.candidates(nil, time.Now()), func(b *guard) bool {
		return b.DeadEnd && b.failedAt.Equal(b.deadEnd.foundAt)
	})
}

// BridgesFail reports whether all bridges have failed and none has worked since.
func (s *Guards) BridgesFail() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !slices.ContainsFunc(s.candidates(nil, time.Now()), func(b *guard) bool { return b.failedAt.IsZero() })
}
