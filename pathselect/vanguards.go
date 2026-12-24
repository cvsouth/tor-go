package pathselect

import (
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// How many second-layer relays the client uses and how long it keeps one, unless
// the consensus says otherwise. param-spec, C Tor and Arti have these values. The
// page on vanguards-lite says 22 days, but none of the others do.
const (
	secondLayerSize        = 4
	secondLayerMinLifetime = day
	secondLayerMaxLifetime = 12 * day
)

// avoidSecondLayer is how long the client prefers the other second-layer relays after
// one has failed. Some guards cannot connect to some relays.
const avoidSecondLayer = time.Hour

// Vanguards chooses the relays between the guard and the far end of circuits for
// onion services. It implements
// https://spec.torproject.org/vanguards-spec/vanguards-lite.html.
//
// Anyone can run an onion service and make the client build many circuits to it. If
// the relay after the guard were a random one each time, it would soon be one of
// theirs, and that relay sees which guard the client uses. So the client takes it
// from a few relays that it keeps for days. As in the spec, they are not saved: a
// restart draws new ones.
//
// The zero value is ready for use.
type Vanguards struct {
	mu          sync.Mutex
	secondLayer []vanguard
	slow        map[[20]byte]int     // See Slow
	consensus   *directory.Consensus // The latest one that Select was given
}

type vanguard struct {
	relay    *directory.Relay
	expires  time.Time
	failedAt time.Time // Zero if it did not
}

// Select returns the second and the third relay of a circuit that begins at guard.
// The third is the rendezvous point, or the relay before target if that is not nil.
//
// The target can be chosen by an onion service. The constraints for other circuits,
// on relays of one family or network, do not apply here: otherwise the target could
// rule out certain relays, which would tell the service about the others. Relays
// refuse to extend a circuit to themselves or to the relay before them, so only that
// is avoided. The target can be the guard.
func (v *Vanguards) Select(consensus *directory.Consensus, guard [20]byte, target *[20]byte) (second, third *directory.Relay, err error) {
	avoid := [][20]byte{guard}
	if target != nil {
		avoid = append(avoid, *target)
	}

	second, err = v.selectSecond(consensus, avoid)
	if err != nil {
		return nil, nil, err
	}
	avoid = append(avoid, second.Identity)
	third, err = selectMiddle(consensus, func(r *directory.Relay) bool {
		// The service sees which relay is the rendezvous point. C Tor chooses it by
		// middle weight too, so this does not tell the client from others.
		return !r.Flags.MiddleOnly && !slices.Contains(avoid, r.Identity)
	})
	if err != nil {
		return nil, nil, err
	}
	return second, third, nil
}

// Slow adds n to the number of circuits that are taking long to be extended from the guard
// to this second relay. Others are preferred only while there are any, because this need not
// be the relay's fault: anyone who can hold up the client's traffic can make it look slow.
func (v *Vanguards) Slow(second [20]byte, n int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.slow == nil {
		v.slow = make(map[[20]byte]int)
	}
	if v.slow[second] += n; v.slow[second] == 0 {
		delete(v.slow, second)
	}
}

// Failed notes that a circuit could not be extended from the guard to its second relay,
// and that the link to the guard is not to blame. The relay stays in the second layer, as
// anyone who can make it fail could otherwise have the client draw new ones until one is
// theirs.
func (v *Vanguards) Failed(second [20]byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.secondLayer {
		if v.secondLayer[i].relay.Identity == second {
			v.secondLayer[i].failedAt = time.Now()
		}
	}
}

func (v *Vanguards) selectSecond(consensus *directory.Consensus, avoid [][20]byte) (*directory.Relay, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.update(consensus, time.Now()); err != nil {
		return nil, err
	}
	var candidates, failed []*directory.Relay
	for _, g := range v.secondLayer {
		switch {
		case !g.relay.HasNtorKey || slices.Contains(avoid, g.relay.Identity):
		case time.Since(g.failedAt) < avoidSecondLayer || v.slow[g.relay.Identity] > 0:
			failed = append(failed, g.relay)
		default:
			candidates = append(candidates, g.relay)
		}
	}
	if len(candidates) == 0 {
		candidates = failed
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no suitable second-layer relays found")
	}
	// They were drawn by weight, so now each has the same chance.
	i, err := weightedRandom(make([]int64, len(candidates)))
	if err != nil {
		return nil, err
	}
	selected := *candidates[i]
	return &selected, nil
}

// update drops the second-layer relays that are too old or that the consensus no
// longer lists as suitable, and draws new ones in their place.
func (v *Vanguards) update(consensus *directory.Consensus, now time.Time) error {
	// A circuit that was begun before the consensus was replaced must not bring the
	// old one back.
	if v.consensus == nil || !consensus.ValidAfter.Before(v.consensus.ValidAfter) {
		v.consensus = consensus
	}

	listed := make(map[[20]byte]*directory.Relay)
	for i := range v.consensus.Relays {
		if r := &v.consensus.Relays[i]; r.Flags.Fast && r.Flags.Stable && r.Flags.Running && r.Flags.Valid {
			listed[r.Identity] = r
		}
	}
	now = now.Round(0) // Use the wall clock, which goes on while the computer is suspended
	v.secondLayer = slices.DeleteFunc(v.secondLayer, func(g vanguard) bool {
		return listed[g.relay.Identity] == nil || !now.Before(g.expires)
	})
	for i := range v.secondLayer {
		v.secondLayer[i].relay = listed[v.secondLayer[i].relay.Identity]
	}

	for len(v.secondLayer) < int(param(v.consensus, "guard-hs-l2-number", secondLayerSize, 1, 19)) {
		relay, err := selectMiddle(v.consensus, func(r *directory.Relay) bool {
			return r.Flags.Stable && !slices.ContainsFunc(v.secondLayer, func(g vanguard) bool { return g.relay.Identity == r.Identity })
		})
		if err != nil {
			if len(v.secondLayer) > 0 {
				return nil // A small network
			}
			return fmt.Errorf("select second-layer relay: %w", err)
		}
		v.secondLayer = append(v.secondLayer, vanguard{relay: relay, expires: now.Add(secondLayerLifetime(v.consensus))})
	}
	return nil
}

// secondLayerLifetime returns how long to keep a new second-layer relay: the greater
// of two random times, as the spec says.
func secondLayerLifetime(consensus *directory.Consensus) time.Duration {
	seconds := func(name string, d time.Duration) time.Duration {
		return time.Duration(param(consensus, name, int64(d/time.Second), 1, 1<<31-1)) * time.Second
	}
	shortest := seconds("guard-hs-l2-lifetime-min", secondLayerMinLifetime)
	longest := seconds("guard-hs-l2-lifetime-max", secondLayerMaxLifetime)
	return shortest + max(randomDuration(longest-shortest), randomDuration(longest-shortest))
}

// param returns a network parameter from the consensus, within the given limits.
func param(consensus *directory.Consensus, name string, defaultValue, least, most int64) int64 {
	value, ok := consensus.Params[name]
	if !ok {
		value = defaultValue
	}
	return min(max(value, least), most)
}
