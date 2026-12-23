package circpool

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

// Assigner assigns streams to circuits based on origin isolation policy.
// Same origin reuses the same circuit (if still healthy). Different origins
// get different circuits when the pool has capacity. .onion addresses always
// get their own dedicated circuit, never shared with clearnet origins.
type Assigner struct {
	pool    *Pool
	mu      sync.Mutex
	mapping map[string]*circuit.Circuit // origin -> circuit
	waiting map[string]struct{}         // origins with a pool.Get in progress
	changed chan struct{}               // closed and replaced when mapping or waiting changes
}

// NewAssigner creates an Assigner backed by the given pool.
func NewAssigner(pool *Pool) *Assigner {
	return &Assigner{
		pool:    pool,
		mapping: make(map[string]*circuit.Circuit),
		waiting: make(map[string]struct{}),
		changed: make(chan struct{}),
	}
}

// AssignCircuit returns a circuit for the given origin.
// Same origin reuses the same circuit (if still healthy).
// Different origins get different circuits (when pool has capacity).
// .onion addresses always get their own circuit (never shared with clearnet).
// It waits up to the pool's GetTimeout for a circuit, without holding up
// origins that already have one.
func (a *Assigner) AssignCircuit(origin string) (*circuit.Circuit, error) {
	deadline := time.Now().Add(a.pool.config.GetTimeout)
	for {
		a.mu.Lock()
		circ, fetch, err := a.pick(origin)
		changed := a.changed
		a.mu.Unlock()

		if circ != nil || err != nil {
			return circ, err
		}
		if fetch {
			return a.fetch(origin, deadline)
		}

		// Another call is getting a circuit this origin may be able to use.
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-changed:
			timer.Stop()
		case <-timer.C:
			return nil, fmt.Errorf("no circuits available: timeout waiting for circuit")
		}
	}
}

// pick returns the circuit origin should use now. If there is none it reports
// whether the caller should fetch one from the pool; if not, the caller should
// wait for a change and pick again. Caller must hold a.mu.
func (a *Assigner) pick(origin string) (circ *circuit.Circuit, fetch bool, err error) {
	if circ, ok := a.mapping[origin]; ok {
		if isCircuitHealthy(circ) {
			return circ, false, nil
		}
		delete(a.mapping, origin) // watchCircuit gives it back to the pool
	}
	if _, ok := a.waiting[origin]; ok {
		return nil, false, nil
	}
	if a.circuitCount()+len(a.waiting) < a.pool.Size() {
		a.waiting[origin] = struct{}{}
		return nil, true, nil
	}

	// Every pool circuit is spoken for, so getting one would block: share.
	if circ := a.leastUsedCircuit(origin); circ != nil {
		a.mapping[origin] = circ
		return circ, false, nil
	}
	if len(a.waiting) == 0 {
		return nil, false, fmt.Errorf("no circuits available and no fallback candidates")
	}
	return nil, false, nil
}

// fetch gets a fresh circuit from the pool for origin, which pick has marked as
// waiting. It must be called without a.mu, because it can block.
func (a *Assigner) fetch(origin string, deadline time.Time) (*circuit.Circuit, error) {
	circ, err := a.pool.getBefore(deadline)

	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.waiting, origin)
	a.notify()
	if err != nil {
		// Pool exhausted - fall back to least-loaded (reuse existing).
		circ = a.leastUsedCircuit(origin)
		if circ == nil {
			return nil, fmt.Errorf("no circuits available: %w", err)
		}
	} else {
		go a.watchCircuit(circ)
	}
	a.mapping[origin] = circ
	return circ, nil
}

// notify wakes the calls waiting for a change. Caller must hold a.mu.
func (a *Assigner) notify() {
	close(a.changed)
	a.changed = make(chan struct{})
}

// Release notifies the assigner that a circuit is no longer needed for an
// origin. Once no origin needs the circuit it is destroyed: it must not be
// given to another origin, which its exit could then link to this one.
func (a *Assigner) Release(origin string) {
	a.mu.Lock()
	circ, ok := a.mapping[origin]
	delete(a.mapping, origin)
	for _, c := range a.mapping {
		if c == circ {
			ok = false // still used by another origin
		}
	}
	a.mu.Unlock()

	if ok {
		a.pool.discard(circ)
	}
}

// circuitCount returns the number of unique healthy circuits assigned.
// Caller must hold a.mu.
func (a *Assigner) circuitCount() int {
	unique := make(map[*circuit.Circuit]struct{})
	for _, c := range a.mapping {
		if isCircuitHealthy(c) {
			unique[c] = struct{}{}
		}
	}
	return len(unique)
}

// leastUsedCircuit returns a circuit that is used by the fewest origins.
// It respects onion isolation: onion origins never reuse clearnet circuits
// and vice versa.
func (a *Assigner) leastUsedCircuit(origin string) *circuit.Circuit {
	onion := isOnion(origin)

	// Count how many origins share each circuit.
	usage := make(map[*circuit.Circuit]int)
	for o, c := range a.mapping {
		if !isCircuitHealthy(c) {
			continue
		}
		// Enforce onion/clearnet isolation.
		if onion != isOnion(o) {
			continue
		}
		usage[c]++
	}

	var best *circuit.Circuit
	bestCount := int(^uint(0) >> 1) // max int
	for c, count := range usage {
		if count < bestCount {
			bestCount = count
			best = c
		}
	}
	return best
}

// watchCircuit waits for a circuit to die, removes it from the mapping, and gives
// it back to the pool, which replaces it.
func (a *Assigner) watchCircuit(circ *circuit.Circuit) {
	<-circ.Done()

	a.mu.Lock()
	for origin, c := range a.mapping {
		if c == circ {
			delete(a.mapping, origin)
		}
	}
	a.notify()
	a.mu.Unlock()

	a.pool.Return(circ)
}

// isOnion reports whether origin is a .onion address, with or without the
// trailing dot of a fully qualified name.
func isOnion(origin string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimRight(origin, ".")), ".onion")
}

// isCircuitHealthy checks if a circuit is still alive.
func isCircuitHealthy(circ *circuit.Circuit) bool {
	select {
	case <-circ.Done():
		return false
	default:
		return true
	}
}
