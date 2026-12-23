package circpool

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

const (
	// attachGrace is how long a caller has to open its stream on a circuit it
	// was given. A circuit without streams is not closed before that.
	attachGrace = 10 * time.Second
	// sweepInterval is how often circuits are checked for being due to retire,
	// or for having become unused.
	sweepInterval = 15 * time.Second

	// Circuits that are replaced because their exit refused a host are limited to
	// replaceBurst at once and one per replaceInterval after that. Without a
	// limit, an application that keeps trying a port no exit allows would have
	// the client build circuits all the time.
	replaceBurst    = 8
	replaceInterval = 30 * time.Second
)

// Request describes a stream that needs a circuit.
type Request struct {
	Host string // destination host
	Port uint16 // destination port; does not influence the choice yet

	// Isolation, if set, keeps the stream apart from all streams with another
	// value or none: they never share a circuit. Streams with the same value
	// share one, whatever their host.
	Isolation string
}

// key identifies the streams that go on the same circuit.
type key struct {
	isolation string
	host      string // empty for isolated clearnet streams
}

func (r Request) key() key {
	k := key{isolation: r.Isolation}
	if r.Isolation == "" || isOnion(r.Host) {
		k.host = r.Host
	}
	return k
}

// assignment is a circuit that has been given to streams.
type assignment struct {
	circ     *circuit.Circuit
	isolated bool
	onion    bool // used for .onion addresses, not clearnet hosts
	firstUse time.Time
	lastUse  time.Time       // last time it was assigned or seen to have streams
	refused  map[string]bool // hosts that its exit refused
	unused   chan struct{}   // closed to have watch destroy the circuit
}

// idle reports whether the circuit has no streams, and none on their way.
func (u *assignment) idle(grace time.Duration) bool {
	return u.circ.StreamCount() == 0 && time.Since(u.lastUse) >= grace
}

// Assigner assigns streams to circuits based on isolation policy.
//
// Streams that ask for isolation get a circuit of their own, or an error. For
// the others, the same host reuses the same circuit, and different hosts get
// different circuits while the pool has capacity. .onion addresses are never
// put on a circuit with clearnet hosts.
//
// A circuit gets no new streams once the pool's MaxAge has passed since its
// first use, so that a host does not see the same exit for ever. An isolated
// circuit is one session of an application, which a change of exit could break,
// so for those the time counts from the last use. In both cases the circuit is
// destroyed only after its last stream has ended.
type Assigner struct {
	pool     *Pool
	grace    time.Duration // attachGrace, except in tests
	mu       sync.Mutex
	circuits map[*assignment]struct{} // circuits that take new streams
	retired  map[*assignment]struct{} // circuits that do not, but still have streams
	mapping  map[key]*assignment      // which of circuits the streams of a key go on
	waiting  map[key]struct{}         // keys with a pool.getBefore in progress
	changed  chan struct{}            // closed and replaced when any of these changes

	replacements int       // circuits that may be replaced for refusing a host
	replenished  time.Time // when replacements was last topped up
}

// NewAssigner creates an Assigner backed by the given pool. It works until the
// pool is closed.
func NewAssigner(pool *Pool) *Assigner {
	return newAssigner(pool, attachGrace, sweepInterval)
}

func newAssigner(pool *Pool, grace, sweepEvery time.Duration) *Assigner {
	a := &Assigner{
		pool:         pool,
		grace:        grace,
		circuits:     make(map[*assignment]struct{}),
		retired:      make(map[*assignment]struct{}),
		mapping:      make(map[key]*assignment),
		waiting:      make(map[key]struct{}),
		changed:      make(chan struct{}),
		replacements: replaceBurst,
		replenished:  time.Now(),
	}
	go a.sweepEvery(sweepEvery)
	return a
}

// AssignCircuit returns a circuit for a stream to the given origin that has not
// asked for isolation. See Assign.
func (a *Assigner) AssignCircuit(origin string) (*circuit.Circuit, error) {
	return a.Assign(Request{Host: origin})
}

// Assign returns the circuit for a new stream. The caller should open the stream
// right away, because a circuit without streams can be closed after a while.
//
// It waits up to the pool's GetTimeout for a circuit, without holding up
// requests for which there already is one.
func (a *Assigner) Assign(req Request) (*circuit.Circuit, error) {
	deadline := time.Now().Add(a.pool.config.GetTimeout)
	for {
		a.mu.Lock()
		circ, fetch, err := a.pick(req)
		changed := a.changed
		a.mu.Unlock()

		if circ != nil || err != nil {
			return circ, err
		}
		if fetch {
			return a.fetch(req, deadline)
		}

		// Another call is getting a circuit this stream may be able to use.
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-changed:
			timer.Stop()
		case <-timer.C:
			return nil, fmt.Errorf("no circuits available: %w", timeoutError(a.pool.lastBuildError()))
		}
	}
}

// Refused reports that the exit of circ would not connect to req.Host. The host
// is given another circuit from then on; other hosts are not affected.
func (a *Assigner) Refused(req Request, circ *circuit.Circuit) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if u := a.find(circ); u != nil {
		u.refused[req.Host] = true
	}
}

// Retire stops new streams from being put on circ, for example because it does
// not respond. It is destroyed once the streams it has are done.
func (a *Assigner) Retire(circ *circuit.Circuit) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if u := a.find(circ); u != nil {
		a.retire(u)
	}
}

// Release notifies the assigner that a circuit is no longer needed for an
// origin. Once no origin needs the circuit it is destroyed: it must not be
// given to another origin, which its exit could then link to this one.
func (a *Assigner) Release(origin string) {
	k := Request{Host: origin}.key()
	a.mu.Lock()
	u, ok := a.mapping[k]
	delete(a.mapping, k)
	for _, other := range a.mapping {
		if other == u {
			ok = false // still used by another origin
		}
	}
	if ok {
		a.forget(u)
	}
	a.mu.Unlock()

	if ok {
		a.pool.discard(u.circ)
	}
}

// pick returns the circuit the stream should use now. If there is none it
// reports whether the caller should fetch one from the pool; if not, the caller
// should wait for a change and pick again. Caller must hold a.mu.
func (a *Assigner) pick(req Request) (circ *circuit.Circuit, fetch bool, err error) {
	a.retireExpired()

	k := req.key()
	u := a.mapping[k]
	if u != nil && isCircuitHealthy(u.circ) && !u.refused[req.Host] {
		u.lastUse = time.Now()
		return u.circ, false, nil
	}
	if _, ok := a.waiting[k]; ok {
		return nil, false, nil
	}
	var shared *assignment
	if k.isolation != "" {
		fetch, err = a.makeRoomIsolated(u)
	} else {
		delete(a.mapping, k)
		shared, fetch, err = a.pickShared(req.Host)
	}
	if shared != nil {
		a.mapping[k] = shared
		shared.lastUse = time.Now()
		return shared.circ, false, nil
	}
	if fetch {
		a.waiting[k] = struct{}{}
	}
	return nil, fetch, err
}

// pickShared chooses a circuit for a host that has none. It returns the circuit
// of other hosts, or true to fetch one from the pool, or neither if the choice
// has to wait for a fetch in progress. Caller must hold a.mu.
func (a *Assigner) pickShared(host string) (u *assignment, fetch bool, err error) {
	circuits, waiting := a.countShared()
	if circuits+waiting < a.pool.Size() {
		return nil, true, nil
	}

	// Every pool circuit is spoken for, so getting one would block: share.
	if u := a.leastUsed(host, false); u != nil {
		return u, false, nil
	}
	if waiting > 0 {
		return nil, false, nil
	}
	if u := a.leastUsed(host, true); u != nil {
		if !a.mayReplace() {
			return nil, false, errors.New("the exits of all circuits refused this host")
		}
		a.retire(u)
		return nil, true, nil
	}
	return nil, false, errors.New("no circuits available and no fallback candidates")
}

// makeRoomIsolated decides whether a circuit may be fetched for an isolated
// stream. old is the circuit it cannot use, if any. Such a stream must never be
// put on a circuit with others, so if the limit is reached and no circuit can be
// closed, the answer is an error. Caller must hold a.mu.
func (a *Assigner) makeRoomIsolated(old *assignment) (fetch bool, err error) {
	if old != nil && isCircuitHealthy(old.circ) { // so its exit refused the host
		if !a.mayReplace() {
			return false, errors.New("the exits of several circuits refused this host")
		}
		a.retire(old)
	}

	extra := len(a.retired)
	var oldest *assignment
	for u := range a.circuits {
		if !u.isolated {
			continue
		}
		extra++
		if u.idle(a.grace) && (oldest == nil || u.lastUse.Before(oldest.lastUse)) {
			oldest = u
		}
	}
	for k := range a.waiting {
		if k.isolation != "" {
			extra++
		}
	}
	if extra < a.pool.config.MaxExtra {
		return true, nil
	}
	if oldest == nil {
		return false, errors.New("too many isolated circuits in use")
	}
	a.retire(oldest)
	return true, nil
}

// fetch gets a fresh circuit from the pool for a stream whose key pick has
// marked as waiting. It must be called without a.mu, because it can block.
func (a *Assigner) fetch(req Request, deadline time.Time) (*circuit.Circuit, error) {
	k := req.key()
	circ, err := a.pool.getBefore(deadline, k.isolation != "")

	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.waiting, k)
	a.notify()

	now := time.Now()
	if err == nil {
		u := &assignment{
			circ:     circ,
			isolated: k.isolation != "",
			onion:    isOnion(req.Host),
			firstUse: now,
			lastUse:  now,
			refused:  make(map[string]bool),
			unused:   make(chan struct{}),
		}
		a.circuits[u] = struct{}{}
		a.mapping[k] = u
		go a.watch(u)
		return circ, nil
	}

	// Pool exhausted - fall back to least-loaded (reuse existing), unless the
	// stream asked for isolation.
	if k.isolation == "" {
		if u := a.leastUsed(req.Host, false); u != nil {
			u.lastUse = now
			a.mapping[k] = u
			return u.circ, nil
		}
	}
	return nil, fmt.Errorf("no circuits available: %w", err)
}

// notify wakes the calls waiting for a change. Caller must hold a.mu.
func (a *Assigner) notify() {
	close(a.changed)
	a.changed = make(chan struct{})
}

// find returns the assignment of a circuit that takes new streams, or nil.
// Caller must hold a.mu.
func (a *Assigner) find(circ *circuit.Circuit) *assignment {
	for u := range a.circuits {
		if u.circ == circ {
			return u
		}
	}
	return nil
}

// countShared returns how many healthy circuits streams without isolation have,
// and how many are being fetched for them. Caller must hold a.mu.
func (a *Assigner) countShared() (circuits, waiting int) {
	for u := range a.circuits {
		if !u.isolated && isCircuitHealthy(u.circ) {
			circuits++
		}
	}
	for k := range a.waiting {
		if k.isolation == "" {
			waiting++
		}
	}
	return circuits, waiting
}

// leastUsed returns the circuit with the fewest hosts out of those that host may
// share or, if refused is set, would share if their exits had not refused it.
// Isolated circuits are never among them. It also respects onion isolation:
// onion origins never reuse clearnet circuits and vice versa.
// Caller must hold a.mu.
func (a *Assigner) leastUsed(host string, refused bool) *assignment {
	// Count how many hosts share each circuit.
	usage := make(map[*assignment]int)
	for _, u := range a.mapping {
		usage[u]++
	}

	var best *assignment
	for u := range a.circuits {
		if u.isolated || !isCircuitHealthy(u.circ) || u.refused[host] != refused {
			continue
		}
		// Enforce onion/clearnet isolation.
		if u.onion != isOnion(host) {
			continue
		}
		if best == nil || usage[u] < usage[best] {
			best = u
		}
	}
	return best
}

// mayReplace reports whether another circuit may be replaced for refusing a host,
// and counts it. Caller must hold a.mu.
func (a *Assigner) mayReplace() bool {
	if n := int(time.Since(a.replenished) / replaceInterval); n > 0 {
		a.replacements = min(replaceBurst, a.replacements+n)
		a.replenished = time.Now()
	}
	if a.replacements == 0 {
		return false
	}
	a.replacements--
	return true
}

// retire takes a circuit out of use for new streams, and has it destroyed if it
// has no streams. Caller must hold a.mu.
func (a *Assigner) retire(u *assignment) {
	a.forget(u)
	if u.idle(a.grace) {
		close(u.unused)
		return
	}
	a.retired[u] = struct{}{}
	a.pool.detach(u.circ)
}

// retireExpired retires the circuits that have been in use for long enough.
// Caller must hold a.mu.
func (a *Assigner) retireExpired() {
	maxAge := a.pool.config.MaxAge
	for u := range a.circuits {
		if u.isolated {
			if u.circ.StreamCount() == 0 && time.Since(u.lastUse) >= maxAge {
				a.retire(u)
			}
		} else if time.Since(u.firstUse) >= maxAge {
			a.retire(u)
		}
	}
}

// forget removes a circuit from the books. Caller must hold a.mu.
func (a *Assigner) forget(u *assignment) {
	for k, other := range a.mapping {
		if other == u {
			delete(a.mapping, k)
		}
	}
	delete(a.circuits, u)
	delete(a.retired, u)
}

// watch waits until a circuit has died or is no longer used, removes it from the
// books and has the pool destroy and replace it.
func (a *Assigner) watch(u *assignment) {
	select {
	case <-u.circ.Done():
	case <-u.unused:
	}

	a.mu.Lock()
	a.forget(u)
	a.notify()
	a.mu.Unlock()

	a.pool.discard(u.circ)
}

// sweepEvery calls sweep at the given interval until the pool is closed.
func (a *Assigner) sweepEvery(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-a.pool.done:
			return
		case <-ticker.C:
			a.sweep()
		}
	}
}

// sweep retires the circuits that are due and has the retired ones destroyed
// whose streams have ended.
func (a *Assigner) sweep() {
	a.mu.Lock()
	defer a.mu.Unlock()

	for _, m := range []map[*assignment]struct{}{a.circuits, a.retired} {
		for u := range m {
			if u.circ.StreamCount() > 0 {
				u.lastUse = time.Now()
			}
		}
	}
	a.retireExpired()
	for u := range a.retired {
		if u.idle(a.grace) {
			a.forget(u)
			close(u.unused)
		}
	}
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
