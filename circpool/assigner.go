package circpool

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

const (
	// idleGrace is how long a circuit without streams is kept before it is closed.
	// The stream it was assigned for may not be open yet. And data that was sent
	// just before the last stream ended may still be on its way: relays drop what
	// they have queued for a circuit when it is destroyed.
	idleGrace = time.Minute
	// sweepInterval is how often circuits are checked for being due to retire,
	// or for having become unused.
	sweepInterval = 15 * time.Second

	// Circuits that are added because no exit at hand takes a destination are
	// limited to addBurst at once and one per addInterval after that. Without a
	// limit, an application that keeps trying a port no exit allows would have
	// the client build circuits all the time.
	addBurst    = 8
	addInterval = 30 * time.Second
)

// Request describes a stream that needs a circuit.
type Request struct {
	Host string // destination host
	Port uint16 // destination port, 0 if not known; only matters after Refused

	// Isolation, if set, keeps the stream apart from all streams with another
	// value or none: they never share a circuit. Streams with the same value
	// share one, whatever their host, if its exit takes them all.
	Isolation string

	// Avoid lists circuits that the stream has been tried on already.
	Avoid []*circuit.Circuit
}

// destination is what an exit can refuse.
type destination struct {
	host string
	port uint16
}

func (r Request) destination() destination {
	return destination{host: r.Host, port: r.Port}
}

// key identifies the streams that go on the same circuit, or on the same few if
// no exit takes them all.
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
	*poolEntry
	isolated bool
	extra    bool // used on top of the pool's Size
	onion    bool // used for .onion addresses, not clearnet hosts
	firstUse time.Time
	lastUse  time.Time            // see observe
	active   bool                 // assigned or seen to have streams since it was last seen without
	refused  map[destination]bool // what its exit refused
	unused   chan struct{}        // closed to have watch destroy the circuit
}

// takes reports whether the stream can be put on the circuit, as far as its exit
// is concerned.
func (u *assignment) takes(req Request) bool {
	return isCircuitHealthy(u.circ) && !u.refused[req.destination()] && !slices.Contains(req.Avoid, u.circ)
}

// use notes that a stream is about to be opened on the circuit.
func (u *assignment) use() {
	u.lastUse = time.Now()
	u.active = true
}

// observe checks the circuit for streams. When it finds the first time that there
// are none, the last one may have ended just now, so that counts as use too.
func (u *assignment) observe() {
	streams := u.circ.StreamCount() > 0
	if streams || u.active {
		u.lastUse = time.Now()
	}
	u.active = streams
}

// idle reports whether the circuit has had no streams for the grace period.
func (u *assignment) idle(grace time.Duration) bool {
	u.observe()
	return !u.active && time.Since(u.lastUse) >= grace
}

// Assigner assigns streams to circuits based on isolation policy.
//
// Streams that ask for isolation get a circuit of their own, or an error. For
// the others, the same host reuses the same circuit, and different hosts get
// different circuits while the pool has capacity. .onion addresses are never
// put on a circuit with clearnet hosts.
//
// If no exit at hand takes a destination, a circuit is added for it. The others
// stay in use for what they are used for.
//
// A circuit gets no new streams once the pool's MaxAge has passed since its
// first use, so that a host does not see the same exit for ever. An isolated
// circuit is one session of an application, which a change of exit could break,
// so for those the time counts from the last use. In both cases the circuit is
// destroyed only after its last stream has ended.
type Assigner struct {
	pool     *Pool
	grace    time.Duration // idleGrace, except in tests
	mu       sync.Mutex
	circuits map[*assignment]struct{} // circuits that take new streams
	retired  map[*assignment]struct{} // circuits that do not, but still have streams
	mapping  map[key][]*assignment    // which of circuits the streams of a key go on
	waiting  map[key]fetch            // keys with a pool.getBefore in progress, and what for
	changed  chan struct{}            // closed and replaced when any of these changes

	additions   int       // circuits that may be added because no other takes a stream
	replenished time.Time // when additions was last topped up
}

// fetch describes a circuit that is wanted from the pool.
type fetch struct {
	extra bool // on top of the pool's Size
}

// NewAssigner creates an Assigner backed by the given pool. It works until the
// pool is closed.
func NewAssigner(pool *Pool) *Assigner {
	return newAssigner(pool, idleGrace, sweepInterval)
}

func newAssigner(pool *Pool, grace, sweepEvery time.Duration) *Assigner {
	a := &Assigner{
		pool:        pool,
		grace:       grace,
		circuits:    make(map[*assignment]struct{}),
		retired:     make(map[*assignment]struct{}),
		mapping:     make(map[key][]*assignment),
		waiting:     make(map[key]fetch),
		changed:     make(chan struct{}),
		additions:   addBurst,
		replenished: time.Now(),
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
		u, want, err := a.pick(req)
		changed := a.changed
		a.mu.Unlock()

		if err != nil {
			return nil, err
		}
		if u != nil {
			return u.circ, nil
		}
		if want != nil {
			return a.fetch(req, *want, deadline)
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

// Refused reports that the exit of circ would not connect to the host and port of
// req. Streams to that destination are given another circuit from then on; others
// are not affected.
func (a *Assigner) Refused(req Request, circ *circuit.Circuit) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if u := a.find(circ); u != nil {
		u.refused[req.destination()] = true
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
// origin. Once no origin needs the circuit it gets no new streams, and is destroyed
// when those it has are done. It must not be given to another origin, which its
// exit could then link to this one.
func (a *Assigner) Release(origin string) {
	k := Request{Host: origin}.key()
	a.mu.Lock()
	defer a.mu.Unlock()
	released := a.mapping[k]
	delete(a.mapping, k)
	for _, others := range a.mapping {
		released = slices.DeleteFunc(released, func(u *assignment) bool {
			return slices.Contains(others, u) // still used by another origin
		})
	}
	for _, u := range released {
		a.retire(u)
	}
}

// pick returns the circuit the stream should use now. If there is none it returns
// what the caller should fetch from the pool; without that, the caller should
// wait for a change and pick again. Caller must hold a.mu.
func (a *Assigner) pick(req Request) (u *assignment, want *fetch, err error) {
	a.retireExpired()

	k := req.key()
	for _, u := range a.mapping[k] {
		if u.takes(req) {
			u.use()
			return u, nil, nil
		}
	}
	if _, ok := a.waiting[k]; ok {
		return nil, nil, nil
	}
	if k.isolation != "" {
		// A circuit it has already, but cannot use, makes this one more.
		want, err = a.makeRoom(len(a.mapping[k]) > 0)
	} else {
		u, want, err = a.pickShared(req)
	}
	if want != nil {
		a.waiting[k] = *want
	}
	return u, want, err
}

// pickShared chooses a circuit for a host that has none it can use. It returns a
// circuit, or what to fetch from the pool, or neither if the choice has to wait
// for a fetch in progress. Caller must hold a.mu.
func (a *Assigner) pickShared(req Request) (u *assignment, want *fetch, err error) {
	circuits, waiting := a.countShared()
	if circuits+waiting < a.pool.Size() {
		return nil, &fetch{}, nil
	}

	// Every pool circuit is spoken for, so getting one would block: share.
	if u := a.leastUsed(req); u != nil {
		a.assign(req, u)
		return u, nil, nil
	}
	for k := range a.waiting {
		if k.isolation == "" {
			return nil, nil, nil
		}
	}
	want, err = a.makeRoom(true)
	return nil, want, err
}

// makeRoom decides whether a circuit may be fetched on top of the pool's Size, for
// a stream that can use none of those there are. If limited is set, it is one of
// the circuits that addBurst and addInterval are for. If the limit is reached and
// no circuit can be closed, the answer is an error: an isolated stream must never
// be put on a circuit with others. Caller must hold a.mu.
func (a *Assigner) makeRoom(limited bool) (*fetch, error) {
	extra := len(a.retired)
	var oldest *assignment
	for u := range a.circuits {
		if !u.extra {
			continue
		}
		extra++
		if u.idle(a.grace) && (oldest == nil || u.lastUse.Before(oldest.lastUse)) {
			oldest = u
		}
	}
	for _, f := range a.waiting {
		if f.extra {
			extra++
		}
	}
	full := extra >= a.pool.config.MaxExtra
	if full && oldest == nil {
		return nil, errors.New("too many circuits in use")
	}
	if limited && !a.mayAdd() {
		return nil, errors.New("no circuit has an exit that takes this destination, and too many were added for others lately")
	}
	if full {
		a.retire(oldest)
	}
	return &fetch{extra: true}, nil
}

// fetch gets a fresh circuit from the pool for a stream whose key pick has
// marked as waiting. It must be called without a.mu, because it can block.
func (a *Assigner) fetch(req Request, want fetch, deadline time.Time) (*circuit.Circuit, error) {
	entry, err := a.pool.getBefore(deadline, want.extra)

	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.waiting, req.key())
	a.notify()

	if err == nil {
		return a.add(req, entry, want.extra).circ, nil
	}

	// Pool exhausted - fall back to least-loaded (reuse existing), unless the
	// stream asked for isolation.
	if req.Isolation == "" {
		if u := a.leastUsed(req); u != nil {
			a.assign(req, u)
			return u.circ, nil
		}
	}
	return nil, fmt.Errorf("no circuits available: %w", err)
}

// add takes a circuit from the pool into use for the stream. Caller must hold a.mu.
func (a *Assigner) add(req Request, entry *poolEntry, extra bool) *assignment {
	u := &assignment{
		poolEntry: entry,
		isolated:  req.Isolation != "",
		extra:     extra,
		onion:     isOnion(req.Host),
		firstUse:  time.Now(),
		refused:   make(map[destination]bool),
		unused:    make(chan struct{}),
	}
	a.circuits[u] = struct{}{}
	a.assign(req, u)
	go a.watch(u)
	return u
}

// assign puts the stream, and later ones with its key, on the circuit. Caller must
// hold a.mu.
func (a *Assigner) assign(req Request, u *assignment) {
	u.use()
	k := req.key()
	if !slices.Contains(a.mapping[k], u) {
		a.mapping[k] = append(a.mapping[k], u)
	}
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

// countShared returns how many of the pool's Size healthy circuits are in use, and
// how many are being fetched. Caller must hold a.mu.
func (a *Assigner) countShared() (circuits, waiting int) {
	for u := range a.circuits {
		if !u.extra && isCircuitHealthy(u.circ) {
			circuits++
		}
	}
	for _, f := range a.waiting {
		if !f.extra {
			waiting++
		}
	}
	return circuits, waiting
}

// leastUsed returns the circuit with the fewest hosts out of those that the stream
// may share. Isolated circuits are never among them. It also respects onion
// isolation: onion origins never reuse clearnet circuits and vice versa.
// Caller must hold a.mu.
func (a *Assigner) leastUsed(req Request) *assignment {
	// Count how many hosts share each circuit.
	usage := make(map[*assignment]int)
	for _, circuits := range a.mapping {
		for _, u := range circuits {
			usage[u]++
		}
	}

	var best *assignment
	for u := range a.circuits {
		if u.isolated || !u.takes(req) {
			continue
		}
		// Enforce onion/clearnet isolation.
		if u.onion != isOnion(req.Host) {
			continue
		}
		if best == nil || usage[u] < usage[best] {
			best = u
		}
	}
	return best
}

// mayAdd reports whether another circuit may be added because no other takes a
// stream, and counts it. Caller must hold a.mu.
func (a *Assigner) mayAdd() bool {
	if n := int(time.Since(a.replenished) / addInterval); n > 0 {
		a.additions = min(addBurst, a.additions+n)
		a.replenished = time.Now()
	}
	if a.additions == 0 {
		return false
	}
	a.additions--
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

// retireExpired retires the circuits that have been in use for long enough, and
// those that take no new streams because their guard does not answer. Caller must
// hold a.mu.
func (a *Assigner) retireExpired() {
	maxAge := a.pool.config.MaxAge
	for u := range a.circuits {
		if !isCircuitHealthy(u.circ) {
			a.retire(u)
		} else if u.isolated {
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
	for k, circuits := range a.mapping {
		circuits = slices.DeleteFunc(circuits, func(other *assignment) bool { return other == u })
		if a.mapping[k] = circuits; len(circuits) == 0 {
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
			u.observe()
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

// isCircuitHealthy checks if a circuit is alive and its guard answers.
func isCircuitHealthy(circ *circuit.Circuit) bool {
	return circ.AcceptsStreams()
}
