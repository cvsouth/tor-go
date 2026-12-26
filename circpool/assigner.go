package circpool

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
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
	// minIdleGrace is how much of that is left to a circuit if the number of
	// circuits is at its limit and another one is needed.
	minIdleGrace = 5 * time.Second
	// sweepInterval is how often circuits are checked for being due to retire,
	// or for having become unused.
	sweepInterval = 5 * time.Second

	// shareAfter is how long a stream to another host waits for a circuit of its own
	// before it shares one, if there is one that takes it.
	shareAfter = 30 * time.Second

	// A budget allows addBurst circuits at once and one per addInterval after that.
	addBurst    = 8
	addInterval = 30 * time.Second
	// freeCircuits is how many circuits an isolated session can have before it needs
	// a budget for more: as many as a stream is tried on.
	freeCircuits = 3
	// limitRetry is how often a call that waits for one of the limits looks again.
	limitRetry = time.Second

	// maxUnresolved is for how many hosts an exit may fail to resolve the name
	// before it is taken to be unable to resolve any.
	maxUnresolved = 3

	// maxSilence is how long an exit may leave streams to a destination without an answer
	// before they go on another circuit. C Tor waits as long.
	maxSilence = 10 * time.Second
	// minSilence is how long a stream has to wait to say anything about the exit. Most answers
	// take a second or less. A web page can open connections to any host and cancel them, and
	// could have the host go on another circuit that way.
	minSilence = 3 * time.Second
	// maxUnanswered is for how many hosts it may do so, if it answers for no others,
	// before it is taken to be dead.
	maxUnanswered = 3
	// maxMoves is after how many exits without an answer it is taken to be the host
	// that is dead.
	maxMoves = 3
)

// ErrNoExit is returned for a stream to a port that no exit allows.
var ErrNoExit = errors.New("no exit relay allows the destination port")

// These are the limits that a call waits for.
var (
	errTooMany  = errors.New("too many new circuits at once")
	errNewPorts = errors.New("no circuit has an exit that allows this port, and too many were added for others lately")
)

// Request describes a stream that needs a circuit.
type Request struct {
	Host string // destination host
	Port uint16 // destination port, 0 if not known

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
	detour   bool // see pick
	forPort  bool // added for a stream to an unusual port
	onion    bool // used for .onion addresses, not clearnet hosts
	firstUse time.Time
	lastUse  time.Time            // see observe
	active   bool                 // assigned or seen to have streams since it was last seen without
	refused  map[destination]bool // what its exit refused
	// unresolved has the hosts whose names its exit could not resolve. The value
	// is whether another exit could.
	unresolved map[string]bool
	answered   time.Time               // when its exit last answered a stream
	unanswered map[destination]silence // the destinations for which it did not
	unused     chan struct{}           // closed to have watch destroy the circuit
}

// silence is what is known of a destination for which an exit did not answer.
type silence struct {
	since time.Time // when the first stream without an answer was begun
	moved bool      // whether streams to it go on other circuits now
}

// takes reports whether the stream can be put on the circuit, as far as its exit
// is concerned.
func (u *assignment) takes(req Request) bool {
	return isCircuitHealthy(u.circ) && u.serves(req.Port) && !u.refused[req.destination()] &&
		!u.unanswered[req.destination()].moved && !slices.Contains(req.Avoid, u.circ)
}

// silent reports whether the exit seems to be dead: for some time it has not answered for
// several hosts, nor for any other. A single host may be dead itself.
func (u *assignment) silent() bool {
	hosts, first := make(map[string]bool), time.Now()
	for d, s := range u.unanswered {
		if s.since.After(u.answered) {
			hosts[d.host] = true
			if s.since.Before(first) {
				first = s.since
			}
		}
	}
	return len(hosts) >= maxUnanswered && time.Since(first) >= maxSilence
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
// If the pool's builder is an ExitBuilder, a stream is only put on a circuit whose
// exit allows its port. Circuits for ports that the pool's own do not allow are
// used on top of those, so that they do not take the place of the ones for the web.
//
// A circuit gets no new streams once the pool's MaxAge has passed since its
// first use, so that a host does not see the same exit for ever. As in C Tor, that
// includes isolated circuits. The circuit is destroyed only after its last stream
// has ended.
type Assigner struct {
	pool     *Pool
	grace    time.Duration // idleGrace, except in tests
	mu       sync.Mutex
	circuits map[*assignment]struct{} // circuits that take new streams
	retired  map[*assignment]struct{} // circuits that do not, but still have streams
	mapping  map[key][]*assignment    // which of circuits the streams of a key go on
	waiting  map[wanted]fetch         // keys and ports with a pool.getBefore in progress
	replaced map[string]time.Time     // when mayReplace allowed it, by isolation, until sweep forgets it
	changed  chan struct{}            // closed and replaced when any of these changes

	// Circuits that are added because no exit at hand takes a stream have a budget.
	// Without one, an application that tries one port after the other would have the
	// client build circuits all the time.
	newPorts budget
	// otherExits is for streams to a port that exits at hand do allow, but whose
	// destination they refused or could not find. An application can ask for such
	// destinations without end, which must not keep others from getting a circuit for
	// their port.
	otherExits budget
}

// budget limits how often something is done.
type budget struct {
	left        int
	replenished time.Time // when left was last topped up
}

// take reports whether it may be done now, and counts it.
func (b *budget) take() bool {
	since := time.Since(b.replenished)
	if n := int(since / addInterval); n > 0 {
		b.left = min(addBurst, b.left+n)
		b.replenished = time.Now().Add(-(since % addInterval))
	}
	if b.left == 0 {
		return false
	}
	b.left--
	return true
}

// giveBack undoes a take that no circuit was built for.
func (b *budget) giveBack() {
	b.left = min(addBurst, b.left+1)
}

// fetch describes a circuit that is wanted from the pool.
type fetch struct {
	extra  bool    // on top of the pool's Size
	detour bool    // see pick
	port   uint16  // as returned by poolPort
	budget *budget // what the circuit was taken from, nil if there is no limit
}

// wanted is what streams with a key wait for.
type wanted struct {
	key
	port uint16
}

// NewAssigner creates an Assigner backed by the given pool. It works until the
// pool is closed.
func NewAssigner(pool *Pool) *Assigner {
	return newAssigner(pool, idleGrace, sweepInterval)
}

func newAssigner(pool *Pool, grace, sweepEvery time.Duration) *Assigner {
	a := &Assigner{
		pool:     pool,
		grace:    grace,
		circuits: make(map[*assignment]struct{}),
		retired:  make(map[*assignment]struct{}),
		mapping:  make(map[key][]*assignment),
		waiting:  make(map[wanted]fetch),
		replaced: make(map[string]time.Time),
		changed:  make(chan struct{}),
	}
	// Circuits in use are of no help to a stream with new credentials. Other streams
	// share them rather than take the spare.
	pool.mu.Lock()
	pool.spare = 1
	pool.mu.Unlock()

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
	return a.AssignContext(context.Background(), req)
}

// AssignContext is Assign for a caller that may stop waiting sooner, when ctx is
// done.
func (a *Assigner) AssignContext(ctx context.Context, req Request) (*circuit.Circuit, error) {
	if err := ctx.Err(); err != nil {
		return nil, err // so that no circuit is set aside for nothing
	}
	if isOnion(req.Host) {
		req.Port = 0 // no exit is involved
	}
	a.pool.noteUse()
	ctx, cancel := context.WithTimeout(ctx, a.pool.config.GetTimeout)
	defer cancel()
	for {
		a.mu.Lock()
		u, want, err := a.pick(req)
		changed := a.changed
		a.mu.Unlock()

		var retry <-chan time.Time
		switch {
		case errors.Is(err, errTooMany), errors.Is(err, errNewPorts):
			// Many calls can wait for a limit, and most changes make no difference to it.
			changed, retry = nil, time.After(limitRetry)
		case err != nil:
			return nil, err
		case u != nil:
			return u.circ, nil
		case want != nil:
			circ, err := a.fetch(ctx, req, *want)
			if errors.Is(err, errKeepWaiting) {
				continue
			}
			return circ, err
		}

		select {
		case <-changed: // by another call, which may have got a circuit for this stream
		case <-retry:
		case <-ctx.Done():
			if err == nil || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				a.pool.mu.Lock()
				err = a.pool.waitError(ctx.Err(), a.pool.poolPort(req.Port))
				a.pool.mu.Unlock()
			}
			return nil, fmt.Errorf("no circuits available: %w", err)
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

// Unresolved reports that the exit of circ could not resolve the name of req's
// host. If resolvable is set, another exit could, and streams to that host and port
// are given another circuit from then on. Otherwise the name may not exist. After
// too many different names, circ gets no new streams at all, if mayReplace allows it.
func (a *Assigner) Unresolved(req Request, circ *circuit.Circuit, resolvable bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.find(circ)
	if u == nil {
		return
	}
	if resolvable {
		u.refused[req.destination()] = true
	}
	u.unresolved[req.Host] = u.unresolved[req.Host] || resolvable
	if len(u.unresolved) < maxUnresolved {
		return
	}
	if a.mayReplace(req) {
		a.retire(u)
	}
}

// mayReplace reports whether a circuit may be given up because of what its exit has not
// done for streams with req's isolation, and notes that.
//
// Whoever runs a server or a DNS zone decides which exits it answers. So a web page could
// have one circuit after the other given up until there is one with the exit that it wants,
// which then gets the streams of all others with this isolation. That is why it is only done
// once in the time after which a circuit is replaced anyway. An exit that is really broken
// rarely comes right after another one, and streams to what it has failed for go elsewhere.
func (a *Assigner) mayReplace(req Request) bool {
	if _, ok := a.replaced[req.Isolation]; ok {
		return false
	}
	a.replaced[req.Isolation] = time.Now()
	return true
}

// Opened reports that a stream was opened on circ. So its exit can resolve names, and
// those that neither it nor another exit could resolve count against nobody. The stream
// also counts as use of the circuit if it ends before the next sweep.
func (a *Assigner) Opened(circ *circuit.Circuit) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if u := a.find(circ); u != nil {
		u.use()
		for host := range u.unresolved {
			for other := range a.circuits {
				if !other.unresolved[host] {
					delete(other.unresolved, host)
				}
			}
		}
	}
}

// Unanswered reports that the exit of circ had not answered a stream for req, begun at the
// given time, when its caller stopped waiting. That can be the fault of the host or, if the
// caller waited for less than 3 seconds, of nobody. Once the host and port have been without an
// answer for 10 seconds, streams to them are given another circuit; others are not affected.
// After several different hosts without any answer in between, circ gets no new streams at
// all, if mayReplace allows it.
func (a *Assigner) Unanswered(req Request, circ *circuit.Circuit, begun time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.find(circ)
	if u == nil {
		return
	}
	if time.Since(begun) < minSilence {
		return
	}
	s, known := u.unanswered[req.destination()]
	if !known || begun.Before(s.since) {
		s.since = begun
	}
	s.moved = s.moved || time.Since(s.since) >= maxSilence
	u.unanswered[req.destination()] = s

	circuits := a.mapping[req.key()]
	moves := 0
	for _, other := range circuits {
		if other.unanswered[req.destination()].moved {
			moves++
		}
	}
	if moves >= maxMoves {
		// Do not build more circuits for this host. It can use the same ones again.
		for _, other := range circuits {
			delete(other.unanswered, req.destination())
		}
	}
	if u.silent() && a.mayReplace(req) { // All of the hosts may be dead
		a.retire(u)
	}
}

// Answered reports that the exit of circ has answered a stream for req. If the stream was
// opened, exits that did not answer for the same host and port, nor for any other since, are to
// blame for that. Their circuits get no new streams, if mayReplace allows it.
func (a *Assigner) Answered(req Request, circ *circuit.Circuit, opened bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.find(circ)
	if u == nil {
		return
	}
	u.answered = time.Now()
	delete(u.unanswered, req.destination())
	if !opened {
		return
	}
	for _, other := range slices.Clone(a.mapping[req.key()]) {
		if s := other.unanswered[req.destination()]; s.moved && s.since.After(other.answered) && a.mayReplace(req) {
			a.retire(other)
		}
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
//
// A host or an isolated session has one circuit for the web, and for the ports that its exit
// happens to allow. All that are added are detours: they are only for what that one does not
// take. If one of them took its place once it has expired, a web page could choose the exit
// for all other streams there, with a port that hardly any exit but its own allows, or by
// having one added after the other. Streams for the web never go on one that is there for
// another port.
func (a *Assigner) pick(req Request) (u *assignment, want *fetch, err error) {
	a.retireExpired()

	k := req.key()
	port := a.pool.poolPort(req.Port)
	u, onlyDetours := a.own(req, port)
	if u != nil {
		u.use()
		return u, nil, nil
	}
	if !a.pool.hasExit(req.Port) {
		return nil, nil, ErrNoExit
	}
	coming, wait := a.coming(k, port)
	if wait {
		return nil, nil, nil
	}
	if k.isolation != "" {
		want, err = a.makeRoom(req, len(a.mapping[k])+coming >= freeCircuits && !onlyDetours)
	} else {
		u, want, err = a.pickShared(req)
	}
	if want != nil {
		want.detour = want.extra && !onlyDetours
		a.waiting[wanted{k, want.port}] = *want
	}
	return u, want, err
}

// own returns the circuit of req's host or session that the stream should use, or nil. It
// also reports whether a stream for the web needs a regular one, because there are only
// detours. Caller must hold a.mu.
func (a *Assigner) own(req Request, port uint16) (u *assignment, onlyDetours bool) {
	onlyDetours = port == 0
	var detour *assignment
	for _, u := range a.mapping[req.key()] {
		onlyDetours = onlyDetours && u.detour
		if !u.takes(req) || u.forPort && port == 0 {
			continue
		}
		if !u.detour {
			return u, false
		}
		if detour == nil {
			detour = u
		}
	}
	if onlyDetours {
		return nil, true
	}
	return detour, false
}

// coming counts the circuits that are being fetched for a key, and reports whether a stream to
// the port has to wait for one of them. One for the web may take it too. But one for another
// port may not be there for a long time, so nothing else waits for that. Caller must hold a.mu.
func (a *Assigner) coming(k key, port uint16) (n int, wait bool) {
	for w := range a.waiting {
		if w.key == k {
			n++
			wait = wait || w.port == 0 || w.port == port
		}
	}
	return n, wait
}

// pickShared chooses a circuit for a host that has none it can use. It returns a
// circuit, or what to fetch from the pool, or neither if the choice has to wait
// for a fetch in progress. Caller must hold a.mu.
func (a *Assigner) pickShared(req Request) (u *assignment, want *fetch, err error) {
	port := a.pool.poolPort(req.Port)
	circuits, waiting := a.countShared()
	if circuits+waiting < a.pool.Size() {
		if port == 0 {
			return nil, &fetch{}, nil
		}
		// Do not build one for this port in the place of one for the web, but
		// the exits of those that are ready may allow it too.
		if entry := a.pool.takeReady(port); entry != nil {
			return a.add(req, entry, fetch{}), nil, nil
		}
	}

	// Every pool circuit is spoken for, so getting one would block: share.
	if u := a.share(req); u != nil {
		a.assign(req, u)
		return u, nil, nil
	}
	for k, f := range a.waiting {
		if k.isolation == "" && f.port == port {
			return nil, nil, nil
		}
	}
	want, err = a.makeRoom(req, true)
	return nil, want, err
}

// makeRoom decides whether a circuit may be fetched on top of the pool's Size, for
// a stream that can use none of those there are. If limited is set, that needs a
// budget. The answer is an error if a limit is reached: an isolated stream must never
// be put on a circuit with others. Caller must hold a.mu.
func (a *Assigner) makeRoom(req Request, limited bool) (*fetch, error) {
	if limit := a.pool.config.MaxExtra; a.trim(limit-1) >= limit {
		return nil, errTooMany
	}
	want := &fetch{extra: true, port: a.pool.poolPort(req.Port)}
	if !limited {
		return want, nil
	}
	var err error
	if a.portAllowed(req) {
		// Exits have answered for this destination, so do not wait for another one.
		want.budget, err = &a.otherExits, errors.New("no circuit has an exit that takes this destination, and too many were added for others lately")
	} else {
		want.budget, err = &a.newPorts, errNewPorts
	}
	if !want.budget.take() {
		return nil, err
	}
	return want, nil
}

// trim counts the circuits on top of the pool's Size that have no streams, and those
// being fetched. If there are more than limit, it has some destroyed, those that were
// unused for longest first. It returns how many are left, which can be more than limit
// if they were used just now. Caller must hold a.mu.
func (a *Assigner) trim(limit int) int {
	n := 0
	for _, f := range a.waiting {
		if f.extra {
			n++
		}
	}
	added := slices.Collect(maps.Keys(a.retired))
	for u := range a.circuits {
		if u.extra {
			added = append(added, u)
		}
	}
	var unused []*assignment
	for _, u := range added {
		if u.idle(min(a.grace, minIdleGrace)) {
			unused = append(unused, u)
		}
		if u.circ.StreamCount() == 0 {
			n++
		}
	}
	slices.SortFunc(unused, func(u, v *assignment) int { return u.lastUse.Compare(v.lastUse) })
	for _, u := range unused[:max(0, min(n-limit, len(unused)))] {
		a.close(u)
		n--
	}
	return n
}

// errKeepWaiting is returned by fetch if there is still time to get a circuit.
var errKeepWaiting = errors.New("no circuit yet")

// fetch gets a fresh circuit from the pool for a stream whose key pick has
// marked as waiting. It must be called without a.mu, because it can block.
func (a *Assigner) fetch(ctx context.Context, req Request, want fetch) (*circuit.Circuit, error) {
	wait := ctx
	if !want.extra {
		var cancel context.CancelFunc
		wait, cancel = context.WithTimeout(ctx, shareAfter)
		defer cancel()
	}
	entry, err := a.pool.getBefore(wait, want.extra, want.port)

	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil && (want.budget != nil || want.port != 0) {
		go a.settle(req, want)
	} else {
		delete(a.waiting, wanted{req.key(), want.port})
		a.notify()
	}

	if err == nil {
		return a.add(req, entry, want).circ, nil
	}

	// Pool exhausted - fall back to sharing one that is in use, unless the
	// stream asked for isolation.
	if req.Isolation == "" {
		a.retireExpired()
		if u := a.share(req); u != nil {
			a.assign(req, u)
			return u.circ, nil
		}
	}
	if wait.Err() != nil && ctx.Err() == nil {
		return nil, errKeepWaiting
	}
	return nil, fmt.Errorf("no circuits available: %w", err)
}

// settle ends a fetch that has a budget or is for an unusual port after its caller has given
// up. If a circuit is still built for it, that counts, and is kept for a while in case the
// application tries again. Without one, as when there is no network, the budget gets back
// what was taken. The key is marked as waiting until then.
func (a *Assigner) settle(req Request, want fetch) {
	entry := a.pool.takeUnclaimed(want.port)

	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.waiting, wanted{req.key(), want.port})
	a.notify()
	if entry != nil {
		a.add(req, entry, want)
	} else if want.budget != nil {
		want.budget.giveBack()
	}
}

// add takes a circuit from the pool into use for the stream that it was fetched for. Caller
// must hold a.mu.
func (a *Assigner) add(req Request, entry *poolEntry, want fetch) *assignment {
	u := &assignment{
		poolEntry: entry,
		isolated:  req.Isolation != "",
		extra:     want.extra,
		detour:    want.detour,
		forPort:   want.port != 0,
		onion:     isOnion(req.Host),
		firstUse:  time.Now(),
		refused:   make(map[destination]bool),

		unresolved: make(map[string]bool),
		unanswered: make(map[destination]silence),
		unused:     make(chan struct{}),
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

// share returns a circuit that the stream may share, or nil. Isolated circuits are never among
// them. It also respects onion isolation: onion origins never reuse clearnet circuits and
// vice versa. Caller must hold a.mu.
//
// It is a random one, because a web page could otherwise have it be the one it wants, by the
// number of its own hosts on each. Those that were added for some destination are the last
// choice for the same reason, and streams for the web never go on one that is there for
// another port.
func (a *Assigner) share(req Request) *assignment {
	var shared, added []*assignment
	for u := range a.circuits {
		if u.isolated || u.onion != isOnion(req.Host) || !u.takes(req) {
			continue
		}
		if !u.extra {
			shared = append(shared, u)
		} else if !u.forPort || a.pool.poolPort(req.Port) != 0 {
			added = append(added, u)
		}
	}
	if len(shared) == 0 {
		shared = added
	}
	if len(shared) == 0 {
		return nil
	}
	return shared[rand.IntN(len(shared))]
}

// portAllowed reports whether a circuit that the stream could go on has an exit that
// allows its port. Caller must hold a.mu.
func (a *Assigner) portAllowed(req Request) bool {
	for u := range a.circuits {
		usable := !u.isolated && u.onion == isOnion(req.Host)
		if req.Isolation != "" {
			usable = slices.Contains(a.mapping[req.key()], u)
		}
		if usable && isCircuitHealthy(u.circ) && u.serves(req.Port) {
			return true
		}
	}
	return false
}

// retire takes a circuit out of use for new streams, and has it destroyed if it
// has no streams. Caller must hold a.mu.
func (a *Assigner) retire(u *assignment) {
	if u.idle(a.grace) {
		a.close(u)
		return
	}
	a.forget(u)
	a.retired[u] = struct{}{}
	a.pool.detach(u.circ)
}

// close has a circuit destroyed. Caller must hold a.mu.
func (a *Assigner) close(u *assignment) {
	a.forget(u)
	close(u.unused)
}

// retireExpired retires the circuits that have been in use for long enough, and
// those that take no new streams because their guard does not answer. Caller must
// hold a.mu.
func (a *Assigner) retireExpired() {
	maxAge := a.pool.config.MaxAge
	for u := range a.circuits {
		// The monotonic clock can stand still while the computer is suspended.
		age := max(time.Since(u.firstUse), time.Now().Round(0).Sub(u.firstUse.Round(0)))
		if !isCircuitHealthy(u.circ) || age >= maxAge {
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
			a.close(u)
		}
	}
	a.trim(a.pool.config.MaxExtra)
	maps.DeleteFunc(a.replaced, func(_ string, when time.Time) bool { return time.Since(when) >= a.pool.config.MaxAge })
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
