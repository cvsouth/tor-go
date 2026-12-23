package onion

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

const (
	// maxBuilds is how many circuits a Client has built at the same time. C Tor has the
	// same limit (MaxClientCircuitsPending), but does not count those to introduction and
	// rendezvous points.
	maxBuilds = 32
	// maxTokenBuilds of them can be for one isolation token, so that others can go on
	// when these all take long.
	maxTokenBuilds = 24
	// connectBuilds is how many circuits it takes to connect to a service if none fails.
	connectBuilds = 3
	// entryRetry is the wait between attempts to reach a guard while that fails.
	entryRetry = time.Second
)

// Limits on how fast a Client has circuits built while Client.SecondLink reports that
// the guard may count two connections. If such a client creates more than guardBurst
// circuits at once, and one per buildInterval after that, the guard refuses all of them
// for an hour or more (the DoSCircuitCreation parameters of the consensus).
const (
	guardBurst    = 60
	buildInterval = 500 * time.Millisecond
	// buildBurst leaves some of guardBurst for other traffic, and for second attempts of
	// the CircuitBuilder.
	buildBurst = 40
	// buildReserve is the part of buildBurst that one isolation token leaves for others.
	// The rest is enough to connect to 10 services without a wait.
	buildReserve = 10
)

// errBuildLimit is why a connection fails whose turn did not come in time.
var errBuildLimit = errors.New("too many onion services are being connected to")

// buildQueue decides when a Client begins to build a circuit, and for which connection.
// Isolation tokens take turns, so that the many connections of one application do not
// hold up those of another. A circuit that is built and waits for the service does not
// count.
type buildQueue struct {
	limited func() bool // Whether the limits of the guard apply

	mu       sync.Mutex
	waiting  [][]*timedBuilder // Those with the same token together, in the order of their turns
	building []string          // The token of each build in progress
	last     string            // The token that had the last turn
	arrivals int
	full     time.Time   // When a guard has forgotten all circuits so far
	timer    *time.Timer // Calls next; nil until there was a wait

	outage  error     // Why the last build did not get past the guard; nil if one did since
	probing bool      // A build is finding out whether the outage is over
	probeAt time.Time // When the next one may do that
}

// wait returns when b may build a circuit, or an error at the end of its context.
// Call done after the build.
func (q *buildQueue) wait(b *timedBuilder) error {
	if err := b.ctx.Err(); err != nil {
		return err
	}
	q.mu.Lock()
	if b.arrival == 0 {
		q.arrivals++
		b.arrival = q.arrivals
	}
	b.turn = make(chan struct{})
	if i := slices.IndexFunc(q.waiting, func(same []*timedBuilder) bool { return same[0].isolation == b.isolation }); i >= 0 {
		q.waiting[i] = append(q.waiting[i], b)
	} else {
		q.waiting = append(q.waiting, []*timedBuilder{b})
	}
	q.next()
	q.mu.Unlock()

	select {
	case <-b.turn:
		return nil
	case <-b.ctx.Done():
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.remove(b) {
		return cmp.Or(q.outage, errBuildLimit)
	}
	return nil // Its turn has just come
}

// done notes the outcome of a build that wait has allowed.
func (q *buildQueue) done(b *timedBuilder, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	unknown := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
	switch {
	case errors.Is(err, ErrNoEntry):
		if q.outage == nil {
			q.probeAt = time.Now() // The next guard may work
		} else if b.probe {
			q.probeAt = time.Now().Add(entryRetry)
		}
		q.outage = err
	case err == nil, b.probe && !unknown: // It got past the guard
		q.outage = nil
	}
	if b.probe {
		b.probe, q.probing = false, false
	}
	i := slices.Index(q.building, b.isolation)
	q.building = slices.Delete(q.building, i, i+1)
	q.next()
}

// next lets builds begin as far as the limits allow. Caller must hold q.mu.
func (q *buildQueue) next() {
	for len(q.building) < maxBuilds && (q.outage == nil || !q.probing) {
		i := q.nextToken()
		if i < 0 {
			return
		}
		same := q.waiting[i]
		if wait := q.untilNext(same[0].isolation); wait > 0 {
			q.wake(wait)
			return
		}

		// Connections finish sooner if they do not all advance together. But one that
		// needs more circuits than usual, as the service may be gone, comes last.
		b := slices.MinFunc(same, func(a, b *timedBuilder) int {
			return cmp.Or(
				cmp.Compare(max(a.builds, connectBuilds), max(b.builds, connectBuilds)),
				cmp.Compare(a.arrival, b.arrival))
		})
		q.waiting = append(slices.Delete(q.waiting, i, i+1), same)
		q.remove(b)
		q.building = append(q.building, b.isolation)
		q.last = b.isolation
		q.count()
		b.builds++
		b.probe = q.outage != nil
		q.probing = b.probe
		close(b.turn)
	}
}

// nextToken returns which of q.waiting has the next turn, or -1 if none can. The one
// that had the last turn only gets it if no other can. Caller must hold q.mu.
func (q *buildQueue) nextToken() int {
	next := -1
	for i, same := range q.waiting {
		building := 0
		for _, token := range q.building {
			if token == same[0].isolation {
				building++
			}
		}
		if building >= maxTokenBuilds {
			continue
		}
		if next = i; same[0].isolation != q.last {
			break
		}
	}
	return next
}

// untilNext returns how long the token still has to wait for its turn. Caller must hold
// q.mu.
func (q *buildQueue) untilNext(token string) time.Duration {
	var wait time.Duration
	if q.limited() {
		burst := time.Duration(buildBurst)
		if token == q.last { // and no other is waiting
			burst -= buildReserve
		}
		wait = time.Until(q.full.Add(-(burst - 1) * buildInterval))
	}
	if q.outage != nil {
		wait = max(wait, time.Until(q.probeAt))
	}
	return wait
}

// count notes a new circuit as a guard does, which counts also while it has only one
// connection from the client. Caller must hold q.mu.
func (q *buildQueue) count() {
	now := time.Now()
	if q.full.Before(now) {
		q.full = now
	}
	q.full = q.full.Add(buildInterval)
	if most := now.Add(guardBurst * buildInterval); q.full.After(most) {
		q.full = most
	}
}

// wake has next called again after the given time. Caller must hold q.mu.
func (q *buildQueue) wake(wait time.Duration) {
	if q.timer != nil {
		q.timer.Reset(wait)
		return
	}
	q.timer = time.AfterFunc(wait, func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		q.next()
	})
}

// remove takes b out of the queue, and reports whether it was there. Caller must hold
// q.mu.
func (q *buildQueue) remove(b *timedBuilder) bool {
	for i, same := range q.waiting {
		if j := slices.Index(same, b); j >= 0 {
			q.waiting[i] = slices.Delete(same, j, j+1)
			if len(same) == 1 {
				q.waiting = slices.Delete(q.waiting, i, i+1)
			}
			return true
		}
	}
	return false
}
