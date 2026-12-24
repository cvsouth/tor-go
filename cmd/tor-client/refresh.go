package main

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/onion"
)

const (
	// Limits on the time to wait after a failed refresh before the next attempt.
	minRefreshRetry = time.Minute
	maxRefreshRetry = 30 * time.Minute

	// firstReconnect is that time if no directory could be reached. It doubles with each
	// attempt until it is in those limits. When a computer wakes up, it can take some
	// seconds after there is a route until the network connection works.
	firstReconnect = 5 * time.Second

	// maxMicrodescRetries is how often the client asks again for microdescriptors
	// that are missing from a consensus. There may be some that nobody has.
	maxMicrodescRetries = 4
)

// errNothingNewer means that directories did answer, but have no newer consensus.
var errNothingNewer = errors.New("there is no newer consensus")

// refreshPlan is when refreshConsensus makes its next attempt. Those who need a newer
// consensus can wait for that.
type refreshPlan struct {
	look      chan struct{} // holds an element if refreshConsensus should look at the clock now
	forOnions atomic.Bool   // whether an onion service has needed it since the last attempt began

	mu           sync.Mutex
	next         time.Time     // when the next attempt is due, or the present one was
	early        time.Time     // the same if a request needs it or moved returns true
	moved        func() bool   // whether the last attempt was made over another version of IP; can be nil
	worthWaiting bool          // whether a request should wait for it before it is due
	ended        chan struct{} // closed when the next or present one has ended
}

// lookNow has refreshConsensus look at the clock, as timers stand still while the computer
// is suspended.
func (p *refreshPlan) lookNow() {
	select {
	case p.look <- struct{}{}:
	default:
	}
}

// set plans the next attempt after the present one, if any, has ended.
func (p *refreshPlan) set(next, early time.Time, worthWaiting bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	close(p.ended)
	p.next, p.early, p.worthWaiting, p.ended = next, early, worthWaiting, make(chan struct{})
}

// setFor plans the attempt to replace the consensus, which is in use now. Nobody has to
// wait for it before it is due: the consensus is good until then, or the directories have
// none that fits the clock any better.
func (p *refreshPlan) setFor(consensus *directory.Consensus) {
	next := refreshTime(consensus)
	p.set(next, next, false)
}

// setAfter plans another attempt after one has failed with err. It is made after the time
// retry, or earlier because of a request or if moved returns true.
func (p *refreshPlan) setAfter(err error, retry time.Duration, moved func() bool) {
	now, early := timeOfDay(), retry
	if worthRepeating(err) {
		early = min(retry, minRefreshRetry)
	}
	p.mu.Lock()
	p.moved = moved
	p.mu.Unlock()
	p.set(now.Add(retry), now.Add(early), worthRepeating(err))
}

// nextRefresh returns when the next attempt to replace the circuit builder's consensus is
// due, or the present one was, and a channel that is closed when that has ended. The
// channel is nil if there is no point in waiting for that yet.
func (r *appRequests) nextRefresh(cb *circuitBuilder) (due time.Time, ended <-chan struct{}) {
	p := &r.refresh
	p.mu.Lock() // once for both, as the plan can change at any time
	defer p.mu.Unlock()
	due = p.next
	if p.forOnions.Load() || r.asked.Load() && !cb.currentConsensus().ReasonablyLive() || p.moved != nil && p.moved() {
		due = p.early
	}
	if !p.worthWaiting && timeOfDay().Before(due) {
		return due, nil
	}
	return due, p.ended
}

// refreshDue returns only the time that nextRefresh does.
func (r *appRequests) refreshDue(cb *circuitBuilder) time.Time {
	due, _ := r.nextRefresh(cb)
	return due
}

// freshConsensus returns the circuit builder's consensus. If that is too old to build
// circuits, or to connect to an onion service if onions is true, it first waits until it
// has been replaced, for up to maxHold. But if the directories have nothing newer, the old
// one is all there is.
func (r *appRequests) freshConsensus(cb *circuitBuilder, onions bool) *directory.Consensus {
	timeout := time.After(maxHold)
	for {
		consensus := cb.currentConsensus()
		moved := onions && onion.PeriodOver(consensus, timeOfDay())
		if !moved && consensus.ReasonablyLive() {
			return consensus
		}
		if moved {
			r.refresh.forOnions.Store(true)
		}
		r.refresh.lookNow()
		_, ended := r.nextRefresh(cb)
		if ended == nil {
			return cb.currentConsensus() // It may just have been replaced
		}
		select {
		case <-ended:
		case <-timeout:
			return consensus
		}
	}
}

// refreshConsensus replaces the circuit builder's consensus with a newer one from
// fetch each time it is due, until ctx is done. fetch must return a consensus
// that is ready for use, with its microdescriptors. While fetch fails, the
// builder keeps the consensus it has. If a few microdescriptors are missing from
// the one in use, it asks for them again with fetchMissing.
//
// While there is no network connection, as reported by look, it calls fetch only once
// every maxRefreshRetry, in case look is wrong. That way the wait after a failed
// attempt does not grow, and the client gets a new consensus soon after the network is
// back. The attempts that can reach a directory are as far apart as without an outage.
//
// A request that needs a newer consensus ends the wait after a failed attempt, and so does
// a change between IPv4 and IPv6. But see setAfter for how long it is at least.
func refreshConsensus(
	ctx context.Context, cb *circuitBuilder,
	fetch func() (*directory.Consensus, error), fetchMissing func(*directory.Consensus),
	look func() (online, overIPv6 bool), requests *appRequests,
) {
	online := func() bool { online, _ := look(); return online }
	plan := &requests.refresh
	due := func() time.Time { return requests.refreshDue(cb) }
	plan.setFor(cb.currentConsensus())
	completeConsensus(ctx, cb, requests, fetchMissing)
	var retry time.Duration
	moved := versionChanged(look)
	for watch := watchClock(); waitUntil(ctx, due, plan.look); watch = watchClock() {
		connected := waitForNetwork(ctx, online)
		if ctx.Err() != nil {
			return
		}
		current := cb.currentConsensus()
		if timeOfDay().Before(due()) { // The clock was set back, so that is too late
			plan.setFor(current)
			continue
		}
		if watch.jump() >= clockJump {
			retry = 0 // What failed before the computer was suspended may work now
		}
		if moved() {
			retry = min(retry, minRefreshRetry) // The same, but this can happen all the time
		}
		moved = versionChanged(look)
		requests.asked.Store(false)
		plan.forOnions.Store(false)
		consensus, err := fetch()
		if err == nil && !consensus.ValidAfter.After(current.ValidAfter) {
			err = errNothingNewer
		}
		if err != nil && !connected {
			plan.setAfter(err, minRefreshRetry, moved)
			cb.logger.Warn("cannot refresh the consensus without a network connection", "current_valid_until", current.ValidUntil)
			continue
		}
		if err != nil {
			retry = retryAfter(err, retry)
			plan.setAfter(err, retry, moved)
			cb.logger.Warn("consensus refresh failed", "error", err,
				"current_valid_until", current.ValidUntil, "retry_in", retry.Round(time.Second))
			continue
		}
		cb.setConsensus(consensus)
		retry = 0
		plan.setFor(consensus)
		cb.logger.Info("consensus refreshed", "valid_until", consensus.ValidUntil)
		warnAboutClock(consensus, cb.logger)
		completeConsensus(ctx, cb, requests, fetchMissing)
	}
}

// completeConsensus asks for the microdescriptors that are missing from the
// circuit builder's consensus, using fetchMissing, with a growing wait before each
// attempt. The client can do without them, but whoever supplied the others may
// have left them out on purpose. It gives up after maxMicrodescRetries attempts,
// or when the consensus is due to be replaced.
func completeConsensus(ctx context.Context, cb *circuitBuilder, requests *appRequests, fetchMissing func(*directory.Consensus)) {
	replaced := func() time.Time { return requests.refreshDue(cb) }
	var wait time.Duration
	for range maxMicrodescRetries {
		current := cb.currentConsensus()
		missing := countMissingNtorKeys(current.Relays)
		if missing == 0 {
			return
		}
		wait = refreshRetry(wait)
		next := timeOfDay().Add(wait)
		if next.After(replaced()) || !waitUntil(ctx, func() time.Time { return next }, requests.refresh.look) || !timeOfDay().Before(replaced()) {
			return
		}
		// Others are reading the current consensus, so change a copy of it.
		updated := *current
		updated.Relays = slices.Clone(current.Relays)
		fetchMissing(&updated)
		if countMissingNtorKeys(updated.Relays) < missing {
			cb.setConsensus(&updated)
		}
	}
}

// refreshTime picks a random time to replace a consensus at, so that clients do
// not all ask at once. It is no earlier than 3/4 of a consensus interval after
// the consensus stops being fresh, and no later than 7/8 of the time from then
// until it expires (dir-spec, "Downloading network-status documents"). If the clock
// is outside the time that the consensus is valid, it cannot be compared with those
// times, and the result is one to two intervals from now.
func refreshTime(c *directory.Consensus) time.Time {
	if directory.ValidateFreshness(c) != nil {
		interval := c.FreshUntil.Sub(c.ValidAfter)
		return timeOfDay().Add(interval + rand.N(max(interval, 1)))
	}
	earliest := c.FreshUntil.Add(c.FreshUntil.Sub(c.ValidAfter) * 3 / 4)
	window := c.ValidUntil.Sub(earliest) * 7 / 8
	return earliest.Add(rand.N(max(window, 1)))
}

// refreshRetry returns how long to wait after a failed attempt, given the wait
// before it, or 0 for the first failure. It is the randomized exponential
// back-off from dir-spec, "Retrying failed downloads".
func refreshRetry(previous time.Duration) time.Duration {
	return randomRetry(previous, minRefreshRetry)
}

// randomRetry is refreshRetry with another least time to wait.
func randomRetry(previous, least time.Duration) time.Duration {
	upper := max(least+time.Second, previous*3)
	return min(maxRefreshRetry, least+rand.N(upper-least))
}

// retryAfter returns how long to wait after an attempt failed with err, given the wait
// before it, or 0 for the first failure.
func retryAfter(err error, previous time.Duration) time.Duration {
	if errors.Is(err, errNotConnected) && previous < minRefreshRetry {
		return max(firstReconnect, previous*2)
	}
	return refreshRetry(previous)
}

// waitUntil waits until the clock reaches the time that due returns, or is set back. It
// returns false if ctx is done first. Timers stand still while the computer is
// suspended, so it checks the clock each time look has an element, and at least once a
// minute.
func waitUntil(ctx context.Context, due func() time.Time, look <-chan struct{}) bool {
	watch := watchClock()
	for {
		wait := due().Sub(timeOfDay())
		if wait <= 0 || watch.jump() <= -clockJump {
			return ctx.Err() == nil
		}
		select {
		case <-ctx.Done():
			return false
		case <-look:
		case <-time.After(min(wait, time.Minute)):
		}
	}
}

// waitForNetwork waits until online returns true, and reports whether it did. It gives up
// after maxRefreshRetry, not counting what came before the computer was suspended, or if
// ctx is done.
func waitForNetwork(ctx context.Context, online func() bool) bool {
	for {
		watch := watchClock()
		if waitForChange(ctx, maxRefreshRetry, online) {
			return true
		}
		if ctx.Err() != nil || watch.jump().Abs() < clockJump {
			return false
		}
	}
}
