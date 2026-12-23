package main

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

const (
	// maxConsensusExpired is how long after it expires a consensus is still used
	// if no newer one can be fetched. dir-spec calls that "reasonably live".
	maxConsensusExpired = 24 * time.Hour

	// Limits on the time to wait after a failed refresh before the next attempt.
	minRefreshRetry = time.Minute
	maxRefreshRetry = 30 * time.Minute

	// maxMicrodescRetries is how often the client asks again for microdescriptors
	// that are missing from a consensus. There may be some that nobody has.
	maxMicrodescRetries = 4
)

// refreshConsensus replaces the circuit builder's consensus with a newer one from
// fetch each time it is due, until ctx is done. fetch must return a consensus
// that is ready for use, with its microdescriptors. While fetch fails, the
// builder keeps the consensus it has. If a few microdescriptors are missing from
// the one in use, it asks for them again with fetchMissing.
func refreshConsensus(
	ctx context.Context, cb *circuitBuilder,
	fetch func() (*directory.Consensus, error), fetchMissing func(*directory.Consensus),
) {
	next := refreshTime(cb.currentConsensus())
	completeConsensus(ctx, cb, next, fetchMissing)
	var retry time.Duration
	for waitUntil(ctx, next) {
		current := cb.currentConsensus()
		consensus, err := fetch()
		if err == nil && !consensus.ValidAfter.After(current.ValidAfter) {
			err = errors.New("there is no newer consensus")
		}
		if err != nil {
			retry = refreshRetry(retry)
			next = time.Now().Add(retry)
			cb.logger.Warn("consensus refresh failed", "error", err,
				"current_valid_until", current.ValidUntil, "retry_in", retry.Round(time.Second))
			continue
		}
		cb.setConsensus(consensus)
		retry = 0
		next = refreshTime(consensus)
		cb.logger.Info("consensus refreshed", "valid_until", consensus.ValidUntil)
		completeConsensus(ctx, cb, next, fetchMissing)
	}
}

// completeConsensus asks for the microdescriptors that are missing from the
// circuit builder's consensus, using fetchMissing, with a growing wait before each
// attempt. The client can do without them, but whoever supplied the others may
// have left them out on purpose. It gives up after maxMicrodescRetries attempts,
// or when the consensus is due to be replaced.
func completeConsensus(ctx context.Context, cb *circuitBuilder, due time.Time, fetchMissing func(*directory.Consensus)) {
	var wait time.Duration
	for range maxMicrodescRetries {
		current := cb.currentConsensus()
		missing := countMissingNtorKeys(current.Relays)
		if missing == 0 {
			return
		}
		wait = refreshRetry(wait)
		next := time.Now().Add(wait)
		if next.After(due) || !waitUntil(ctx, next) {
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

// reasonablyLive reports whether the consensus is live or expired no more than
// maxConsensusExpired ago.
func reasonablyLive(c *directory.Consensus) bool {
	expired := time.Since(c.ValidUntil)
	return directory.ValidateFreshness(c) == nil || expired > 0 && expired <= maxConsensusExpired
}

// refreshTime picks a random time to replace a consensus at, so that clients do
// not all ask at once. It is no earlier than 3/4 of a consensus interval after
// the consensus stops being fresh, and no later than 7/8 of the time from then
// until it expires (dir-spec, "Downloading network-status documents").
func refreshTime(c *directory.Consensus) time.Time {
	earliest := c.FreshUntil.Add(c.FreshUntil.Sub(c.ValidAfter) * 3 / 4)
	window := c.ValidUntil.Sub(earliest) * 7 / 8
	return earliest.Add(rand.N(max(window, 1)))
}

// refreshRetry returns how long to wait after a failed attempt, given the wait
// before it, or 0 for the first failure. It is the randomized exponential
// back-off from dir-spec, "Retrying failed downloads".
func refreshRetry(previous time.Duration) time.Duration {
	upper := max(minRefreshRetry+time.Second, previous*3)
	return min(maxRefreshRetry, minRefreshRetry+rand.N(upper-minRefreshRetry))
}

// waitUntil waits until the clock reaches t. It returns false if ctx is done
// first. Timers stand still while the computer is suspended, so it checks the
// clock at least once a minute.
func waitUntil(ctx context.Context, t time.Time) bool {
	t = t.Round(0) // compare the time of day, which goes on during suspend
	for {
		wait := time.Until(t)
		if wait <= 0 {
			return ctx.Err() == nil
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(min(wait, time.Minute)):
		}
	}
}
