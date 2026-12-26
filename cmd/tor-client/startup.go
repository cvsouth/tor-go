package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

const (
	// changeCheckInterval is how often a client that cannot start looks whether
	// the clock or the network connection has changed.
	changeCheckInterval = 5 * time.Second

	// clockJump is how far the clock must move, more than the time that passed, to
	// count as having been set.
	clockJump = time.Minute

	// maxExpiredAnswers is how many directories have to send an expired consensus
	// before the client stops asking others. A single one could be out of date.
	maxExpiredAnswers = 2

	// maxHold is how long a request from an application waits for the client to start.
	// C Tor gives up after as long (SocksTimeout).
	maxHold = 2 * time.Minute
)

// appRequests connects the requests from applications with the attempts to get what the
// client needs to serve them.
type appRequests struct {
	started chan struct{} // closed when the client has started
	asked   atomic.Bool   // whether there was a request since the last attempt began

	refresh refreshPlan // for the time after that
}

func newAppRequests() *appRequests {
	return &appRequests{started: make(chan struct{}), refresh: refreshPlan{
		look: make(chan struct{}, 1), ended: make(chan struct{}),
	}}
}

// wait is called for each request. It returns when the client has started, or an error
// if that takes too long or if the application has given up, which ctx tells.
func (r *appRequests) wait(ctx context.Context) error {
	r.asked.Store(true)
	r.refresh.lookNow()
	select {
	case <-r.started:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(maxHold):
		return errors.New("the client has not started yet")
	}
}

// callForRetry is called when an attempt has failed with err. It returns a function that
// reports whether the next one should be made now, because of a request. That can be the
// moment when the user has logged in to a network, which the client does not notice.
//
// C Tor also tries again when a request comes in, at once if it is not already trying.
// Here at least the given time passes before that; see startRetry.
func (r *appRequests) callForRetry(err error, least time.Duration) func() bool {
	failed := time.Now()
	return func() bool {
		return worthRepeating(err) && r.asked.Load() && time.Since(failed) >= least
	}
}

// worthRepeating reports whether an attempt that failed with err could succeed soon. If
// directories did answer, but have no newer consensus or only the clock does not fit,
// asking again would just repeat the download.
func worthRepeating(err error) bool {
	var clock *clockError
	return !errors.As(err, &clock) && !errors.Is(err, errNothingNewer)
}

// startUp calls try until it succeeds and there is a network connection, as reported
// by look. With a good cache, try can succeed without one. The wait between
// attempts is random and grows. It ends early if the clock is set, the computer wakes
// up, a missing network connection comes up, or an application has a request and the
// time that startRetry returns has passed. It also ends and begins to grow anew if the
// client can connect over IPv4 again or has to use IPv6, but at most once every
// minRefreshRetry, as a network can change all the time.
func startUp(try func() error, look func() (online, overIPv6 bool), requests *appRequests, startRetry func(failing time.Duration) time.Duration) {
	online := func() bool { online, _ := look(); return online }
	var retry time.Duration
	var failing time.Time // since when, not counting attempts without a network connection
	var moved time.Time   // when it last changed between IPv4 and IPv6
	for {
		requests.asked.Store(false)
		changed := versionChanged(look)
		err := try()
		offline := !online()
		if err == nil && !offline {
			return
		}
		wait, least, change := maxRefreshRetry, time.Duration(0), online
		if offline {
			retry, failing = 0, time.Time{} // the attempt reached nobody, so it does not count
		} else {
			if failing.IsZero() {
				failing = time.Now()
			}
			least = startRetry(time.Since(failing))
			retry = randomRetry(retry, least)
			if !worthRepeating(err) {
				retry = max(retry, minRefreshRetry)
			}
			asked, worth := requests.callForRetry(err, least), worthRepeating(err)
			wait, change = retry, func() bool {
				return asked() || worth && time.Since(moved) >= minRefreshRetry && changed()
			}
		}
		fmt.Print(hideRelays(notReady(err, offline, wait, least)))
		waitForChange(context.Background(), wait, change)
		if changed() {
			retry, failing, moved = 0, time.Time{}, time.Now()
		}
	}
}

// startRetry returns the least time before the next attempt to start, given how long
// attempts have been failing. Without bridges, each can ask every directory authority.
// With bridges it must not be less than the time for which pathselect.Guards leaves a
// failed one alone, or there would be none to try.
func (cb *circuitBuilder) startRetry(failing time.Duration) time.Duration {
	if cb.bridges == nil {
		return minRefreshRetry
	}
	return min(max(failing, time.Second), 10*time.Second)
}

// waitForChange waits until changed returns true, and reports whether it did. It gives
// up after the given time, if the clock is set, if the computer has been suspended, or
// if ctx is done.
func waitForChange(ctx context.Context, wait time.Duration, changed func() bool) bool {
	watch := watchClock()
	for !changed() {
		left := wait - time.Since(watch.start)
		if left <= 0 || watch.jump().Abs() >= clockJump {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(min(left, changeCheckInterval)):
		}
	}
	return true
}

// timeOfDay reads the clock. The result has no monotonic reading, so the difference
// between two of them shows if the clock was set in between.
var timeOfDay = func() time.Time { return time.Now().Round(0) } // Changed by tests

// clockWatch notices when the clock is set.
type clockWatch struct{ start, clock time.Time }

func watchClock() clockWatch { return clockWatch{time.Now(), timeOfDay()} }

// jump returns how far the clock has been set forward, or back if it is negative.
// That includes time during which the computer was suspended.
func (w clockWatch) jump() time.Duration {
	return timeOfDay().Sub(w.clock) - time.Since(w.start)
}

// notReady tells the user why the client has not started and what it waits for. The
// error is nil if only the network connection is missing. A request of an application
// can shorten the wait, but not to less than the given time.
func notReady(err error, offline bool, wait, least time.Duration) string {
	reason, next := fmt.Sprintf("%v.", err), fmt.Sprintf("Trying again in %s.", wait.Round(time.Second))
	var clock *clockError
	switch {
	case offline:
		reason, next = "there is no network connection that the client can use.", "It will start when there is one."
	case errors.As(err, &clock) && clock.slow():
		reason += "\nPlease check the date, the time and the time zone."
	case clock != nil:
		reason += "\nPlease check the date, the time and the time zone. If they are right, the Tor network has no newer consensus."
	default:
		reason += fmt.Sprintf("\nA firewall can cause this, or a wrong clock: this computer's clock says %s.", clockTime(time.Now()))
		if wait >= least+changeCheckInterval {
			next = fmt.Sprintf("Trying again in %s, or sooner if an application connects.", wait.Round(time.Second))
		}
	}
	return fmt.Sprintf("\nNot ready: %s\nApplications have to wait. %s Press Ctrl-C to quit.\n\n", reason, next)
}

// clockError means that a consensus with valid signatures is not valid at the time
// that this computer's clock shows.
type clockError struct {
	now                    time.Time
	validAfter, validUntil time.Time
}

// checkClock returns nil if the consensus, whose signatures are valid, is valid now.
func checkClock(c *directory.Consensus) *clockError {
	if directory.ValidateFreshness(c) == nil {
		return nil
	}
	return &clockError{now: time.Now(), validAfter: c.ValidAfter, validUntil: c.ValidUntil}
}

// warnAboutClock warns the user if the consensus, which the client uses, is not
// valid now.
func warnAboutClock(c *directory.Consensus, logger *slog.Logger) {
	if err := checkClock(c); err != nil {
		logger.Warn("please check the date, the time and the time zone", "problem", err)
	}
}

// slow reports whether the clock is slow. That is certain, as the authorities do
// not sign a consensus long before it becomes valid. A clock that seems to be fast
// may be right: the consensus can also be an old one.
func (e *clockError) slow() bool { return e.now.Before(e.validAfter) }

func (e *clockError) Error() string {
	if e.slow() {
		return fmt.Sprintf("this computer's clock is slow: it says %s, but the consensus is only valid from %s",
			clockTime(e.now), clockTime(e.validAfter))
	}
	return fmt.Sprintf("this computer's clock seems to be fast: it says %s, but the consensus expired at %s",
		clockTime(e.now), clockTime(e.validUntil))
}

// clockTime formats a time like the clock that the user sees.
func clockTime(t time.Time) string { return t.Local().Format("2006-01-02 15:04 MST") }
