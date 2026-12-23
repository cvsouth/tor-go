package main

import (
	"errors"
	"fmt"
	"net"
	"strconv"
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
)

// startUp calls try until it succeeds. The wait between attempts is random and
// grows, because an attempt can ask every directory authority. It ends early if
// the clock is set, the computer wakes up, or a missing network connection comes
// up. clock returns the time of day, and online whether there is a connection.
func startUp(try func() error, clock func() time.Time, online func() bool) {
	var retry time.Duration
	for {
		err := try()
		if err == nil {
			return
		}
		offline := !online()
		wait := maxRefreshRetry
		if offline {
			retry = 0 // the attempt reached nobody, so it does not count
		} else {
			retry = refreshRetry(retry)
			wait = retry
		}
		fmt.Print(notReady(err, offline, wait))
		waitForChange(wait, clock, func() bool { return offline && online() })
	}
}

// waitForChange waits for the given time, or until changed returns true, the clock
// is set or the computer has been suspended. Timers and the monotonic clock stand
// still during suspend, so that too looks like a jump of the clock.
func waitForChange(wait time.Duration, clock func() time.Time, changed func() bool) {
	start, startClock := time.Now(), clock()
	for {
		elapsed := time.Since(start)
		jump := clock().Sub(startClock) - elapsed
		if elapsed >= wait || jump.Abs() >= clockJump || changed() {
			return
		}
		time.Sleep(min(wait-elapsed, changeCheckInterval))
	}
}

// timeOfDay returns the time without a monotonic reading, so that the difference
// between two results shows if the clock was set in between.
func timeOfDay() time.Time { return time.Now().Round(0) }

// hasNetwork reports whether there is a route to a directory authority. To connect
// a UDP socket looks that up without sending anything.
func hasNetwork() bool {
	for _, auth := range directory.DirAuthorities {
		conn, err := net.Dial("udp", net.JoinHostPort(auth.Address, strconv.Itoa(int(auth.ORPort))))
		if err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}

// notReady tells the user why the client has not started and what it waits for.
func notReady(err error, offline bool, wait time.Duration) string {
	reason, next := err.Error()+".", fmt.Sprintf("Trying again in %s.", wait.Round(time.Second))
	var clock *clockError
	switch {
	case errors.As(err, &clock) && clock.slow():
		reason += "\nPlease check the date, the time and the time zone."
	case clock != nil:
		reason += "\nPlease check the date, the time and the time zone. If they are right, the Tor network has no newer consensus."
	case offline:
		reason, next = "there is no network connection.", "It will start when there is one."
	default:
		reason += fmt.Sprintf("\nA firewall can cause this, or a wrong clock: this computer's clock says %s.", clockTime(time.Now()))
	}
	return fmt.Sprintf("\nNot ready: %s\nThe proxy is not running yet. %s Press Ctrl-C to quit.\n\n", reason, next)
}

// clockError means that a consensus with valid signatures is not valid at the time
// that this computer's clock shows.
type clockError struct {
	now                    time.Time
	validAfter, validUntil time.Time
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

// checkUsable returns an error if the consensus, whose signatures are valid, is not
// live, or not newer than the current one, if any.
func checkUsable(consensus, current *directory.Consensus) error {
	if err := directory.ValidateFreshness(consensus); err != nil {
		if consensus.ValidAfter.IsZero() || consensus.ValidUntil.IsZero() {
			return err
		}
		return &clockError{now: time.Now(), validAfter: consensus.ValidAfter, validUntil: consensus.ValidUntil}
	}
	if current != nil && !consensus.ValidAfter.After(current.ValidAfter) {
		return errors.New("it is not newer than the one in use")
	}
	return nil
}
