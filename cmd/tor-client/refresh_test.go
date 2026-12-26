package main

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// hourlyConsensus returns a consensus with the usual lifetimes: fresh for an
// hour and valid for three.
func hourlyConsensus(validAfter time.Time) *directory.Consensus {
	return &directory.Consensus{
		ValidAfter: validAfter,
		FreshUntil: validAfter.Add(time.Hour),
		ValidUntil: validAfter.Add(3 * time.Hour),
	}
}

// latestConsensus returns the consensus that authorities serve at the moment.
func latestConsensus() *directory.Consensus {
	return hourlyConsensus(time.Now().Truncate(time.Hour))
}

// refuses reports whether the builder refuses to build circuits because of the
// age of its consensus. The test consensuses have no relays, so if it does not
// refuse, it fails later on.
func refuses(cb *circuitBuilder) bool {
	_, err := cb.BuildCircuit(nil)
	return strings.Contains(err.Error(), "expired")
}

// inRefreshTest runs test with a fake clock and a circuit builder that has the
// latest consensus and is kept up to date with fetch.
func inRefreshTest(t *testing.T, fetch func() (*directory.Consensus, error), test func(t *testing.T, cb *circuitBuilder)) {
	inRefreshTestWithNetwork(t, overIPv4(always), fetch, test)
}

func always() bool { return true }

// overIPv4 returns a function like routeWatch.look for a client that never uses IPv6.
func overIPv4(online func() bool) func() (online, overIPv6 bool) {
	return func() (bool, bool) { return online(), false }
}

// inRefreshTestWithNetwork is inRefreshTest with a network connection that online
// reports on.
func inRefreshTestWithNetwork(
	t *testing.T, look func() (online, overIPv6 bool),
	fetch func() (*directory.Consensus, error), test func(t *testing.T, cb *circuitBuilder),
) {
	synctest.Test(t, func(t *testing.T) {
		cb := &circuitBuilder{consensus: latestConsensus(), logger: testLogger()}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			refreshConsensus(ctx, cb, fetch, nil, look, newAppRequests())
		}()
		test(t, cb)
		cancel()
		<-done
		time.Sleep(ipv4Patience + time.Second) // until a routeWatch does not wait for IPv4 any more
	})
}

// TestRefreshTime uses the example in dir-spec: a consensus valid from 1:00,
// fresh until 2:00 and expiring at 4:00 is replaced between 2:45 and 3:50.
func TestRefreshTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		consensus := hourlyConsensus(day.Add(1 * time.Hour))
		time.Sleep(time.Until(consensus.FreshUntil))
		earliest := day.Add(2*time.Hour + 45*time.Minute)
		latest := day.Add(3*time.Hour + 50*time.Minute + 38*time.Second) // 7/8 of 75 minutes is 65:37.5
		first, last := latest, earliest
		for range 2000 {
			got := refreshTime(consensus)
			if got.Before(earliest) || got.After(latest) {
				t.Fatalf("refresh at %s, want %s to %s", got, earliest, latest)
			}
			if got.Before(first) {
				first = got
			}
			if got.After(last) {
				last = got
			}
		}
		if spread := last.Sub(first); spread < time.Hour {
			t.Fatalf("2000 refresh times are only spread over %s", spread)
		}
	})
}

// TestRefreshConsensus verifies that a client left running always has a valid
// consensus and does not ask for one more often than needed.
func TestRefreshConsensus(t *testing.T) {
	const hours = 7 * 24
	fetches := 0
	fetch := func() (*directory.Consensus, error) {
		fetches++
		return latestConsensus(), nil
	}
	inRefreshTest(t, fetch, func(t *testing.T, cb *circuitBuilder) {
		for range hours * 60 {
			time.Sleep(time.Minute)
			if validUntil := cb.currentConsensus().ValidUntil; time.Now().After(validUntil) {
				t.Fatalf("at %s the client uses a consensus that expired at %s", time.Now(), validUntil)
			}
		}
		if refuses(cb) {
			t.Fatal("refuses to build circuits")
		}
	})
	// Each consensus is replaced 1:45 to 2:51 after it became valid.
	if fetches < hours/3 || fetches > hours {
		t.Fatalf("fetched %d consensuses in %d hours", fetches, hours)
	}
}

// TestRefreshTimeWrongClock verifies that a consensus that the clock says is not
// valid is replaced after one to two hours, instead of at once or much too late.
func TestRefreshTimeWrongClock(t *testing.T) {
	for _, hours := range []time.Duration{-20, -4, 1, 20} {
		consensus := hourlyConsensus(time.Now().Add(hours * time.Hour))
		for range 100 {
			if wait := time.Until(refreshTime(consensus)); wait < 59*time.Minute || wait > 2*time.Hour {
				t.Fatalf("valid from %d hours from now: refresh in %v, want 1 to 2 hours", hours, wait)
			}
		}
	}
}

// TestRefreshConsensusClockSetBack verifies that a refresh is not put off when a
// clock that was 5 hours fast is set right.
func TestRefreshConsensusClockSetBack(t *testing.T) {
	saved := timeOfDay
	defer func() { timeOfDay = saved }()
	var setRight atomic.Bool
	timeOfDay = func() time.Time {
		if setRight.Load() {
			return saved()
		}
		return saved().Add(5 * time.Hour)
	}
	var attempts []time.Time
	fetch := func() (*directory.Consensus, error) {
		attempts = append(attempts, time.Now())
		if len(attempts) == 1 {
			return nil, errors.New("unreachable")
		}
		return latestConsensus(), nil
	}
	inRefreshTest(t, fetch, func(t *testing.T, cb *circuitBuilder) {
		time.Sleep(10 * time.Second)
		setRight.Store(true)
		time.Sleep(12 * time.Hour)
	})
	if wait := attempts[1].Sub(attempts[0]); wait < time.Hour || wait > 3*time.Hour {
		t.Errorf("replaced a new consensus after %v, want about 2 hours", wait)
	}
}

// TestRefreshConsensusFailures verifies that a client that cannot refresh keeps
// its consensus until it is too old, backs off, and recovers.
func TestRefreshConsensusFailures(t *testing.T) {
	start := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC) // of the clock in a synctest bubble
	failures := map[string]func() (*directory.Consensus, error){
		"unreachable":   func() (*directory.Consensus, error) { return nil, errors.New("unreachable") },
		"old consensus": func() (*directory.Consensus, error) { return hourlyConsensus(start), nil },
	}
	for name, fail := range failures {
		t.Run(name, func(t *testing.T) {
			var attempts []time.Time
			var fixed atomic.Bool
			fetch := func() (*directory.Consensus, error) {
				attempts = append(attempts, time.Now())
				if fixed.Load() {
					return latestConsensus(), nil
				}
				return fail()
			}
			inRefreshTest(t, fetch, func(t *testing.T, cb *circuitBuilder) {
				first := cb.currentConsensus()

				time.Sleep(time.Until(first.ValidUntil.Add(directory.ReasonablyLiveTime)))
				if cb.currentConsensus() != first {
					t.Fatal("the consensus was replaced")
				}
				if refuses(cb) {
					t.Fatal("refuses a consensus that expired 24 hours ago")
				}
				time.Sleep(time.Second)
				if !refuses(cb) {
					t.Fatal("builds circuits from a consensus that expired more than 24 hours ago")
				}

				fixed.Store(true)
				time.Sleep(maxRefreshRetry)
				if refuses(cb) {
					t.Error("still refuses to build circuits after a refresh")
				}
			})

			for i, attempt := range attempts[1:] {
				if wait := attempt.Sub(attempts[i]); wait < minRefreshRetry || wait > maxRefreshRetry {
					t.Errorf("attempt %d came %s after the one before", i+2, wait)
				}
			}
			// They go on for about 24 hours. Without a growing wait there would be over 1000.
			if n := len(attempts); n < 24 || n > 200 {
				t.Errorf("%d attempts", n)
			}
		})
	}
}

// TestRefreshConsensusBackOffRestarts verifies that a long outage does not slow
// down the first retry of a later one.
func TestRefreshConsensusBackOffRestarts(t *testing.T) {
	var attempts []time.Time
	success := -1 // index of the attempt that succeeded
	fetch := func() (*directory.Consensus, error) {
		attempts = append(attempts, time.Now())
		if success < 0 && time.Since(attempts[0]) > 12*time.Hour {
			success = len(attempts) - 1
			return latestConsensus(), nil
		}
		return nil, errors.New("unreachable")
	}
	inRefreshTest(t, fetch, func(*testing.T, *circuitBuilder) { time.Sleep(24 * time.Hour) })

	failed, retried := attempts[success+1], attempts[success+2]
	if wait := retried.Sub(failed); wait > minRefreshRetry+time.Second {
		t.Fatalf("first retry of the second outage came after %s", wait)
	}
}

// TestRefreshConsensusOnRequest verifies that a request has a client whose consensus is
// too old try again, but not more than once a minute, and not while the client works or
// if the directories have nothing newer.
func TestRefreshConsensusOnRequest(t *testing.T) {
	const tooOldAfter, end = 27 * time.Hour, 50 * time.Hour // of consensus and test
	for _, tc := range []struct {
		name  string
		err   error
		every time.Duration // between requests
		wait  time.Duration // the longest time between attempts when it is too old
		most  int           // attempts then
	}{
		{"asks all the time", errors.New("unreachable"), time.Second, minRefreshRetry + changeCheckInterval, 23 * 60},
		{"asks now and then", errors.New("unreachable"), 7 * time.Minute, 7*time.Minute + changeCheckInterval, 2 * 23 * 60 / 7},
		{"nothing newer", &clockError{}, time.Second, maxRefreshRetry + time.Second, 200},
	} {
		synctest.Test(t, func(t *testing.T) {
			start, requests := time.Now(), newAppRequests()
			close(requests.started)
			ctx, cancel := context.WithTimeout(t.Context(), end)
			defer cancel()
			var attempts []time.Time
			cb := &circuitBuilder{consensus: latestConsensus(), logger: testLogger()}
			go refreshConsensus(ctx, cb, func() (*directory.Consensus, error) {
				attempts = append(attempts, time.Now())
				return nil, tc.err
			}, nil, overIPv4(always), requests)
			for ; ctx.Err() == nil; time.Sleep(tc.every) {
				_ = requests.wait(t.Context())
			}
			synctest.Wait()

			early, late := 0, 0
			for i, at := range attempts[1:] {
				wait := at.Sub(attempts[i])
				if wait < minRefreshRetry {
					t.Errorf("%s: two attempts within %v", tc.name, wait)
				}
				if attempts[i].Sub(start) <= tooOldAfter {
					early++
					continue
				}
				late++
				if wait > tc.wait {
					t.Errorf("%s: no attempt for %v, want one within %v", tc.name, wait, tc.wait)
				}
			}
			// Without requests there are about 4 in an hour.
			if early > 200 || late > tc.most {
				t.Errorf("%s: %d attempts in 27 hours, %d in the next 23", tc.name, early, late)
			}
		})
	}
}

// askForCircuits asks for a circuit every 5 seconds for the given time, as the circuit
// pool does while applications wait for one. It returns after how long they are no
// longer refused, or 0 if they always are.
func askForCircuits(cb *circuitBuilder, limit time.Duration) time.Duration {
	for start := time.Now(); time.Since(start) < limit; time.Sleep(5 * time.Second) {
		if !refuses(cb) {
			return time.Since(start)
		}
	}
	return 0
}

// TestRefreshConsensusAfterOutage verifies that a client that had no network connection
// until its consensus was too old to build circuits can do so soon after it is back.
func TestRefreshConsensusAfterOutage(t *testing.T) {
	for i := range 10 { // of different lengths, as an attempt could come right after one by chance
		outage := 30*time.Hour + time.Duration(i)*197*time.Second
		var up time.Time
		online := func() bool { return !time.Now().Before(up) }
		var attempts atomic.Int32
		fetch := func() (*directory.Consensus, error) {
			attempts.Add(1)
			if !online() {
				return nil, errors.New("network is unreachable")
			}
			return latestConsensus(), nil
		}
		up = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Add(outage) // the clock starts at 0:00
		inRefreshTestWithNetwork(t, overIPv4(online), fetch, func(t *testing.T, cb *circuitBuilder) {
			time.Sleep(28 * time.Hour)
			if askForCircuits(cb, time.Until(up)-5*time.Second) != 0 {
				t.Fatal("the consensus is not too old, so this tests nothing")
			}
			time.Sleep(time.Until(up))
			if n, limit := int(attempts.Swap(0)), int(outage/maxRefreshRetry); n > limit {
				t.Errorf("%d attempts without a network, want at most %d", n, limit)
			}
			took := askForCircuits(cb, maxRefreshRetry)
			if limit := minRefreshRetry + 3*changeCheckInterval; took == 0 || took > limit {
				t.Errorf("after an outage of %v, circuits after %v, want at most %v", outage, took, limit)
			}
			if n := attempts.Load(); n != 1 {
				t.Errorf("%d attempts after the outage, want 1", n)
			}
		})
	}
}

// TestRefreshConsensusUnsteadyNetwork verifies that a network connection that comes and
// goes does not make a client ask directories more often, even if applications keep
// asking for circuits. Here the directories never have a newer consensus.
func TestRefreshConsensusUnsteadyNetwork(t *testing.T) {
	for _, period := range []time.Duration{10 * time.Second, time.Minute, 10 * time.Minute} {
		start := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
		online := func() bool { return time.Since(start)/period%2 == 0 } // changes after each period
		var last time.Time
		reached := 0
		fetch := func() (*directory.Consensus, error) {
			if online() {
				if wait := time.Since(last); wait < minRefreshRetry {
					t.Errorf("connection changes every %v: two attempts within %v", period, wait)
				}
				last = time.Now()
				reached++
			}
			time.Sleep(period) // so that the connection has changed when the attempt fails
			return nil, errors.New("no newer consensus")
		}
		inRefreshTestWithNetwork(t, overIPv4(online), fetch, func(_ *testing.T, cb *circuitBuilder) {
			time.Sleep(28 * time.Hour)
			askForCircuits(cb, 5*24*time.Hour)
		})
		// With a steady connection there are 400 to 560. Without a growing wait there
		// would be thousands.
		if reached < 100 || reached > 700 {
			t.Errorf("connection changes every %v: %d attempts", period, reached)
		}
	}
}

// TestCompleteConsensus verifies that the client goes on asking for missing
// microdescriptors, but not forever, and that it does not change the consensus
// that others are using.
func TestCompleteConsensus(t *testing.T) {
	for _, tc := range []struct {
		name     string
		missing  int
		sends    []int // the number of microdescriptors that each attempt gets
		due      time.Duration
		attempts int
		left     int
	}{
		{"nothing missing", 0, nil, 24 * time.Hour, 0, 0},
		{"all at once", 5, []int{5}, 24 * time.Hour, 1, 0},
		{"in parts", 5, []int{2, 0, 3}, 24 * time.Hour, 3, 0},
		{"some that nobody has", 5, []int{2}, 24 * time.Hour, maxMicrodescRetries, 3},
		{"consensus due for replacement", 5, []int{5}, 30 * time.Second, 0, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				original := latestConsensus()
				original.Relays = make([]directory.Relay, 5)
				for i := range original.Relays[tc.missing:] {
					original.Relays[tc.missing+i].HasNtorKey = true
				}
				cb := &circuitBuilder{consensus: original, logger: testLogger()}
				last, attempts := time.Now(), 0
				requests := newAppRequests()
				requests.refresh.set(time.Now().Add(tc.due), time.Now().Add(tc.due), false)
				completeConsensus(t.Context(), cb, requests, func(c *directory.Consensus) {
					if wait := time.Since(last); wait < minRefreshRetry || wait > maxRefreshRetry {
						t.Errorf("attempt %d came after %s", attempts+1, wait)
					}
					last = time.Now()
					if attempts++; attempts > len(tc.sends) {
						return
					}
					for i, left := 0, tc.sends[attempts-1]; left > 0; i++ {
						if !c.Relays[i].HasNtorKey {
							c.Relays[i].HasNtorKey = true
							left--
						}
					}
				})
				if attempts != tc.attempts {
					t.Errorf("%d attempts, want %d", attempts, tc.attempts)
				}
				if left := countMissingNtorKeys(cb.currentConsensus().Relays); left != tc.left {
					t.Errorf("%d microdescriptors missing in the end, want %d", left, tc.left)
				}
				if got := countMissingNtorKeys(original.Relays); got != tc.missing {
					t.Errorf("changed the consensus that was in use: %d missing, want %d", got, tc.missing)
				}
			})
		})
	}
}

// TestRefreshConsensusCompletes verifies that missing microdescriptors are asked
// for again both at the start and after each refresh.
func TestRefreshConsensusCompletes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		incomplete := func() *directory.Consensus {
			c := latestConsensus()
			c.Relays = make([]directory.Relay, 1)
			return c
		}
		cb := &circuitBuilder{consensus: incomplete(), logger: testLogger()}
		// End at a request, and not at a time that can fall between a refresh and the
		// request after it. The time limit is only reached if requests are missing.
		ctx, cancel := context.WithTimeout(t.Context(), 7*24*time.Hour)
		defer cancel()
		refreshes, completed := 0, 0
		refreshConsensus(ctx, cb, func() (*directory.Consensus, error) {
			refreshes++
			return incomplete(), nil
		}, func(c *directory.Consensus) {
			completed++
			c.Relays[0].HasNtorKey = true
			if completed == 9 {
				cancel()
			}
		}, overIPv4(always), newAppRequests())
		if refreshes != 8 || completed != 9 {
			t.Errorf("asked for missing microdescriptors %d times in %d refreshes", completed, refreshes)
		}
	})
}
