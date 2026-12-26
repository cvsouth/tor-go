package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
)

// sleeper is a client on a computer that is suspended, in a synctest bubble. Not all of
// the client reads the clock with timeOfDay, so a test cannot set it forward. Instead,
// that clock is slow at first, and right from the moment when the computer wakes up.
type sleeper struct {
	cb       *circuitBuilder
	requests *appRequests

	mu      sync.Mutex
	slow    time.Duration // by how much the clock is slow
	looked  []time.Time   // when the client looked at the clock, without repetitions
	fetched []time.Time   // when it tried to get a new consensus
	woke    time.Time

	fetch  func() (*directory.Consensus, error) // an attempt to get a new one
	online func() bool                          // whether there is a route
	lacks  int                                  // microdescriptors that the first consensus lacks
}

// fetchTime is how long it takes a sleeper to get a new consensus.
const fetchTime = 3 * time.Second

// newSleeper starts a client that has the consensus of 23:00 UTC. At 23:30 the computer
// will be suspended for the given time. set, if not nil, changes the fields for the test.
func newSleeper(t *testing.T, sleep time.Duration, set func(*sleeper)) *sleeper {
	s := &sleeper{requests: newAppRequests(), slow: sleep, online: always}
	s.fetch = func() (*directory.Consensus, error) {
		time.Sleep(fetchTime)
		return latestConsensus(), nil
	}
	if set != nil {
		set(s)
	}
	close(s.requests.started)
	saved := timeOfDay
	timeOfDay = func() time.Time {
		s.mu.Lock()
		defer s.mu.Unlock()
		now := time.Now().Round(0)
		if n := len(s.looked); n == 0 || !s.looked[n-1].Equal(now) {
			s.looked = append(s.looked, now)
		}
		return now.Add(-s.slow)
	}
	// The clock of the bubble starts at 0:00.
	time.Sleep(sleep + 23*time.Hour + 30*time.Minute)
	s.cb = &circuitBuilder{consensus: hourlyConsensus(timeOfDay().Truncate(time.Hour)), logger: testLogger()}
	s.cb.consensus.Relays = make([]directory.Relay, s.lacks)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		refreshConsensus(ctx, s.cb, s.refresh, nil, overIPv4(s.online), s.requests)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		timeOfDay = saved
	})
	synctest.Wait()
	return s
}

func (s *sleeper) refresh() (*directory.Consensus, error) {
	s.mu.Lock()
	s.fetched = append(s.fetched, time.Now())
	s.mu.Unlock()
	return s.fetch()
}

// fail makes all attempts fail with err.
func (s *sleeper) fail(err error) {
	s.fetch = func() (*directory.Consensus, error) { return nil, err }
}

// wake ends the time for which the computer is suspended. The client does not notice.
func (s *sleeper) wake() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.slow, s.woke, s.fetched, s.looked = 0, time.Now(), nil, nil
}

// awake returns for how long the computer has been awake, or 0 while it is not.
func (s *sleeper) awake() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.woke.IsZero() {
		return 0
	}
	return time.Since(s.woke)
}

// connect waits for a consensus as a request does, and reports whether it got a new one.
func (s *sleeper) connect(onion bool) bool {
	_ = s.requests.wait(context.Background())
	return directory.ValidateFreshness(s.requests.freshConsensus(s.cb, onion)) == nil
}

// attempts returns the times between waking up and each attempt since then.
func (s *sleeper) attempts() (at []time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.fetched {
		at = append(at, t.Sub(s.woke))
	}
	return at
}

// TestRequestsAfterSleep verifies how soon the requests of a user who has just opened the
// lid can be served if they need a new consensus.
func TestRequestsAfterSleep(t *testing.T) {
	const works = 8 * time.Second // after waking up, in the cases where the network is late
	for _, tc := range []struct {
		name     string
		sleep    time.Duration
		onion    bool
		lacks    int
		noRoute  bool // until then
		dead     bool // there is a route, but no connection until then
		took     time.Duration
		attempts int
	}{
		{"3 days", 72 * time.Hour, false, 0, false, false, fetchTime, 1},
		{"25 hours, onion service", 25 * time.Hour, true, 0, false, false, fetchTime, 1},
		{"microdescriptors are missing", 72 * time.Hour, false, 5, false, false, fetchTime, 1},
		{"network is late", 72 * time.Hour, false, 0, true, false, 2*changeCheckInterval + fetchTime, 1},
		{"network is late, onion service", 25 * time.Hour, true, 0, true, false, 2*changeCheckInterval + fetchTime, 1},
		// Attempts after 0, 5 and 15 seconds
		{"network does not work yet", 72 * time.Hour, false, 0, false, true, 3*firstReconnect + fetchTime, 3},
		{"network does not work yet, onion service", 25 * time.Hour, true, 0, false, true, 3*firstReconnect + fetchTime, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newSleeper(t, tc.sleep, func(s *sleeper) {
					s.lacks = tc.lacks
					late := func() bool { return s.awake() < works }
					s.online = func() bool { return !tc.noRoute || !late() }
					fetch := s.fetch
					s.fetch = func() (*directory.Consensus, error) {
						if (tc.noRoute || tc.dead) && late() {
							return nil, errNotConnected
						}
						return fetch()
					}
				})
				time.Sleep(20 * time.Second) // not a whole number of minutes
				s.wake()
				if !s.connect(tc.onion) {
					t.Error("the request got the old consensus")
				}
				if took := s.awake(); took != tc.took {
					t.Errorf("the request waited %v, want %v", took, tc.took)
				}
				if at := s.attempts(); len(at) != tc.attempts {
					t.Errorf("attempts after %v, want %d", at, tc.attempts)
				}
			})
		})
	}
}

// TestRequestsThatCanUseOldConsensus verifies that requests do not wait if what they want
// works with the consensus from before the computer was suspended.
func TestRequestsThatCanUseOldConsensus(t *testing.T) {
	for _, tc := range []struct {
		sleep time.Duration
		onion bool
	}{
		{25 * time.Hour, false}, {20 * time.Hour, true}, {5 * time.Hour, true}, {2 * time.Minute, true},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := newSleeper(t, tc.sleep, nil)
			s.wake()
			if s.connect(tc.onion); s.awake() != 0 {
				t.Errorf("slept %v, onion service: %v: waited %v", tc.sleep, tc.onion, s.awake())
			}
			// But it has the client get a new one, if that is due.
			synctest.Wait()
			if began, due := len(s.attempts()) == 1, tc.sleep > 2*time.Hour; began != due {
				t.Errorf("slept %v: attempt at once: %v, want %v", tc.sleep, began, due)
			}
		})
	}
}

// TestRequestsWithoutNewerConsensus verifies that a request waits only for an attempt
// that is being made if the directories have nothing newer, and causes none.
func TestRequestsWithoutNewerConsensus(t *testing.T) {
	for name, err := range map[string]error{"nothing newer": errNothingNewer, "too old": &clockError{}, "an old one": nil} {
		synctest.Test(t, func(t *testing.T) {
			s := newSleeper(t, 25*time.Hour, func(s *sleeper) {
				s.fetch = func() (*directory.Consensus, error) {
					time.Sleep(fetchTime)
					return hourlyConsensus(time.Now().Add(-24 * time.Hour).Truncate(time.Hour)), err
				}
			})
			s.wake()
			var waited time.Duration
			for s.awake() < 3*time.Hour {
				start := time.Now()
				if s.connect(true) {
					t.Fatal("got a new consensus")
				}
				waited += time.Since(start)
				time.Sleep(time.Second)
			}
			n := len(s.attempts())
			if waited == 0 || waited > time.Duration(n)*fetchTime {
				t.Errorf("%s: requests waited %v for %d attempts of %v", name, waited, n, fetchTime)
			}
			if n > 90 { // usually about 15, and about 180 if requests cause any
				t.Errorf("%s: %d attempts in 3 hours", name, n)
			}
		})
	}
}

// TestConsensusReplacedMeanwhile verifies that a request does not wait for the attempt of
// the next hour if the new consensus arrives when it has just seen the old one.
func TestConsensusReplacedMeanwhile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(72 * time.Hour) // The clock of the bubble starts at 0:00
		cb := &circuitBuilder{consensus: hourlyConsensus(time.Now().Add(-48 * time.Hour)), logger: testLogger()}
		requests, start := newAppRequests(), time.Now()
		saved, arrived := timeOfDay, false
		defer func() { timeOfDay = saved }()
		timeOfDay = func() time.Time { // The request asks for the time after it has read the consensus
			if !arrived {
				arrived = true
				cb.setConsensus(latestConsensus())
				requests.refresh.setFor(cb.currentConsensus())
			}
			return saved()
		}
		got := requests.freshConsensus(cb, true)
		if waited := time.Since(start); waited != 0 || got != cb.currentConsensus() {
			t.Errorf("waited %v, got the new consensus: %v", waited, got == cb.currentConsensus())
		}
	})
}

// TestRequestsWithoutDirectories verifies how often the client tries to reach the
// directories if that fails, and that requests end in time.
func TestRequestsWithoutDirectories(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSleeper(t, 25*time.Hour, func(s *sleeper) { s.fail(errNotConnected) })
		s.wake()
		for s.awake() < 3*time.Hour {
			start := time.Now()
			if s.connect(true) {
				t.Fatal("got a new consensus")
			}
			if waited := time.Since(start); waited > maxHold {
				t.Errorf("a request waited %v, want at most %v", waited, maxHold)
			}
			time.Sleep(time.Second)
		}
		at := s.attempts()
		want := firstReconnect
		for i := range at[1:] {
			if wait := at[i+1] - at[i]; wait < want || want < minRefreshRetry && wait > want {
				t.Errorf("wait %d is %v, want %v", i+1, wait, want)
			}
			want = min(2*want, minRefreshRetry)
		}
		if len(at) < 170 || len(at) > 185 { // requests have it try each minute
			t.Errorf("%d attempts in 3 hours of requests, want about 180", len(at))
		}

		time.Sleep(3 * time.Hour)
		if n := len(s.attempts()) - len(at); n > 90 { // usually about 15
			t.Errorf("%d attempts in 3 hours without requests", n)
		}
	})
}

// TestIdleClientAfterSleep verifies that a client gets a new consensus within about a
// minute if nobody asks, and that it does not wake up the processor more often for that.
func TestIdleClientAfterSleep(t *testing.T) {
	for _, failing := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			s := newSleeper(t, 72*time.Hour, func(s *sleeper) {
				if failing {
					s.fail(errors.New("no luck"))
				}
			})
			time.Sleep(20 * time.Second)
			s.wake()
			time.Sleep(time.Hour)
			at := s.attempts()
			if len(at) == 0 || at[0] > time.Minute {
				t.Errorf("attempts after %v, want one within a minute", at)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			// One a minute, and two for each attempt
			if n, limit := len(s.looked), 61+2*len(at); n > limit {
				t.Errorf("failing: %v: looked at the clock %d times in an hour, want at most %d", failing, n, limit)
			}
		})
	}
}

// TestSleepWithoutNetwork verifies that a computer that is suspended again before it has a
// network connection does not count that as an attempt, nor make one without a connection.
func TestSleepWithoutNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSleeper(t, 72*time.Hour, func(s *sleeper) {
			s.online = func() bool { return s.awake() > changeCheckInterval }
		})
		s.mu.Lock()
		s.slow = 60 * time.Hour // it wakes up for some minutes
		s.mu.Unlock()
		time.Sleep(10*time.Minute + 2*time.Second)
		s.wake()
		if !s.connect(false) || s.awake() > 2*changeCheckInterval+fetchTime {
			t.Errorf("the request took %v", s.awake())
		}
		if at := s.attempts(); len(at) != 1 || at[0] <= changeCheckInterval {
			t.Errorf("attempts after %v, want 1 when there is a network", at)
		}
	})
}

// TestSleepEndsBackOff verifies that failures from before the computer was suspended do
// not delay the attempts afterwards.
func TestSleepEndsBackOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSleeper(t, 25*time.Hour, func(s *sleeper) { s.fail(errors.New("no luck")) })
		time.Sleep(10 * time.Hour)
		s.wake()
		time.Sleep(3 * time.Minute)
		if at := s.attempts(); len(at) < 2 || at[1]-at[0] > minRefreshRetry+time.Second {
			t.Errorf("attempts after %v, want the second about a minute after the first", at)
		}
	})
}

// TestBuildersWaitForConsensus verifies that the circuit pool and the client for onion
// services wait for the new consensus.
func TestBuildersWaitForConsensus(t *testing.T) {
	const address = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
	for _, tc := range []struct {
		name  string
		sleep time.Duration
		use   func(*sleeper) error
	}{
		{"pool", 72 * time.Hour, func(s *sleeper) error {
			_, _, err := (&poolBuilder{cb: s.cb, requests: s.requests}).Build()
			return err
		}},
		{"onion services", 25 * time.Hour, func(s *sleeper) error {
			onions := newOnionClient(s.cb, s.requests, testLogger())
			defer onions.Close()
			_, err := onions.Connect(address, 80, "")
			return err
		}},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := newSleeper(t, tc.sleep, nil)
			s.wake()
			// There are no relays in either consensus, so it fails in the end.
			err := tc.use(s)
			if err == nil || strings.Contains(err.Error(), "expired") || s.awake() != fetchTime {
				t.Errorf("%s: error after %v: %v", tc.name, s.awake(), err)
			}
		})
	}
}

// TestNoDirectoryConnected verifies that the client can tell whether it has reached any
// directory.
func TestNoDirectoryConnected(t *testing.T) {
	down := dirServer{name: "down", connect: func() (*circuit.Circuit, io.Closer, error) {
		return nil, nil, errors.New("network is unreachable")
	}}
	up := dirServer{name: "up"}
	fetch := func(server dirServer, _ *directory.Consensus) (*bootstrapData, error) {
		if server.name == "up" {
			return nil, errors.New("bad answer")
		}
		return nil, server.request(nil)
	}
	for _, tc := range []struct {
		servers []dirServer
		reached bool
	}{
		{[]dirServer{down, down}, false},
		{[]dirServer{down, up, down}, true},
	} {
		_, err := fetchNewerConsensus(tc.servers, fetch, nil, latestConsensus(), nil, testLogger())
		if err == nil || errors.Is(err, errNotConnected) == tc.reached {
			t.Errorf("reached one: %v: got error %v", tc.reached, err)
		}
	}
}
