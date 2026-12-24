package onion

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
)

// TestClientWaitsOutOutage checks that connections wait while the client cannot reach
// a guard, without giving up on an HSDir or introduction point because of that, and
// that they do not all keep trying.
func TestClientWaitsOutOutage(t *testing.T) {
	const conns = 12
	for _, outage := range []time.Duration{0, 5 * time.Second, 100 * time.Second} {
		for _, known := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v, known service: %v", outage, known), func(t *testing.T) {
				testClient(t, 1, func(c *clientTest) { // With 1 introduction point, there is no other to turn to
					if known {
						for i := range conns {
							_ = c.connect(fmt.Sprint(i)).Close()
						}
						c.network.destroyCircuits()
						synctest.Wait()
					}
					hsdirs := c.network.hsdirs

					start := time.Now()
					var attempts atomic.Int32
					c.network.build = func(string) error {
						if time.Since(start) < outage {
							attempts.Add(1)
							return fmt.Errorf("%w: no network", ErrNoEntry)
						}
						return nil
					}
					var wg sync.WaitGroup
					for i := range conns {
						wg.Go(func() {
							conn, err := c.Connect(c.svc.addr, 80, fmt.Sprint(i))
							if err != nil {
								t.Errorf("Connect: %v", err)
								return
							}
							_ = conn.Close()
						})
					}
					wg.Wait()
					// A wait of up to a second, and some more until a guard is found
					if took := time.Since(start); took > outage+5*time.Second {
						t.Errorf("connected %v after the network was back", took-outage)
					}
					// All may begin before the first one fails, and then one at a time tries.
					if n, most := int(attempts.Load()), conns+int(outage/entryRetry)+2; n > most {
						t.Errorf("tried to reach a guard %d times in %v, want at most %d", n, outage, most)
					}
					if n := c.network.hsdirs - hsdirs; known && n != 0 || !known && n != conns {
						t.Errorf("asked %d HSDirs for %d connections", n, conns)
					}
				})
			})
		}
	}
}

// TestClientOutageTooLong checks that a connection fails in time, and that the client
// then notices that the outage is over.
func TestClientOutageTooLong(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		start := time.Now()
		c.network.build = func(string) error {
			if time.Since(start) <= connectTimeout {
				return fmt.Errorf("%w: no network", ErrNoEntry)
			}
			return nil
		}
		_, err := c.Connect(c.svc.addr, 80, "")
		if took := time.Since(start); took != connectTimeout || err == nil {
			t.Errorf("returned %v after %v, want an error after %v", err, took, connectTimeout)
		}
		time.Sleep(entryRetry)
		_ = c.connect("").Close() // The next one does not have to wait
		if took := time.Since(start) - connectTimeout; took != entryRetry {
			t.Errorf("connected %v after the outage", took)
		}
	})
}

// TestClientOutdatedConsensus checks that a connection that has to wait for a new
// consensus then asks the HSDirs that this one gives.
func TestClientOutdatedConsensus(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		next := *c.consensus
		next.ValidAfter = next.ValidAfter.Add(2 * defaultTimePeriodLength * time.Minute)
		c.svc.enterPeriod(t, TimePeriodFromConsensus(&next), defaultTimePeriodLength)
		var consensus atomic.Pointer[directory.Consensus]
		consensus.Store(c.consensus)
		c.Client.consensus = consensus.Load
		c.network.build = func(string) error {
			if consensus.Load() != &next {
				return fmt.Errorf("%w: the consensus is too old", ErrNoEntry)
			}
			return nil
		}
		time.AfterFunc(30*time.Second, func() { consensus.Store(&next) })
		_ = c.connect("").Close()
	})
}

// TestClientWaitsForConsensus checks that a connection for which there is no new consensus
// ends in time, and that later ones do not wait with it.
func TestClientWaitsForConsensus(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		start, consensus := time.Now(), c.consensus
		c.Client.consensus = func() *directory.Consensus {
			if time.Since(start) < connectTimeout {
				time.Sleep(2 * connectTimeout)
			}
			return consensus
		}
		_, err := c.Connect(c.svc.addr, 80, "")
		if took := time.Since(start); err == nil || took != connectTimeout {
			t.Errorf("returned %v after %v, want an error after %v", err, took, connectTimeout)
		}
		time.Sleep(time.Second)
		_ = c.connect("").Close()
		if took := time.Since(start) - connectTimeout; took != time.Second {
			t.Errorf("the next connection took %v", took-time.Second)
		}
	})
}

// TestClientLostRendezvousHoldUpNobody checks that connections which wait for their
// services do not keep others from being made, however many they are.
func TestClientLostRendezvousHoldUpNobody(t *testing.T) {
	testClient(t, 6, func(c *clientTest) {
		const dead = 100
		var works atomic.Bool
		c.network.introduce = func(int) simDelivery {
			if works.Load() {
				return simDelivered
			}
			return simLost
		}
		var wg sync.WaitGroup
		for i := range dead {
			wg.Go(func() {
				if _, err := c.Connect(c.svc.addr, 80, fmt.Sprint("dead", i)); err == nil {
					t.Error("connected without a rendezvous")
				}
			})
		}
		time.Sleep(time.Second)
		c.checkNetwork(dead, dead)
		works.Store(true)
		start := time.Now()
		conn := c.connect("other")
		if took := time.Since(start); took != 0 {
			t.Errorf("connected after %v, although the network is not slow", took)
		}
		works.Store(false)
		_ = conn.Close()
		wg.Wait()
	})
}

// TestClientKeepsToGuardLimit checks that a Client asks whether the limits of the guard
// apply.
func TestClientKeepsToGuardLimit(t *testing.T) {
	for _, limited := range []bool{false, true} {
		testClient(t, 3, func(c *clientTest) {
			c.SecondLink = func() bool { return limited }
			var wg sync.WaitGroup
			start := time.Now()
			for i := range 20 {
				wg.Go(func() {
					conn, err := c.Connect(c.svc.addr, 80, fmt.Sprint(i))
					if err != nil {
						t.Errorf("Connect: %v", err)
						return
					}
					_ = conn.Close()
				})
				// One after the other, as the last turn can take longer in another order: a
				// token that is the only one left waits until there is a reserve for others.
				synctest.Wait()
			}
			wg.Wait()
			var want time.Duration // The simulated network takes no time
			if limited {
				want = (20*connectBuilds - buildBurst) * buildInterval
			}
			if took := time.Since(start); took != want {
				t.Errorf("limited: %v: 20 connections took %v, want %v", limited, took, want)
			}
		})
	}
}

// queueTest has connections build circuits, and notes when each build begins.
type queueTest struct {
	*testing.T
	build   func(n int) error // Builds the nth circuit, from 1. If nil, each takes a second.
	limited atomic.Bool       // Whether the limits of the guard apply
	queue   buildQueue
	wg      sync.WaitGroup
	mu      sync.Mutex
	begun   []time.Duration // since start
	start   time.Time
}

func testQueue(t *testing.T, f func(q *queueTest)) {
	synctest.Test(t, func(t *testing.T) {
		q := &queueTest{T: t, start: time.Now()}
		q.queue.limited = q.limited.Load
		f(q)
		q.wg.Wait()
		time.Sleep(time.Second) // until the builds that were abandoned end
	})
}

func (q *queueTest) BuildCircuit(*descriptor.RelayInfo) (*BuiltCircuit, error) {
	q.mu.Lock()
	q.begun = append(q.begun, time.Since(q.start))
	n := len(q.begun)
	q.mu.Unlock()
	if q.build != nil {
		return nil, q.build(n)
	}
	time.Sleep(time.Second)
	return nil, errors.New("the target does not answer")
}

// builds returns when each build began.
func (q *queueTest) builds() []time.Duration {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.begun)
}

// connect starts a connection that needs the given number of circuits. When it has
// them, or its time is up, done gets how long it took.
func (q *queueTest) connect(isolation string, circuits int, done func(took time.Duration)) {
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	b := &timedBuilder{ctx: ctx, builder: q, queue: &q.queue, isolation: isolation}
	start := time.Now()
	q.wg.Go(func() {
		defer cancel()
		for range circuits {
			_, _ = b.BuildCircuit(&descriptor.RelayInfo{})
		}
		done(time.Since(start))
	})
	synctest.Wait()
}

// TestBuildsAtOnce checks how many circuits are built at the same time, and that this is
// the only limit while the guard has none.
func TestBuildsAtOnce(t *testing.T) {
	testQueue(t, func(q *queueTest) {
		for range 100 {
			q.connect("page", connectBuilds, func(time.Duration) {})
		}
		if n := len(q.builds()); n != maxTokenBuilds {
			t.Errorf("began %d circuits for one application, want %d", n, maxTokenBuilds)
		}
		for i := range 100 {
			q.connect(fmt.Sprint(i), connectBuilds, func(time.Duration) {})
		}
		if n := len(q.builds()); n != maxBuilds {
			t.Errorf("began %d circuits, want %d", n, maxBuilds)
		}
		q.wg.Wait()
		if took, most := time.Since(q.start), 200*connectBuilds*time.Second/maxTokenBuilds; took > most {
			t.Errorf("200 connections took %v, want at most %v", took, most)
		}
	})
}

// TestBuildLimitAfterInterruption checks that a guard would not refuse circuits if it
// counts a second connection from some point on, in the middle of much traffic. It has
// counted the circuits before that.
func TestBuildLimitAfterInterruption(t *testing.T) {
	for _, before := range []time.Duration{0, 200 * time.Second} {
		testQueue(t, func(q *queueTest) {
			for range 100 {
				q.connect("", connectBuilds, func(time.Duration) {})
			}
			q.wg.Wait()
			time.Sleep(before) // The guard forgets circuits
			second := time.Since(q.start)
			q.limited.Store(true)
			var few atomic.Int64
			for range 5 {
				q.connect("", connectBuilds, func(took time.Duration) { few.Store(int64(max(took, time.Duration(few.Load())))) })
			}
			q.wg.Wait()
			var allowed, last = float64(guardBurst), time.Duration(0)
			for _, at := range q.builds() {
				allowed = max(min(allowed+2*(at-last).Seconds(), guardBurst)-1, 0)
				if last = at; allowed < 1 && at >= second {
					t.Fatalf("a guard refuses a circuit %v after the interruption", at-second)
				}
			}
			most := connectBuilds * time.Second // as fast as without limits
			if before == 0 {
				most = 25 * time.Second // The guard allows only one per buildInterval now
			}
			if took := time.Duration(few.Load()); took > most {
				t.Errorf("5 connections took %v, want at most %v", took, most)
			}
		})
	}
}

// TestBuildLimit checks that a guard which counts two connections would never refuse the
// circuits for a page with many onion services, and that one with a few does not have to
// wait.
func TestBuildLimit(t *testing.T) {
	const guardRate = 2 // DoSCircuitCreationRate
	for _, tokens := range []int{1, 100} {
		t.Run(fmt.Sprintf("%d isolation tokens", tokens), func(t *testing.T) {
			testQueue(t, func(q *queueTest) {
				q.limited.Store(true)
				var took []time.Duration // in the order in which they finish
				late := 0
				for i := range 100 {
					q.connect(fmt.Sprint(i%tokens), connectBuilds, func(d time.Duration) {
						q.mu.Lock()
						defer q.mu.Unlock()
						if took = append(took, d); d == connectTimeout {
							late++
						}
					})
				}
				q.wg.Wait()
				begun := q.builds()
				if len(begun) < 200 {
					t.Errorf("only %d circuits in %v", len(begun), connectTimeout)
				}
				for i, from := range begun {
					for j, to := range begun[i:] {
						if allowed := guardBurst + guardRate*int((to-from)/time.Second); j+1 >= allowed {
							t.Fatalf("%d circuits in %v, and a guard allows fewer than %d", j+1, to-from, allowed)
						}
					}
				}
				// Those of one application come one after the other. If they all advanced
				// together, half of them would be too late.
				if half := took[len(took)/2]; tokens == 1 && (half > connectTimeout*2/3 || late > 30) {
					t.Errorf("half of the connections took more than %v, and %d ran out of time", half, late)
				}
			})
		})
	}
	testQueue(t, func(q *queueTest) {
		q.limited.Store(true)
		for range min(buildBurst-buildReserve, maxTokenBuilds*connectBuilds) / connectBuilds {
			q.connect("", connectBuilds, func(took time.Duration) {
				if took != connectBuilds*time.Second {
					t.Errorf("one of a few connections had to wait %v", took-connectBuilds*time.Second)
				}
			})
		}
	})
}

// TestBuildQueueOrder checks who has to wait while an application connects to 100
// services that do not answer.
func TestBuildQueueOrder(t *testing.T) {
	for _, limited := range []bool{false, true} {
		testQueue(t, func(q *queueTest) {
			q.limited.Store(limited)
			for range 100 {
				q.connect("page", 13, func(time.Duration) {})
			}
			for _, at := range []time.Duration{0, 20 * time.Second, 50 * time.Second} {
				time.Sleep(at - time.Since(q.start))
				q.connect("other", connectBuilds, func(took time.Duration) {
					if took > connectBuilds*time.Second {
						t.Errorf("another application had to wait: %v, limited: %v", took, limited)
					}
				})
			}
		})
	}
	// Of the same application, a connection goes before those that had their share.
	testQueue(t, func(q *queueTest) {
		q.limited.Store(true)
		for range 20 {
			q.connect("", 13, func(time.Duration) {})
		}
		time.Sleep(30 * time.Second)
		q.connect("", connectBuilds, func(took time.Duration) {
			if took > (connectBuilds+2)*time.Second {
				t.Errorf("a new connection had to wait: %v", took)
			}
		})
	})
}

// TestBuildQueueAfterOutage checks that one build at a time finds out whether an outage
// is over, and that all others go on once it is, even if the target does not answer.
func TestBuildQueueAfterOutage(t *testing.T) {
	const conns = 10
	testQueue(t, func(q *queueTest) {
		q.build = func(n int) error {
			switch {
			case n == 1:
				return ErrNoEntry
			case time.Since(q.start) < 2*targetTimeout: // No answer from anyone
				time.Sleep(time.Minute)
			default:
				time.Sleep(time.Second)
			}
			return errors.New("the target does not answer")
		}
		for i := range conns {
			q.connect(fmt.Sprint(i), connectBuilds, func(time.Duration) {})
		}
		time.Sleep(2*targetTimeout - time.Second - time.Since(q.start))
		if n := len(q.builds()); n != 3 {
			t.Errorf("began %d circuits in two times %v, want 1 before the outage was noticed and 2 after", n, targetTimeout)
		}
		q.wg.Wait()
		if took := time.Since(q.start) - 2*targetTimeout; took > (connectBuilds+2)*time.Second {
			t.Errorf("the connections were finished %v after the outage", took)
		}
		time.Sleep(time.Minute)
	})
}

// TestBuildQueueForgets checks that nothing is left of connections that gave up.
func TestBuildQueueForgets(t *testing.T) {
	testQueue(t, func(q *queueTest) {
		var waited atomic.Int32
		for i := range 100 {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second/4)
			q.wg.Go(func() {
				defer cancel()
				b := &timedBuilder{ctx: ctx, builder: q, queue: &q.queue, isolation: fmt.Sprint(i % 7)}
				if _, err := b.BuildCircuit(&descriptor.RelayInfo{}); errors.Is(err, errBuildLimit) {
					waited.Add(1)
				}
			})
		}
		q.wg.Wait()
		if waited.Load() == 0 {
			t.Error("no connection gave up while it waited for its turn")
		}
		time.Sleep(time.Second) // until the builds that were abandoned end
		q.queue.mu.Lock()
		defer q.queue.mu.Unlock()
		if len(q.queue.waiting) != 0 || len(q.queue.building) != 0 || q.queue.probing {
			t.Errorf("%d tokens are still waiting, and %d builds are not over", len(q.queue.waiting), len(q.queue.building))
		}
	})
}

// TestBuildQueueAbandoned checks that connections which are given up at once do not have
// circuits built faster than others.
func TestBuildQueueAbandoned(t *testing.T) {
	testQueue(t, func(q *queueTest) {
		for range 500 {
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			b := &timedBuilder{ctx: ctx, builder: q, queue: &q.queue, isolation: "page"}
			q.wg.Go(func() {
				defer cancel()
				_, _ = b.BuildCircuit(&descriptor.RelayInfo{})
			})
			time.Sleep(10 * time.Millisecond)
		}
		builds := q.builds()
		for i := maxTokenBuilds; i < len(builds); i++ {
			if builds[i]-builds[i-maxTokenBuilds] < time.Second { // which each takes
				t.Fatalf("more than %d circuits are built at the same time", maxTokenBuilds)
			}
		}
		if n := len(builds); n < 4*maxTokenBuilds {
			t.Errorf("built %d circuits in 5 seconds, want %d per second", n, maxTokenBuilds)
		}
	})
}

// TestBuildQueueProbeAbandoned checks that another connection finds out whether an outage
// is over if the one that was doing so is given up, even if its build goes on.
func TestBuildQueueProbeAbandoned(t *testing.T) {
	testQueue(t, func(q *queueTest) {
		q.build = func(n int) error {
			if n == 2 {
				time.Sleep(time.Minute)
			}
			return fmt.Errorf("%w: no network", ErrNoEntry)
		}
		for _, patience := range []time.Duration{10 * time.Second, 20 * time.Second} {
			ctx, cancel := context.WithTimeout(context.Background(), patience)
			b := &timedBuilder{ctx: ctx, builder: q, queue: &q.queue}
			q.wg.Go(func() {
				defer cancel()
				_, _ = b.BuildCircuit(nil)
			})
			synctest.Wait()
		}
		q.wg.Wait()
		if builds := q.builds(); len(builds) < 3 || builds[1] > entryRetry || builds[2] != 10*time.Second {
			t.Errorf("tried to reach the guard after %v, want the third time after 10s", builds)
		}
		time.Sleep(time.Minute)
	})
}

// TestClientOutageJoined checks that a connection which waits for an attempt that began
// before it still has all of its own time, and does not start over if the attempt fails
// for another reason.
func TestClientOutageJoined(t *testing.T) {
	joined := []time.Duration{0, time.Minute, 100 * time.Second, 109 * time.Second}
	for _, outage := range []time.Duration{115 * time.Second, time.Hour} {
		testClient(t, 3, func(c *clientTest) {
			start := time.Now()
			c.network.build = func(string) error {
				if time.Since(start) < outage {
					return fmt.Errorf("%w: no network", ErrNoEntry)
				}
				return nil
			}
			c.network.begin = func(n int) uint8 {
				if n <= len(joined)-1 {
					return 0 // They all have to notice that the first circuit is dead
				}
				return circuit.RelayConnected
			}
			var wg sync.WaitGroup
			for _, at := range joined {
				wg.Go(func() {
					time.Sleep(at)
					conn, err := c.Connect(c.svc.addr, 80, "")
					took := time.Since(start) - at
					switch {
					case at+connectTimeout < outage:
						if err == nil || took != connectTimeout {
							t.Errorf("connection from %v on: %v after %v, want an error after %v", at, err, took, connectTimeout)
						}
					case err != nil:
						t.Errorf("connection from %v on failed after %v: %v", at, took, err)
					default:
						_ = conn.Close()
						if late := at + took - outage; late > beginTimeout+5*time.Second {
							t.Errorf("connection from %v on was made %v after the outage", at, late)
						}
					}
				})
			}
			wg.Wait()
		})
	}

	testClient(t, 3, func(c *clientTest) {
		c.network.hsdir = func(int) string { time.Sleep(5 * time.Second); return "" }
		var wg sync.WaitGroup
		for i := range 3 {
			wg.Go(func() {
				time.Sleep(time.Duration(i) * time.Second)
				if _, err := c.Connect(c.svc.addr, 80, ""); err == nil {
					t.Error("connected without a descriptor")
				}
			})
		}
		wg.Wait()
		c.checkNetwork(0, 6) // One attempt
	})
}
