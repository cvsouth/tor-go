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
						time.Sleep(time.Minute) // The limit on builds is not to matter here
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
					// A wait of up to a second, and 4 for the limit on builds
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
		c.svc.enterPeriod(t, TimePeriodFromConsensus(&next))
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

// TestClientLostRendezvousHoldUpNobody checks that connections which wait for their
// services do not keep others from being made, however many they are.
func TestClientLostRendezvousHoldUpNobody(t *testing.T) {
	testClient(t, 6, func(c *clientTest) {
		c.builds.interval = 0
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

// queueTest has connections build circuits, and notes when each build begins.
type queueTest struct {
	*testing.T
	build func(n int) error // Builds the nth circuit, from 1. If nil, each takes a second.
	queue buildQueue
	wg    sync.WaitGroup
	mu    sync.Mutex
	begun []time.Duration // since start
	start time.Time
}

func testQueue(t *testing.T, f func(q *queueTest)) {
	synctest.Test(t, func(t *testing.T) {
		q := &queueTest{T: t, queue: buildQueue{interval: buildInterval}, start: time.Now()}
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

// TestBuildLimit checks that a guard would never refuse the circuits for a page with
// many onion services, and that one with a few does not have to wait.
func TestBuildLimit(t *testing.T) {
	const guardBurst, guardRate = 60, 2 // DoSCircuitCreationBurst, DoSCircuitCreationRate
	for _, tokens := range []int{1, 100} {
		t.Run(fmt.Sprintf("%d isolation tokens", tokens), func(t *testing.T) {
			testQueue(t, func(q *queueTest) {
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
		for range (buildBurst - buildReserve) / connectBuilds {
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
	testQueue(t, func(q *queueTest) {
		for range 100 {
			q.connect("page", 13, func(time.Duration) {})
		}
		for _, at := range []time.Duration{0, 20 * time.Second, 50 * time.Second} {
			time.Sleep(at - time.Since(q.start))
			q.connect("other", connectBuilds, func(took time.Duration) {
				if took > connectBuilds*time.Second {
					t.Errorf("another application had to wait: %v", took)
				}
			})
		}
	})
	// Of the same application, a connection goes before those that had their share.
	testQueue(t, func(q *queueTest) {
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
		var order []int
		for i := range 100 {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second/4)
			q.wg.Go(func() {
				defer cancel()
				b := &timedBuilder{ctx: ctx, builder: q, queue: &q.queue, isolation: fmt.Sprint(i % 7)}
				if _, err := b.BuildCircuit(&descriptor.RelayInfo{}); errors.Is(err, errBuildLimit) {
					q.mu.Lock()
					order = append(order, i)
					q.mu.Unlock()
				}
			})
		}
		q.wg.Wait()
		if len(order) != 100-buildBurst || len(slices.Compact(slices.Sorted(slices.Values(order)))) != len(order) {
			t.Errorf("%d connections gave up while they waited, want %d", len(order), 100-buildBurst)
		}
		q.queue.mu.Lock()
		defer q.queue.mu.Unlock()
		if len(q.queue.waiting) != 0 || q.queue.probing {
			t.Errorf("%d tokens are still waiting", len(q.queue.waiting))
		}
	})
}
