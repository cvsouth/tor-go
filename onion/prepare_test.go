package onion

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/descriptor"
)

// How long a slowNet takes for each part of a circuit.
const (
	threeHops = 3 * time.Second
	lastHop   = time.Second
)

// slowNet is a simNet in which circuits take time.
type slowNet struct {
	*simNet
	rendezvous time.Duration // More time for each circuit that is built without a target
	path       [][20]byte    // Of these circuits
}

func (n *slowNet) BuildCircuit(target *descriptor.RelayInfo) (*BuiltCircuit, error) {
	if time.Sleep(threeHops); target != nil {
		time.Sleep(lastHop)
	} else {
		time.Sleep(n.rendezvous)
	}
	built, err := n.simNet.BuildCircuit(target)
	if err == nil && target == nil {
		built.Path = n.path
	}
	return built, err
}

func (n *slowNet) ExtendCircuit(built *BuiltCircuit, target *descriptor.RelayInfo) (*BuiltCircuit, error) {
	if slices.Contains(built.Path, target.NodeID) {
		n.t.Error("a circuit was extended to a relay that is on it")
	}
	time.Sleep(lastHop)
	return n.simNet.ExtendCircuit(built, target)
}

// checkVisit connects to the service and checks how long that takes, and how many
// circuits.
func (c *clientTest) checkVisit(want time.Duration, circuits int) {
	c.Helper()
	before := c.circuits()
	start := time.Now()
	conn := c.connect("")
	if took := time.Since(start); took != want {
		c.Errorf("connected after %v, want %v", took, want)
	}
	if n := c.circuits() - before; n != circuits {
		c.Errorf("it took %d circuits, want %d", n, circuits)
	}
	c.checkWorks(conn, "hello")
	c.checkOpen(1)
	_ = conn.Close()
}

// circuits returns how many circuits were built, once those that are being built are done.
func (c *clientTest) circuits() int {
	time.Sleep(time.Minute)
	c.network.mu.Lock()
	defer c.network.mu.Unlock()
	return len(c.network.built)
}

// TestClientBuildsCircuitsTogether checks what a connection waits for: once for the
// part of all circuits that does not depend on their targets, for the descriptor, and
// for the longer of what the introduction and the rendezvous still need.
func TestClientBuildsCircuitsTogether(t *testing.T) {
	tests := map[string]struct {
		extender      bool // whether the CircuitBuilder can extend circuits later
		rendezvous    time.Duration
		first, second time.Duration
	}{
		"prepared":        {true, 0, threeHops + 2*lastHop, threeHops + lastHop},
		"not prepared":    {false, 0, 2 * (threeHops + lastHop), threeHops + lastHop},
		"rendezvous last": {false, 5 * lastHop, threeHops + lastHop + threeHops + 5*lastHop, threeHops + 5*lastHop},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			testClient(t, 3, func(c *clientTest) {
				net := &slowNet{simNet: c.network, rendezvous: tt.rendezvous}
				c.builder = net
				if !tt.extender {
					c.builder = struct{ CircuitBuilder }{net}
				}
				c.checkVisit(tt.first, 3)
				c.network.destroyCircuits()
				c.checkVisit(tt.second, 2) // The descriptor is known
			})
		})
	}
}

// TestClientCircuitsOfFailedVisit checks that preparing circuits costs no more of them if
// a service cannot be reached, and that none is left.
func TestClientCircuitsOfFailedVisit(t *testing.T) {
	down := func(addr string) error {
		if strings.HasPrefix(addr, "192.0.2.") {
			return errors.New("the introduction point is down")
		}
		return nil
	}
	tests := map[string]struct {
		breakNetwork func(n *simNet)
		circuits     int
	}{
		"no descriptor":            {func(n *simNet) { n.hsdir = func(int) string { return "" } }, 6}, // One for each HSDir
		"introduction points down": {func(n *simNet) { n.build = down }, 2 + maxIntroAttempts},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			testClient(t, 20, func(c *clientTest) {
				c.builder = &slowNet{simNet: c.network}
				tt.breakNetwork(c.network)
				if _, err := c.Connect(c.svc.addr, 80, ""); err == nil {
					t.Fatal("connected")
				}
				if n := c.circuits(); n != tt.circuits {
					t.Errorf("it took %d circuits, want %d", n, tt.circuits)
				}
				c.checkOpen(0)
				if n := c.known(); n != 0 {
					t.Error("the client remembers a service that it did not reach")
				}
			})
		})
	}
}

// TestClientLeavesPrepared checks that circuits which are prepared and not needed do not
// hold up a connection that fails, and are closed.
func TestClientLeavesPrepared(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		c.consensus.Relays = c.consensus.Relays[:connectBuilds-1] // Each HSDir takes one
		var begun atomic.Int32
		c.network.build = func(addr string) error {
			if addr == "" && begun.Add(1) == connectBuilds {
				time.Sleep(time.Minute)
			}
			return nil
		}
		c.network.hsdir = func(int) string { return "" }
		start := time.Now()
		if _, err := c.Connect(c.svc.addr, 80, ""); err == nil {
			t.Fatal("connected without a descriptor")
		}
		if took := time.Since(start); took != 0 {
			t.Errorf("failed only after %v", took)
		}
		time.Sleep(time.Minute)
		c.checkOpen(0)
	})
}

// TestClientRendezvousFails checks that the circuit to the introduction point is kept
// for the next rendezvous.
func TestClientRendezvousFails(t *testing.T) {
	testClient(t, 1, func(c *clientTest) {
		c.builder = &slowNet{simNet: c.network}
		c.network.establish = func(n int) bool { return n > 2 }
		c.checkVisit(threeHops+2*lastHop+2*threeHops, 5)
		c.checkNetwork(1, 1)

		c.network.establish = func(int) bool { return false }
		before := c.circuits()
		if _, err := c.Connect(c.svc.addr, 80, "other"); err == nil {
			t.Error("connected without a rendezvous")
		}
		if n := c.circuits() - before; n != 2+maxIntroAttempts {
			t.Errorf("it took %d circuits, want %d", n, 2+maxIntroAttempts)
		}
	})
}

// TestClientTargetOnPreparedPath checks that a circuit is not extended to a relay that is
// on it already.
func TestClientTargetOnPreparedPath(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		net := &slowNet{simNet: c.network, path: [][20]byte{{7: 7}}}
		for _, r := range c.consensus.Relays {
			net.path = append(net.path, r.Identity)
		}
		c.builder = net
		c.checkVisit(threeHops+threeHops+lastHop+lastHop, 4)
	})
}

// TestClientOutageAfterPreparing checks that a connection whose prepared circuits are
// lost waits for the network, and does not blame the HSDir.
func TestClientOutageAfterPreparing(t *testing.T) {
	const outage = 20 * time.Second
	testClient(t, 3, func(c *clientTest) {
		start := time.Now()
		c.network.build = func(addr string) error {
			if since := time.Since(start); since > 0 && since < outage {
				return fmt.Errorf("%w: no network", ErrNoEntry)
			}
			if time.Since(start) == 0 {
				time.Sleep(time.Second)
			}
			return nil
		}
		_ = c.connect("").Close()
		if took := time.Since(start); took > outage+entryRetry {
			t.Errorf("connected after %v, want at most %v", took, outage+entryRetry)
		}
		hsdirs := make(map[string]bool)
		for _, addr := range c.network.built {
			if strings.HasPrefix(addr, "10.1.") {
				hsdirs[addr] = true
			}
		}
		if len(hsdirs) != 1 {
			t.Errorf("turned to %d HSDirs, want 1", len(hsdirs))
		}
	})
}

// full returns until when the guard counts the circuits so far.
func (q *queueTest) full() time.Time {
	q.queue.mu.Lock()
	defer q.queue.mu.Unlock()
	return q.queue.full
}

// TestBuildQueueBegunCircuits checks that a circuit which the guard has created already
// waits neither for the limits of the guard nor for the turns of others, but counts as
// one that is being built.
func TestBuildQueueBegunCircuits(t *testing.T) {
	testQueue(t, func(q *queueTest) {
		q.limited.Store(true)
		var last string // This one's first build still waits for its turn later
		for i := range 100 {
			last = fmt.Sprint(i)
			q.connect(last, connectBuilds, func(time.Duration) {})
		}
		// By now there is one build per buildInterval, for many others. This is between two.
		time.Sleep(20*time.Second + buildInterval/2)
		full := q.full()
		var begun, most atomic.Int32
		for range 100 {
			q.wg.Go(func() {
				b := newTimedBuilder(context.Background(), q, &q.queue, last)
				turn, err := q.queue.wait(b, true)
				if err != nil {
					t.Errorf("wait: %v", err)
					return
				}
				most.Store(max(most.Load(), begun.Add(1)))
				time.Sleep(time.Second)
				begun.Add(-1)
				q.queue.done(turn, nil)
			})
		}
		synctest.Wait()
		if n := begun.Load(); n != maxTokenBuilds {
			t.Errorf("%d can go on without a wait, want %d", n, maxTokenBuilds)
		}
		if !q.full().Equal(full) {
			t.Error("counted as circuits that the guard has to create")
		}
		q.wg.Wait()
		if n := most.Load(); n != maxTokenBuilds {
			t.Errorf("%d at the same time, want %d", n, maxTokenBuilds)
		}
	})
}
