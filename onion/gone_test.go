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
)

// leave has a caller wait for a connection for the given time only.
func (c *clientTest) leave(isolation string, after time.Duration) {
	c.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(after, cancel)
	start := time.Now()
	if _, err := c.ConnectContext(ctx, c.svc.addr, 80, isolation); !errors.Is(err, context.Canceled) {
		c.Errorf("error %v for a caller that has gone", err)
	}
	if took := time.Since(start); took != after {
		c.Errorf("returned after %v, want %v", took, after)
	}
}

func (c *clientTest) known() int {
	synctest.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.services)
}

// TestClientCallerGone checks that an attempt ends when nobody waits for it any more, and
// how much it still does. The first circuits are there after 3 seconds, and each HSDir
// takes one more.
func TestClientCallerGone(t *testing.T) {
	for _, tt := range []struct {
		after    time.Duration
		hsdirs   int
		circuits int
	}{
		{0, 0, 0},
		{time.Second / 2, 0, connectBuilds},
		{threeHops + lastHop/2, 2, connectBuilds}, // One HSDir more in the grace period
	} {
		t.Run(tt.after.String(), func(t *testing.T) {
			testClient(t, 3, func(c *clientTest) {
				c.builder = &slowNet{simNet: c.network}
				c.network.hsdir = func(int) string { return "" }
				if tt.after > 0 {
					c.leave("", tt.after)
				} else {
					gone, cancel := context.WithCancel(context.Background())
					cancel()
					if _, err := c.ConnectContext(gone, c.svc.addr, 80, ""); !errors.Is(err, context.Canceled) {
						t.Errorf("error %v for a caller that is gone already", err)
					}
				}
				time.Sleep(attemptGrace)
				if n := c.known(); n != 0 {
					t.Error("the client remembers a service that it did not reach")
				}
				if n := c.circuits(); n != tt.circuits {
					t.Errorf("built %d circuits, want %d", n, tt.circuits)
				}
				c.checkNetwork(0, tt.hsdirs)
				c.checkOpen(0)
			})
		})
	}
}

// TestClientCallerBack checks that an attempt goes on for those who still wait for it, and
// for one who comes back soon.
func TestClientCallerBack(t *testing.T) {
	const visit = threeHops + 2*lastHop
	testClient(t, 3, func(c *clientTest) {
		c.builder = &slowNet{simNet: c.network}
		start := time.Now()
		c.leave("", 500*time.Millisecond)
		time.Sleep(attemptGrace / 2)
		c.leave("", 500*time.Millisecond) // The time begins again after this
		time.Sleep(attemptGrace - time.Millisecond)

		var wg sync.WaitGroup
		wg.Go(func() { c.leave("", 100*time.Millisecond) })
		conn := c.connect("")
		if took := time.Since(start); took != visit {
			t.Errorf("connected %v after the first attempt began, want %v", took, visit)
		}
		wg.Wait()
		c.checkNetwork(1, 1)
		if n := c.circuits(); n != connectBuilds {
			t.Errorf("it took %d circuits, want %d", n, connectBuilds)
		}
		c.checkWorks(conn, "hello")
		_ = conn.Close()
	})
}

// TestClientCallerBackLate checks that what an attempt found out is not lost when it ends.
// An application with little patience would otherwise never reach a slow service.
func TestClientCallerBackLate(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		c.builder = &slowNet{simNet: c.network}
		c.leave("", threeHops+lastHop+lastHop/2-attemptGrace) // Now it has the descriptor
		time.Sleep(time.Minute)
		c.checkNetwork(0, 1)
		c.checkOpen(0)
		c.checkVisit(threeHops+lastHop, 2)
		c.checkNetwork(1, 1)
	})
}

// tries returns at which try an application connects that gives up after the given time and
// tries again 10 seconds later. It returns 0 if that never works.
func (c *clientTest) tries(patience time.Duration) int {
	c.Helper()
	for try := 1; try <= 10; try++ {
		ctx, cancel := context.WithTimeout(context.Background(), patience)
		conn, err := c.ConnectContext(ctx, c.svc.addr, 80, "")
		cancel()
		if err == nil {
			c.checkWorks(conn, "hello")
			_ = conn.Close()
			return try
		}
		time.Sleep(10 * time.Second)
	}
	return 0
}

// TestClientOldIntroductionPoints checks that an application with little patience does not
// begin with the same descriptor each time if the service has left its introduction points.
func TestClientOldIntroductionPoints(t *testing.T) {
	const silent = time.Minute
	for _, tt := range []struct {
		name     string
		visited  bool          // The descriptor is from an earlier visit, not from an attempt given up
		fails    time.Duration // How long a circuit to an old introduction point takes to fail
		accepts  bool          // It works, but the service does not get the introduction
		patience time.Duration
		intros   int // How many introductions there are in all
	}{
		{"before the first one fails", true, silent, false, 6 * time.Second, 2},
		{"after one", true, silent, false, 20 * time.Second, 2},
		{"after two", true, silent, false, 30 * time.Second, 2},
		{"just before the last one fails", true, silent, false, 40 * time.Second, 2},
		{"while the descriptor is fetched again", true, 0, false, 12 * time.Second, 2},
		{"after one accepts", true, 0, true, 20 * time.Second, 3},
		{"fetched just now, before the first one fails", false, silent, false, 6 * time.Second, 1},
		{"fetched just now, after one", false, silent, false, 20 * time.Second, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testClient(t, 3, func(c *clientTest) {
				c.builder = &slowNet{simNet: c.network}
				if tt.visited {
					_ = c.connect("").Close()
					c.network.destroyCircuits()
					synctest.Wait()
				}
				old := c.svc.intros
				c.network.build = func(addr string) error {
					if tt.accepts || !slices.ContainsFunc(old, func(in simIntro) bool { return in.ip == addr }) {
						return nil
					}
					time.Sleep(tt.fails)
					return errors.New("the introduction point is gone")
				}
				c.network.introduce = func(n int) simDelivery {
					if tt.accepts && n == 2 { // The first was the earlier visit
						return simLost
					}
					return simDelivered
				}
				if !tt.visited {
					c.leave("", tt.patience)
					time.Sleep(10 * time.Second)
					synctest.Wait()
				}

				c.svc.intros = []simIntro{newSimIntro(t, "203.0.113.1")}
				c.svc.revision++
				descriptor := c.svc.descriptor(t)
				c.network.hsdir = func(int) string { return descriptor }
				c.svc.intros = append(c.svc.intros, old...)
				if n := c.tries(tt.patience); n != 2 {
					t.Errorf("connected at try %d, want 2", n)
				}
				c.checkNetwork(tt.intros, 2)
			})
		})
	}
}

// TestClientImpatientCaller checks that an application that always gives up too early still
// gets to a slow service, and does not cost the client the descriptor.
func TestClientImpatientCaller(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		c.builder = &slowNet{simNet: c.network}
		// Enough for the descriptor or, if that is known, for the service, but not for both.
		const patience = threeHops + lastHop + lastHop/2 - attemptGrace
		for _, want := range []int{3, 2, 2, 2} {
			if n := c.tries(patience); n != want {
				t.Errorf("connected at try %d, want %d", n, want)
			}
			c.network.destroyCircuits()
			synctest.Wait()
		}
		c.checkNetwork(4, 1)
	})
}

// TestClientCallerGoneFromStream checks that a caller who leaves while the service opens
// its stream does not take the circuit from others, and that the context has no influence
// on a stream that is open.
func TestClientCallerGoneFromStream(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		c.network.begin = func(n int) uint8 {
			if n == 2 {
				return 0 // No answer
			}
			return circuit.RelayConnected
		}
		ctx, cancel := context.WithCancel(context.Background())
		conn, err := c.ConnectContext(ctx, c.svc.addr, 80, "")
		if err != nil {
			t.Fatalf("ConnectContext: %v", err)
		}
		cancel()
		c.leave("", time.Second)
		c.checkWorks(conn, "hello")
		_ = conn.Close()
		_ = c.connect("").Close()
		c.checkNetwork(1, 1)
	})
}

// TestClientCallersGoneFromSilentCircuit checks that a circuit on which the service does not
// answer is also given no more streams if no caller waits long enough to be sure of that.
func TestClientCallersGoneFromSilentCircuit(t *testing.T) {
	for _, tt := range []struct {
		patience time.Duration
		try      int
	}{
		{5 * time.Second, 4},
		{beginTimeout - time.Second, 3},
	} {
		t.Run(tt.patience.String(), func(t *testing.T) {
			testClient(t, 3, func(c *clientTest) {
				c.builder = &slowNet{simNet: c.network}
				c.network.begin = func(n int) uint8 {
					c.network.mu.Lock()
					defer c.network.mu.Unlock()
					if n > 1 && len(c.network.intros) == 1 {
						return 0 // Nothing comes back on the first circuit any more
					}
					return circuit.RelayConnected
				}
				_ = c.connect("").Close()
				if n := c.tries(tt.patience); n != tt.try {
					t.Errorf("connected at try %d, want %d", n, tt.try)
				}
				c.checkNetwork(2, 1)
			})
		})
	}
}

// TestClientKeepsAnsweringCircuit checks that callers who leave before the service answers
// do not take the circuit from others if the service has answered in between.
func TestClientKeepsAnsweringCircuit(t *testing.T) {
	for name, answer := range map[string]uint8{"connected": circuit.RelayConnected, "refused": circuit.RelayEnd} {
		t.Run(name, func(t *testing.T) {
			testClient(t, 3, func(c *clientTest) {
				c.network.begin = func(n int) uint8 {
					switch n {
					case 1, 3:
						return 0 // No answer
					case 2:
						return answer
					}
					return circuit.RelayConnected
				}
				c.leave("", time.Second)
				time.Sleep(beginTimeout / 2)
				if conn, err := c.Connect(c.svc.addr, 80, ""); err == nil {
					_ = conn.Close()
				}
				time.Sleep(beginTimeout / 2)
				c.leave("", time.Second)
				_ = c.connect("").Close()
				c.checkNetwork(1, 1)
			})
		})
	}
}

// TestClientManyCallersGone checks that only so many attempts go on that nobody waits for,
// and that they do not take the place of the services that others use.
func TestClientManyCallersGone(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		const inUse = maxUnused - 10
		for i := range inUse {
			_ = c.connect(fmt.Sprint(i)).Close()
		}
		c.builder = &slowNet{simNet: c.network}
		var wg sync.WaitGroup
		for i := range 2 * maxUnused {
			wg.Go(func() { c.leave(fmt.Sprint("page ", i), 100*time.Millisecond) })
		}
		wg.Wait()
		if n := c.known(); n != inUse+maxUnused {
			t.Errorf("%d attempts go on, want %d", n-inUse, maxUnused)
		}
		time.Sleep(attemptGrace)
		if n := c.known(); n != inUse {
			t.Errorf("%d services are left, want the %d from before", n, inUse)
		}
		for i := range inUse {
			_ = c.connect(fmt.Sprint(i)).Close()
		}
		c.checkNetwork(inUse, inUse)
	})
}

// contextNet is a slowNet that implements ContextBuilder.
type contextNet struct {
	*slowNet
	hang            bool // Whether a build only ends with its context
	begun, canceled atomic.Int32
}

func (n *contextNet) BuildCircuitContext(ctx context.Context, begun *BuiltCircuit, target *descriptor.RelayInfo) (*BuiltCircuit, error) {
	n.begun.Add(1)
	if n.hang {
		<-ctx.Done()
		n.canceled.Add(1)
		return nil, ctx.Err()
	}
	if begun != nil {
		return n.ExtendCircuit(begun, target)
	}
	return n.BuildCircuit(target)
}

// TestClientContextBuilder checks that a CircuitBuilder which can be told that a circuit
// is no longer needed is told so.
func TestClientContextBuilder(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		net := &contextNet{slowNet: &slowNet{simNet: c.network}}
		c.builder = net
		c.checkVisit(threeHops+2*lastHop, connectBuilds)
		if n := net.begun.Load(); n != connectBuilds+2 { // Two are extended
			t.Errorf("BuildCircuitContext was called %d times, want %d", n, connectBuilds+2)
		}

		net.hang = true
		net.begun.Store(0)
		c.leave("other", time.Second)
		time.Sleep(attemptGrace - time.Millisecond)
		if n := net.canceled.Load(); n != 0 {
			t.Errorf("%d builds were ended before the time", n)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if begun, canceled := net.begun.Load(), net.canceled.Load(); begun != connectBuilds || canceled != begun {
			t.Errorf("%d builds were begun and %d ended, want %d", begun, canceled, connectBuilds)
		}
	})
}

// TestClientCallerGoneAtClose checks that the caller's context does not hide that the
// client is closed.
func TestClientCallerGoneAtClose(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		c.builder = &slowNet{simNet: c.network}
		c.leave("", time.Second)
		conns := make(chan error, 1)
		go func() {
			conn, err := c.ConnectContext(context.Background(), c.svc.addr, 80, "other")
			if err == nil {
				_ = conn.Close()
			}
			conns <- err
		}()
		time.Sleep(time.Second / 2)
		start := time.Now()
		c.Close()
		if err := <-conns; !errors.Is(err, errClientClosed) || time.Since(start) != 0 {
			t.Errorf("error %v %v after Close", err, time.Since(start))
		}
		time.Sleep(time.Minute)
		c.checkOpen(0) // Nothing goes on for the first one either
	})
}
