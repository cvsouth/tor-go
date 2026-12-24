package onion

import (
	"context"
	"errors"
	"fmt"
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
