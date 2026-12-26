package circpool

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

// works is a script for a scriptedBuilder that needs a second for each circuit.
func works(int) (time.Duration, error) { return time.Second, nil }

// builds returns how many builds have started.
func (b *scriptedBuilder) builds() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.started)
}

// healthy returns how many circuits a request could get at once.
func healthy(p *Pool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, entry := range p.ready {
		if entry.isHealthy(p.config.MaxAge) {
			n++
		}
	}
	return n
}

func TestReadyCircuitsAreReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPool(&scriptedBuilder{script: works}, PoolConfig{Size: 3})
		defer p.Close()
		time.Sleep(5 * time.Minute)
		if n := healthy(p); n != 3 {
			t.Fatalf("%d circuits are ready, want 3", n)
		}

		p.mu.Lock()
		for _, entry := range p.ready {
			_ = entry.circ.Destroy() // as when the link breaks
		}
		p.mu.Unlock()
		time.Sleep(sweepInterval + 2*time.Second)
		if n := healthy(p); n != 3 {
			t.Errorf("%d circuits are ready after they had died, want 3", n)
		}
	})
}

// TestReadyCircuitsAreKept checks that a client that nobody uses does not build new circuits
// again and again, and closes those that it has in the end, but not all at the same time.
func TestReadyCircuitsAreKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &scriptedBuilder{script: works}
		p := NewPool(builder, PoolConfig{Size: 16})
		defer p.Close()
		time.Sleep(readyTime)
		if n := healthy(p); n != 16 {
			t.Errorf("%d circuits are ready after half an hour, want 16", n)
		}
		time.Sleep(p.readyFor - readyTime)
		closed := make(map[int]bool)
		for range 2 * readyTime / 20 / sweepInterval {
			closed[p.ReadyCount()] = true
			time.Sleep(sweepInterval)
		}
		if len(closed) < 4 {
			t.Errorf("the circuits were closed in %d steps", len(closed)-1)
		}
		time.Sleep(24 * time.Hour)
		if n := p.ReadyCount(); n > 0 {
			t.Errorf("%d circuits are still open", n)
		}
		if n := builder.builds(); n != 16 {
			t.Errorf("%d builds without any use, want 16", n)
		}
	})
}

// TestReadyCircuitServesForItsWholeTime checks that a circuit which was ready for long is used
// for as long as others.
func TestReadyCircuitServesForItsWholeTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPool(&scriptedBuilder{script: works}, PoolConfig{Size: 1})
		defer p.Close()
		time.Sleep(readyTime)
		first, err := p.Get()
		if err != nil {
			t.Fatal(err)
		}
		for _, used := range []bool{true, false} {
			p.Return(first)
			time.Sleep(p.config.MaxAge - time.Second)
			circ, err := p.Get()
			if err != nil {
				t.Fatal(err)
			}
			if (circ == first) != used {
				t.Errorf("got the same circuit: %v, want %v", circ == first, used)
			}
		}
	})
}

func TestUnusedPoolStopsBuilding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &scriptedBuilder{script: works}
		p := NewPool(builder, PoolConfig{Size: 3})
		defer p.Close()
		for range 2 {
			time.Sleep(2*readyTime + p.config.MaxAge + sweepInterval)
			if n := p.ReadyCount(); n != 0 {
				t.Errorf("%d circuits are open although nobody uses the client", n)
			}
			n := builder.builds()
			time.Sleep(24 * time.Hour)
			if more := builder.builds() - n; more > 0 {
				t.Errorf("%d builds in a day in which nobody used the client", more)
			}

			// Using it again wakes it up.
			circ, err := p.Get()
			if err != nil {
				t.Fatal(err)
			}
			p.discard(circ)
			time.Sleep(5 * time.Second)
			if n := healthy(p); n != 3 {
				t.Errorf("%d circuits are ready after the next use, want 3", n)
			}
		}
	})
}

// TestStreamsOnUsedCircuitsKeepPoolReady checks that a request counts as use of the
// pool even if there is a circuit for it already.
func TestStreamsOnUsedCircuitsKeepPoolReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &scriptedBuilder{script: works}
		p := NewPool(builder, PoolConfig{Size: 3})
		defer p.Close()
		a := NewAssigner(p)
		p.mu.Lock()
		p.config.MaxAge = 24 * time.Hour // so that the host keeps its circuit
		p.mu.Unlock()
		first := assign(t, a, Request{Host: "a.com"})
		for range 12 {
			time.Sleep(readyTime / 2)
			if assign(t, a, Request{Host: "a.com"}) != first {
				t.Fatal("the host has got another circuit")
			}
		}

		p.mu.Lock()
		for _, entry := range p.ready {
			_ = entry.circ.Destroy()
		}
		p.mu.Unlock()
		time.Sleep(sweepInterval + 2*time.Second)
		if n := healthy(p); n != 2 {
			t.Errorf("%d circuits are ready, want 2", n)
		}
	})
}

// TestSpareCircuit checks that a stream with new credentials need not wait for a
// circuit when other streams have the pool's own in use, and that only such streams
// take the spare one.
func TestSpareCircuit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &scriptedBuilder{script: works}
		p := NewPool(builder, PoolConfig{Size: 3})
		defer p.Close()
		a := NewAssigner(p)
		time.Sleep(5 * time.Second)
		shared := make(map[*circuit.Circuit]bool)
		for _, host := range []string{"a.com", "b.com", "c.com"} {
			shared[assign(t, a, Request{Host: host})] = true
		}
		time.Sleep(5 * time.Second)

		atOnce := func(req Request) *circuit.Circuit {
			start := time.Now()
			circ := assign(t, a, req)
			if d := time.Since(start); d > 0 {
				t.Errorf("%+v had to wait %v", req, d)
			}
			return circ
		}
		for _, host := range []string{"d.com", "e.com"} {
			if !shared[atOnce(Request{Host: host})] {
				t.Errorf("%s has got a circuit of its own", host)
			}
		}
		if n := builder.builds(); n != 4 {
			t.Errorf("%d builds, want 3 and a spare one", n)
		}
		for _, login := range []string{"x", "y"} {
			if shared[atOnce(Request{Host: "a.com", Isolation: login})] {
				t.Errorf("login %s is on a circuit of others", login)
			}
			time.Sleep(5 * time.Second)
			if n := healthy(p); n != 1 {
				t.Errorf("%d circuits are ready after login %s, want 1", n, login)
			}
		}

		// It is not kept for ever.
		time.Sleep(2*readyTime + p.config.MaxAge + sweepInterval)
		n := builder.builds()
		time.Sleep(24 * time.Hour)
		if more := builder.builds() - n; more > 0 || p.ReadyCount() > 0 {
			t.Errorf("%d builds in a day in which nobody used the client, and %d circuits are open", more, p.ReadyCount())
		}
	})
}

// TestFewBuildsWithoutNetwork checks that a client that is offline does not try to
// build circuits all the time, and still works soon after the network is back.
func TestFewBuildsWithoutNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var online atomic.Bool
		builder := &scriptedBuilder{script: func(int) (time.Duration, error) {
			if !online.Load() {
				return 0, errors.New("network is unreachable")
			}
			return time.Second, nil
		}}
		p := NewPool(builder, PoolConfig{Size: 3, GetTimeout: 30 * time.Second})
		defer p.Close()

		time.Sleep(readyTime)
		if n := builder.builds(); n > 45 {
			t.Errorf("%d builds in half an hour without a network", n)
		}

		// A request makes it try more often.
		n := builder.builds()
		if _, err := p.Get(); err == nil {
			t.Fatal("got a circuit without a network")
		}
		if n = builder.builds() - n; n < 5 || n > 10 {
			t.Errorf("%d builds in the 30 s that a request waited, want 5 to 10", n)
		}

		time.Sleep(10 * time.Minute)
		online.Store(true)
		start := time.Now()
		if _, err := p.Get(); err != nil {
			t.Error(err)
		}
		if d := time.Since(start); d > maxRetryWait+2*time.Second {
			t.Errorf("the first request with a network took %v", d)
		}
	})
}

// uselessBuilder builds circuits that end as soon as they are there, or whose exits allow
// only one of the two web ports.
type uselessBuilder struct {
	exitBuilder
	ends bool
}

func (b *uselessBuilder) BuildExit(port uint16) (*circuit.Circuit, io.Closer, func(uint16) bool, error) {
	time.Sleep(time.Second)
	circ, link, _, err := b.exitBuilder.BuildExit(port)
	if err == nil && b.ends {
		_ = circ.Destroy()
	}
	return circ, link, func(p uint16) bool { return b.ends || p == 443 }, err
}

// TestUselessCircuitsAreFailedBuilds checks that the pool does not build one circuit after the
// other if they are of no use, and says why there is none.
func TestUselessCircuitsAreFailedBuilds(t *testing.T) {
	for name, ends := range map[string]bool{"end at once": true, "exits do not allow port 80": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				builder := &uselessBuilder{ends: ends}
				p := NewPool(builder, PoolConfig{Size: 3, GetTimeout: 30 * time.Second})
				defer p.Close()
				time.Sleep(readyTime)
				if n := builder.builtCount(); n > 45 {
					t.Errorf("%d builds in half an hour", n)
				}
				if n := p.ReadyCount(); n != 0 {
					t.Errorf("%d circuits count as ready", n)
				}
				n := builder.builtCount()
				if _, err := p.Get(); err == nil || !strings.Contains(err.Error(), "takes no streams") {
					t.Errorf("the error does not say why there is no circuit: %v", err)
				}
				if n = builder.builtCount() - n; n < 4 || n > 10 {
					t.Errorf("%d builds in the 30 s that a request waited, want 4 to 10", n)
				}
			})
		})
	}
}

// TestPortsAreForgotten checks that the pool does not remember for ever for which ports there
// was no circuit. A web page can ask for all of them.
func TestPortsAreForgotten(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &exitBuilder{}
		a := testAssigner(t, builder, PoolConfig{Size: 1, GetTimeout: 2 * time.Second})
		time.Sleep(time.Second)
		builder.down.Store(true)
		for i := range uint16(20) {
			if _, err := a.Assign(Request{Host: "a.com", Port: 1000 + i}); err == nil {
				t.Fatal("got a circuit")
			}
		}
		known := func() int {
			a.pool.mu.Lock()
			defer a.pool.mu.Unlock()
			return len(a.pool.demands)
		}
		if n := known(); n < 2 {
			t.Fatalf("%d ports are known", n)
		}
		time.Sleep(readyTime + sweepInterval)
		if n := known(); n != 1 {
			t.Errorf("%d ports are known after half an hour, want that for the web only", n)
		}
	})
}

// TestPoolRecoversAfterOutage checks that failures just after the network is back do not
// make the pool wait as long as during the outage.
func TestPoolRecoversAfterOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		online, successes, failures := false, 0, 0
		builder := &scriptedBuilder{script: func(int) (time.Duration, error) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case !online:
				return 0, errors.New("network is unreachable")
			case successes == 1 && failures < 2: // the other two for the pool
				failures++
				return 0, errors.New("a relay does not answer")
			}
			successes++
			return 0, nil
		}}
		p := NewPool(builder, PoolConfig{Size: 3})
		defer p.Close()

		time.Sleep(10 * time.Minute)
		mu.Lock()
		online = true
		mu.Unlock()
		for range 61 {
			time.Sleep(time.Second)
			if p.ReadyCount() > 0 {
				break
			}
		}
		time.Sleep(5 * time.Second)
		if n := p.ReadyCount(); n != 3 || failures != 2 {
			t.Errorf("%d circuits are ready after %d more failures, want 3 after 2", n, failures)
		}
	})
}

func TestWaitEndsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &scriptedBuilder{script: func(int) (time.Duration, error) { return time.Minute, nil }}
		p := NewPool(builder, PoolConfig{Size: 1})
		defer p.Close()
		a := NewAssigner(p)

		for _, req := range []Request{{Host: "a.com"}, {Host: "b.com", Isolation: "alice"}} {
			// The second call waits for the first to get the circuit.
			ctx, cancel := context.WithCancel(context.Background())
			first, second := make(chan error, 1), make(chan error, 1)
			go func() { _, err := a.AssignContext(ctx, req); first <- err }()
			synctest.Wait()
			go func() { _, err := a.Assign(req); second <- err }()
			time.Sleep(time.Second)
			cancel()
			synctest.Wait()
			select {
			case err := <-first:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("%+v: error %v, want that the context was cancelled", req, err)
				}
			default:
				t.Errorf("%+v: still waiting after its context was cancelled", req)
			}
			if err := <-second; err != nil {
				t.Errorf("%+v: the other call failed too: %v", req, err)
			}
			if _, err := a.AssignContext(ctx, req); !errors.Is(err, context.Canceled) {
				t.Errorf("%+v: got a circuit for nothing, error %v", req, err)
			}
		}
	})
}

// TestRequestOutlastsAStall checks that a request survives that the guard does not
// answer for more than a minute, as in C Tor.
func TestRequestOutlastsAStall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		builder := &scriptedBuilder{script: func(int) (time.Duration, error) {
			return max(65*time.Second-time.Since(start), time.Second), nil
		}}
		p := NewPool(builder, PoolConfig{Size: 3})
		defer p.Close()
		a := NewAssigner(p)
		done := make(chan error)
		for _, req := range []Request{{Host: "a.com"}, {Host: "a.com", Isolation: "alice"}} {
			go func() { _, err := a.Assign(req); done <- err }()
		}
		for range 2 {
			if err := <-done; err != nil {
				t.Errorf("after %v: %v", time.Since(start), err)
			}
		}
		if n := builder.builds(); n > 3+2 {
			t.Errorf("%d builds for a pool of 3 and two requests", n)
		}
	})
}

// TestHostSharesIfNewCircuitsTakeTooLong checks that a request does not wait for a
// circuit of its own for as long as it would if there were none at all.
func TestHostSharesIfNewCircuitsTakeTooLong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &scriptedBuilder{script: func(n int) (time.Duration, error) {
			if n == 1 {
				return time.Second, nil
			}
			return time.Hour, nil
		}}
		p := NewPool(builder, PoolConfig{Size: 2})
		a := NewAssigner(p)
		first := assign(t, a, Request{Host: "a.com"})
		start := time.Now()
		if assign(t, a, Request{Host: "b.com"}) != first {
			t.Error("got a circuit that cannot be ready")
		}
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("waited %v although there was a circuit", d)
		}

		// An isolated stream must not share, and the error says what is going on.
		start = time.Now()
		_, err := a.Assign(Request{Host: "b.com", Isolation: "alice"})
		if err == nil || !strings.Contains(err.Error(), "builds in progress: 2") {
			t.Errorf("error %v, want one that says that circuits are being built", err)
		}
		if d := time.Since(start); d != p.config.GetTimeout {
			t.Errorf("gave up after %v, want %v", d, p.config.GetTimeout)
		}
		p.Close()
	})
}

// TestExpiredCircuitIsNotShared is about a circuit that expires while a stream waits in
// vain for one of its own.
func TestExpiredCircuitIsNotShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &scriptedBuilder{script: func(n int) (time.Duration, error) {
			if n == 1 {
				return time.Second, nil // so that it expires between two sweeps
			}
			return time.Hour, nil
		}}
		p := NewPool(builder, PoolConfig{Size: 2})
		a := NewAssigner(p)
		first := assign(t, a, Request{Host: "a.com"})
		end := openStream(t, first)
		time.Sleep(p.config.MaxAge - shareAfter + time.Second)
		if _, err := a.Assign(Request{Host: "b.com"}); err == nil {
			t.Error("the stream was put on a circuit that has expired")
		}
		end()
		p.Close()
	})
}
