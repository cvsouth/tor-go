package circpool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

// exitBuilder builds circuits whose exits allow the web ports, unless they are
// built for another port: those allow that one only.
type exitBuilder struct {
	mockBuilder
	also   []uint16                 // ports that the exits for the web allow too
	noExit []uint16                 // ports that no exit allows
	broken []uint16                 // ports for which every build fails
	silent []uint16                 // ports for which every build takes a minute to fail
	delays map[uint16]time.Duration // how long builds for a port take, if not no time

	// Guarded by mockBuilder.mu:
	ports []uint16       // what circuits were built for
	tries map[uint16]int // builds started for each port
}

func (b *exitBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	return nil, nil, errors.New("Build called instead of BuildExit")
}

func (b *exitBuilder) HasExit(port uint16) bool { return !slices.Contains(b.noExit, port) }

func (b *exitBuilder) BuildExit(port uint16) (*circuit.Circuit, io.Closer, func(uint16) bool, error) {
	b.mu.Lock()
	if b.tries == nil {
		b.tries = make(map[uint16]int)
	}
	b.tries[port]++
	b.mu.Unlock()
	if slices.Contains(b.silent, port) {
		time.Sleep(time.Minute)
		return nil, nil, nil, errors.New("no answer")
	}
	time.Sleep(b.delays[port])
	if slices.Contains(b.broken, port) || !b.HasExit(port) {
		return nil, nil, nil, errors.New("exit is down")
	}
	circ, link, err := b.mockBuilder.Build()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ports = append(b.ports, port)
	return circ, link, func(p uint16) bool {
		if port != 0 {
			return p == port
		}
		return p == 80 || p == 443 || slices.Contains(b.also, p)
	}, err
}

// builtForOthers returns how many circuits were built for ports other than the web's.
func (b *exitBuilder) builtForOthers() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(slices.DeleteFunc(slices.Clone(b.ports), func(p uint16) bool { return p == 0 }))
}

func TestStreamsGetCircuitsThatAllowTheirPort(t *testing.T) {
	builder := &exitBuilder{}
	a := testAssigner(t, builder, PoolConfig{Size: 2})

	web := assign(t, a, Request{Host: "a.com", Port: 443})
	ssh := assign(t, a, Request{Host: "a.com", Port: 22})
	if ssh == web {
		t.Fatal("SSH was put on a circuit whose exit does not allow it")
	}
	if assign(t, a, Request{Host: "a.com", Port: 443}) != web || assign(t, a, Request{Host: "a.com", Port: 22}) != ssh {
		t.Error("a host should keep its circuits")
	}
	if assign(t, a, Request{Host: "b.com", Port: 22}) != ssh {
		t.Error("another host should share the circuit that allows its port")
	}
	if n := builder.builtForOthers(); n != 1 {
		t.Errorf("built %d circuits for port 22, want 1", n)
	}

	// The SSH circuit has not taken a place from the web, and is never used for it.
	second := assign(t, a, Request{Host: "b.com", Port: 80})
	if second == web || second == ssh {
		t.Error("b.com should have the second web circuit")
	}
	for _, req := range []Request{{Host: "c.com", Port: 443}, {Host: "d.com"}} {
		if got := assign(t, a, req); got != web && got != second {
			t.Errorf("%+v should share a web circuit", req)
		}
	}
}

func TestIsolatedStreamsGetCircuitsThatAllowTheirPort(t *testing.T) {
	a := testAssigner(t, &exitBuilder{}, PoolConfig{Size: 1})
	shared := assign(t, a, Request{Host: "a.com", Port: 22})

	owner := map[*circuit.Circuit]string{shared: "nobody"}
	for _, app := range []string{"alice", "bob"} {
		web := assign(t, a, Request{Host: "a.com", Port: 443, Isolation: app})
		ssh := assign(t, a, Request{Host: "a.com", Port: 22, Isolation: app})
		if web == ssh {
			t.Errorf("%s: SSH was put on a circuit whose exit does not allow it", app)
		}
		if assign(t, a, Request{Host: "b.com", Port: 80, Isolation: app}) != web || assign(t, a, Request{Host: "b.com", Port: 22, Isolation: app}) != ssh {
			t.Errorf("%s: a session should keep its circuits", app)
		}
		for _, circ := range []*circuit.Circuit{web, ssh} {
			if other, taken := owner[circ]; taken {
				t.Errorf("%s was given a circuit of %s", app, other)
			}
			owner[circ] = app
		}
	}
}

func TestReadyCircuitIsUsedIfItAllowsThePort(t *testing.T) {
	builder := &exitBuilder{also: []uint16{22}}
	a := testAssigner(t, builder, PoolConfig{Size: 2})
	waitFor(t, "ready circuits", func() bool { return a.pool.ReadyCount() == 2 })

	shared := assign(t, a, Request{Host: "a.com", Port: 22})
	if assign(t, a, Request{Host: "a.com", Port: 443}) != shared {
		t.Error("one circuit allows both ports, so a.com should have one")
	}
	assign(t, a, Request{Host: "a.com", Port: 22, Isolation: "alice"})
	if n := builder.builtForOthers(); n != 0 {
		t.Errorf("built %d circuits for a port that those at hand allow", n)
	}
}

func TestPortWithoutExitFailsAtOnce(t *testing.T) {
	builder := &exitBuilder{noExit: []uint16{25}}
	a := testAssigner(t, builder, PoolConfig{Size: 1, GetTimeout: time.Minute})
	waitFor(t, "a ready circuit", func() bool { return a.pool.ReadyCount() == 1 })

	start := time.Now()
	for _, req := range []Request{{Host: "a.com", Port: 25}, {Host: "a.com", Port: 25, Isolation: "alice"}} {
		if _, err := a.Assign(req); !errors.Is(err, ErrNoExit) {
			t.Errorf("%+v: got error %v, want ErrNoExit", req, err)
		}
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
	if n := builder.builtCount(); n != 1 {
		t.Errorf("built %d circuits, want only the one kept ready", n)
	}
	assign(t, a, Request{Host: "abc.onion", Port: 25}) // has no exit, so nothing to allow
}

// TestManyPortsDoNotBuildCircuitsWithoutLimit checks that an application which tries one
// port after the other gets only so many circuits for that, and that a request for
// another port then waits for its turn.
func TestManyPortsDoNotBuildCircuitsWithoutLimit(t *testing.T) {
	for _, isolation := range []string{"", "alice"} {
		synctest.Test(t, func(t *testing.T) {
			builder := &exitBuilder{}
			p := NewPool(builder, PoolConfig{Size: 2})
			defer p.Close()
			a := NewAssigner(p)
			limit := addBurst
			if isolation != "" {
				limit += freeCircuits
			}
			var errs []error
			for port := range uint16(5 * addBurst) {
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				defer cancel()
				_, err := a.AssignContext(ctx, Request{Host: "a.com", Port: 1000 + port, Isolation: isolation})
				if err != nil {
					errs = append(errs, err)
				}
			}
			if n := builder.builtForOthers(); n != limit || len(errs) != 5*addBurst-limit {
				t.Errorf("isolation %q: built %d circuits for other ports with %d errors, want %d", isolation, n, len(errs), limit)
			}
			for _, err := range errs {
				if !errors.Is(err, errNewPorts) {
					t.Errorf("isolation %q: error %v does not say why there is no circuit", isolation, err)
				}
			}
			start := time.Now()
			for _, host := range []string{"a.com", "b.com", "c.com", "d.com"} {
				assign(t, a, Request{Host: host, Port: 443})
			}
			if d := time.Since(start); d > time.Second {
				t.Errorf("isolation %q: the web had to wait %v", isolation, d)
			}
			assign(t, a, Request{Host: "a.com", Port: 22, Isolation: isolation})
			if d := time.Since(start); d > addInterval+limitRetry {
				t.Errorf("isolation %q: another port had to wait %v", isolation, d)
			}
		})
	}
}

// TestDestinationsWithoutEndLeavePortsAlone is about an application that keeps asking for
// names which no exit finds, or for a host which each of them refuses. That uses up the
// circuits that are added to try other exits, but not those that others need for their
// port.
func TestDestinationsWithoutEndLeavePortsAlone(t *testing.T) {
	for _, isolation := range []string{"", "browser"} {
		for _, refused := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				p := NewPool(&exitBuilder{}, PoolConfig{Size: 1})
				defer p.Close()
				a := NewAssigner(p)
				start := time.Now()
				for i := range 10 * addBurst {
					req := Request{Host: "refused.com", Port: 25, Isolation: isolation}
					if !refused {
						req.Host = fmt.Sprintf("missing%d.com", i)
					}
					for range 3 {
						circ, err := a.Assign(req)
						if err != nil {
							break
						}
						if refused {
							a.Refused(req, circ)
						} else {
							a.Unresolved(req, circ, false)
						}
						req.Avoid = append(req.Avoid, circ)
					}
				}
				// Exits have answered for them already, so they must not take longer to fail.
				if d := time.Since(start); d > time.Second || a.otherExits.take() {
					t.Errorf("isolation %q, refused %v: took %v, or there are other exits left to try", isolation, refused, d)
				}
				start = time.Now()
				for _, port := range []uint16{22, 25, 443} {
					assign(t, a, Request{Host: "other.com", Port: port})
				}
				assign(t, a, Request{Host: "other.onion"}) // cannot go on the one for the web
				if d := time.Since(start); d > time.Second {
					t.Errorf("isolation %q, refused %v: another application had to wait %v for a circuit", isolation, refused, d)
				}
			})
		}
	}
}

func TestPortWithFailingExitsDoesNotHoldUpTheWeb(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPool(&exitBuilder{broken: []uint16{22}}, PoolConfig{Size: 3})
		defer p.Close()
		a := NewAssigner(p)
		failed := make(chan error)
		go func() {
			_, err := a.Assign(Request{Host: "a.com", Port: 22})
			failed <- err
		}()
		time.Sleep(10 * time.Second) // until the wait between builds for port 22 is long

		start := time.Now()
		for i := range 10 {
			assign(t, a, Request{Host: "a.com", Port: 443, Isolation: fmt.Sprint(i)})
		}
		if d := time.Since(start); d > 0 {
			t.Errorf("web circuits took %v, although building them takes no time", d)
		}
		if err := <-failed; err == nil {
			t.Error("got a circuit for port 22 although every build fails")
		}
	})
}

func TestRefusalConcernsOnePort(t *testing.T) {
	for _, isolation := range []string{"", "alice"} {
		builder := &exitBuilder{also: []uint16{22}}
		a := testAssigner(t, builder, PoolConfig{Size: 1})
		waitFor(t, "a circuit for the web", func() bool { // or one is built for SSH alone
			a.pool.mu.Lock()
			defer a.pool.mu.Unlock()
			return len(a.pool.ready) > 0
		})
		ssh := Request{Host: "a.com", Port: 22, Isolation: isolation}
		web := Request{Host: "a.com", Port: 443, Isolation: isolation}
		first := assign(t, a, ssh)

		// The policy summary allows port 22, but not at this address.
		a.Refused(ssh, first)
		if got := assign(t, a, ssh); got == first {
			t.Errorf("isolation %q: SSH was put on the circuit again whose exit refused it", isolation)
		}
		if got := assign(t, a, web); got != first {
			t.Errorf("isolation %q: the web should stay where it was", isolation)
		}
	}
}

func TestCallsForDifferentPortsAllGetTheirs(t *testing.T) {
	builder := &exitBuilder{}
	p := NewPool(builder, PoolConfig{Size: 1, GetTimeout: 5 * time.Second})
	defer p.Close()

	results := make(chan error, 40)
	for i := range 40 {
		port := []uint16{0, 22, 993, 6697}[i%4]
		go func() {
			entry, err := getWithin(p, 10*time.Second, true, port)
			if err == nil && !entry.serves(port) {
				err = errors.New("circuit does not allow the port")
			}
			results <- err
		}()
	}
	for range 40 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if circ, err := p.Get(); err != nil || circ == nil {
		t.Errorf("no circuit for the web afterwards: %v", err)
	}
}

// TestCircuitForAnotherPortDoesNotUseUpTheWakeup checks that a call gets its circuit as
// soon as that is ready, even if a call for another port has waited for longer.
func TestCircuitForAnotherPortDoesNotUseUpTheWakeup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &exitBuilder{delays: map[uint16]time.Duration{22: 2 * time.Second, 993: time.Second}}
		p := NewPool(builder, PoolConfig{Size: 1})
		defer p.Close()
		if _, err := p.Get(); err != nil { // so that nothing is built for the web below
			t.Fatal(err)
		}

		start := time.Now()
		var wg sync.WaitGroup
		for _, port := range []uint16{22, 993} { // in the order in which they wait
			wg.Go(func() {
				if _, err := getWithin(p, 20*time.Second, true, port); err != nil {
					t.Errorf("port %d: the builder works, but: %v", port, err)
				}
				if d := time.Since(start); d != builder.delays[port] {
					t.Errorf("port %d: got the circuit after %v, but it was ready after %v", port, d, builder.delays[port])
				}
			})
			synctest.Wait()
		}
		wg.Wait()
	})
}

func TestLeftoverCircuitForAPortIsNoStockForTheWeb(t *testing.T) {
	builder := &exitBuilder{}
	p := NewPool(builder, PoolConfig{Size: 1, GetTimeout: 5 * time.Second})
	defer p.Close()
	if _, err := p.Get(); err != nil {
		t.Fatal(err)
	}

	// This remains if the call that it was built for has given up.
	leftover, err := p.buildEntry(22)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.ready = append(p.ready, leftover)
	p.mu.Unlock()

	entry, err := getWithin(p, 5*time.Second, true, 0)
	if err != nil {
		t.Fatalf("the builder works, but: %v", err)
	}
	if entry == leftover {
		t.Error("the circuit for port 22 was given to a stream for the web")
	}
}

// TestSilentExitsForOnePortLeaveRoomForOthers checks that calls for a port whose exits
// do not answer cannot take up all builds.
func TestSilentExitsForOnePortLeaveRoomForOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &exitBuilder{silent: []uint16{22}}
		p := NewPool(builder, PoolConfig{Size: 3})
		defer p.Close()
		for range 2 * maxBuilds {
			go func() { _, _ = getWithin(p, p.config.GetTimeout, true, 22) }()
		}
		synctest.Wait()

		start := time.Now()
		results := make(chan error)
		for i := range 20 {
			go func() {
				_, err := getWithin(p, p.config.GetTimeout, true, []uint16{0, 993}[i%2])
				results <- err
			}()
		}
		for range 20 {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("circuits for other ports took %v", d)
		}
		time.Sleep(time.Minute) // for the calls for port 22 to give up
	})
}

// TestFailingPortsAreRetriedInTurn checks that there is only one retry at a time
// for all ports together, and that every port has its turn.
func TestFailingPortsAreRetriedInTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &exitBuilder{broken: []uint16{0, 22, 993}}
		p := NewPool(builder, PoolConfig{Size: 3, GetTimeout: 30 * time.Second})
		defer p.Close()
		done := make(chan error)
		for _, port := range []uint16{0, 22, 993} {
			go func() {
				_, err := getWithin(p, p.config.GetTimeout, true, port)
				done <- err
			}()
		}
		synctest.Wait()
		tries := func() map[uint16]int {
			builder.mu.Lock()
			defer builder.mu.Unlock()
			return maps.Clone(builder.tries)
		}
		first := tries()
		time.Sleep(p.config.GetTimeout - time.Second)
		last := tries()
		total := 0
		for port, n := range last {
			if n -= first[port]; n < 2 {
				t.Errorf("port %d was tried again %d times", port, n)
			} else {
				total += n
			}
		}
		if total > 10 {
			t.Errorf("%d retries in half a minute", total)
		}
		for range 3 {
			if err := <-done; err == nil {
				t.Error("got a circuit although every build fails")
			}
		}
	})
}
