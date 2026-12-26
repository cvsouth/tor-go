package circpool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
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
	down   atomic.Bool              // whether every build that starts now fails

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
	down := b.down.Load()
	if slices.Contains(b.silent, port) {
		time.Sleep(time.Minute)
		return nil, nil, nil, errors.New("no answer")
	}
	time.Sleep(b.delays[port])
	if down || slices.Contains(b.broken, port) || !b.HasExit(port) {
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

// assignWithin is Assign for an application that gives up after some time.
func assignWithin(a *Assigner, patience time.Duration, req Request) error {
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	_, err := a.AssignContext(ctx, req)
	return err
}

// TestOutageLeavesBudgets checks that an application which tries again and again during
// an outage gets a circuit soon after it.
func TestOutageLeavesBudgets(t *testing.T) {
	ssh := Request{Host: "a.com", Port: 22}
	session := Request{Host: "a.com", Port: 22, Isolation: "alice"}
	for _, tc := range []struct {
		name   string
		req    Request
		budget func(a *Assigner) *budget
		before func(a *Assigner)
	}{
		{"new port", ssh, func(a *Assigner) *budget { return &a.newPorts }, func(*Assigner) {}},
		{"new port of a session", session, func(a *Assigner) *budget { return &a.newPorts }, func(a *Assigner) {
			for port := range uint16(freeCircuits) {
				assign(t, a, Request{Host: "a.com", Port: 1000 + port, Isolation: "alice"})
			}
		}},
		{"other exit", ssh, func(a *Assigner) *budget { return &a.otherExits }, func(a *Assigner) {
			a.Refused(ssh, assign(t, a, ssh))
		}},
	} {
		// Builds fail at once, as without a route, or late, as when nothing answers.
		for _, delay := range []time.Duration{0, 12 * time.Second} {
			synctest.Test(t, func(t *testing.T) {
				builder := &exitBuilder{delays: map[uint16]time.Duration{22: delay}}
				p := NewPool(builder, PoolConfig{Size: 1, MaxAge: time.Hour})
				defer p.Close()
				a := NewAssigner(p)
				tc.before(a)
				a.mu.Lock()
				for u := range a.circuits {
					defer openStream(t, u.circ)() // so that they stay
				}
				a.mu.Unlock()

				builder.down.Store(true)
				for range 60 {
					if assignWithin(a, 5*time.Second, tc.req) == nil {
						t.Fatalf("%s: got a circuit without a network", tc.name)
					}
				}
				builder.down.Store(false)
				start := time.Now()
				for assignWithin(a, 5*time.Second, tc.req) != nil {
					time.Sleep(time.Second)
					if d := time.Since(start); d > 2*delay+2*maxRetryWait {
						t.Fatalf("%s, builds take %v: no circuit %v after the outage", tc.name, delay, d)
					}
				}
				a.mu.Lock()
				defer a.mu.Unlock()
				if left := tc.budget(a).left; left != addBurst-1 {
					t.Errorf("%s, builds take %v: %d of %d are left after one circuit", tc.name, delay, left, addBurst)
				}
			})
		}
	}
}

// TestGivingUpDoesNotEvadeBudget checks that circuits count if they are built for streams
// that did not wait for them.
func TestGivingUpDoesNotEvadeBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &exitBuilder{delays: make(map[uint16]time.Duration)}
		for port := range uint16(10000) {
			builder.delays[1000+port] = time.Second
		}
		p := NewPool(builder, PoolConfig{Size: 1})
		defer p.Close()
		a := NewAssigner(p)
		start := time.Now()
		for port := range uint16(6000) {
			_ = assignWithin(a, 100*time.Millisecond, Request{Host: "a.com", Port: 1000 + port})
		}
		time.Sleep(time.Second)
		limit := addBurst + int(time.Since(start)/addInterval)
		if n := builder.builtForOthers(); n > limit || n < limit-1 {
			t.Errorf("%d circuits were built in %v, want %d", n, time.Since(start), limit)
		}
	})
}

// TestStreamGivesUpAsItsCircuitArrives checks that a circuit counts exactly once, and only
// if it was built.
func TestStreamGivesUpAsItsCircuitArrives(t *testing.T) {
	const build = time.Second
	for _, patience := range []time.Duration{build / 2, build - 1, build, build + 1} {
		for _, broken := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				builder := &exitBuilder{delays: map[uint16]time.Duration{22: build}}
				if broken {
					builder.broken = []uint16{22}
				}
				p := NewPool(builder, PoolConfig{Size: 1})
				defer p.Close()
				a := NewAssigner(p)
				req := Request{Host: "a.com", Port: 22}
				_ = assignWithin(a, patience, req)
				time.Sleep(build)
				if !broken {
					start := time.Now()
					assign(t, a, req)
					if d := time.Since(start); d > 0 {
						t.Errorf("patience %v: the next try had to wait %v although a circuit had been built", patience, d)
					}
				}
				a.mu.Lock()
				defer a.mu.Unlock()
				if left, built := a.newPorts.left, builder.builtForOthers(); left != addBurst-built || !broken && built != 1 {
					t.Errorf("patience %v, exit down %v: %d of %d are left after %d circuits", patience, broken, left, addBurst, built)
				}
				if len(a.waiting) > 0 {
					t.Errorf("patience %v, exit down %v: still waiting for a circuit", patience, broken)
				}
			})
		}
	}
}

// TestWaitingStreamGoesBeforeOnesThatGaveUp checks that a circuit is not kept for a
// stream that gave up while another one waits.
func TestWaitingStreamGoesBeforeOnesThatGaveUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPool(&exitBuilder{delays: map[uint16]time.Duration{22: time.Second}}, PoolConfig{Size: 1})
		defer p.Close()
		if _, err := getWithin(p, time.Second/2, true, 22); err == nil {
			t.Fatal("got a circuit before it was built")
		}
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				if p.takeUnclaimed(22) != nil {
					t.Error("one that gave up has got the circuit")
				}
			})
		}
		synctest.Wait()
		if _, err := getWithin(p, time.Second, true, 22); err != nil {
			t.Error(err)
		}
		wg.Wait()
	})
}

// TestDestinationsWithoutEndLeavePortsAlone is about an application that keeps asking for
// names which no exit finds, or for a host which each of them refuses. That can use up the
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
				if d := time.Since(start); d > time.Second || refused && a.otherExits.take() {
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

// openBuilder is an exitBuilder whose exits for other ports allow the web too.
type openBuilder struct{ *exitBuilder }

func (b openBuilder) BuildExit(port uint16) (*circuit.Circuit, io.Closer, func(uint16) bool, error) {
	circ, link, _, err := b.exitBuilder.BuildExit(port)
	return circ, link, func(p uint16) bool { return p == port || p == 80 || p == 443 }, err
}

// TestCircuitForPortIsNotForTheWeb is about a circuit that was built for a port and that the
// call for it has not waited for. Nobody else must get it, or a web page could choose the exit
// of others with a port that hardly any other exit allows.
func TestCircuitForPortIsNotForTheWeb(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := openBuilder{&exitBuilder{delays: map[uint16]time.Duration{0: 5 * time.Second, 22: time.Second}}}
		p := NewPool(builder, PoolConfig{Size: 1})
		defer p.Close()
		if _, err := getWithin(p, time.Second/2, true, 22); err == nil {
			t.Fatal("got a circuit before it was built")
		}
		for i, wait := range []time.Duration{5 * time.Second, 0, 0} {
			start := time.Now()
			entry, err := getWithin(p, 10*time.Second, true, 0)
			if err != nil {
				t.Fatal(err)
			}
			if entry.port != 0 {
				t.Errorf("web circuit %d was built for port %d", i, entry.port)
			}
			if d := time.Since(start); d > wait {
				t.Errorf("web circuit %d took %v: the other one counts as one for the web", i, d)
			}
			time.Sleep(10 * time.Second)
		}
		if entry, err := getWithin(p, time.Second/2, true, 22); err != nil || entry.port != 22 {
			t.Errorf("the circuit for port 22 is not there for another call: %v", err)
		}
	})
}

// TestPageDoesNotChooseExit checks that a web page cannot have the web streams of others go on a
// circuit that it had added, with a port that hardly any exit but its own allows or by having
// one added after the other. If there is no reason to leave the circuit that they are on, they
// stay.
func TestPageDoesNotChooseExit(t *testing.T) {
	const port = 6881
	bank := func(port uint16, isolation string) Request {
		return Request{Host: "bank.example", Port: port, Isolation: isolation}
	}
	for name, try := range map[string]func(t *testing.T, a *Assigner, isolation string) (chosen, stays *circuit.Circuit){
		"by being first": func(t *testing.T, a *Assigner, isolation string) (chosen, stays *circuit.Circuit) {
			return assign(t, a, bank(port, isolation)), nil
		},
		"by waiting for the other one to expire": func(t *testing.T, a *Assigner, isolation string) (chosen, stays *circuit.Circuit) {
			assign(t, a, bank(443, isolation))
			time.Sleep(9 * time.Minute)
			chosen = assign(t, a, bank(port, isolation))
			time.Sleep(time.Minute)
			return chosen, nil
		},
		"by having others refuse the host": func(t *testing.T, a *Assigner, isolation string) (chosen, stays *circuit.Circuit) {
			web := assign(t, a, bank(443, isolation))
			time.Sleep(9 * time.Minute)
			a.Refused(bank(443, isolation), web)
			chosen = assign(t, a, bank(443, isolation))
			time.Sleep(time.Minute)
			return chosen, nil
		},
		"by a port of the host that is filtered": func(t *testing.T, a *Assigner, isolation string) (chosen, stays *circuit.Circuit) {
			web := assign(t, a, bank(443, isolation))
			chosen = assign(t, a, bank(port, isolation))
			filtered := time.Now()
			time.Sleep(maxSilence)
			a.Unanswered(bank(80, isolation), web, filtered)
			return chosen, web
		},
		"by streams that it cancels": func(t *testing.T, a *Assigner, isolation string) (chosen, stays *circuit.Circuit) {
			web := assign(t, a, bank(443, isolation))
			chosen = assign(t, a, bank(port, isolation))
			for range 2 {
				began := time.Now()
				time.Sleep(minSilence - time.Second)
				a.Unanswered(bank(443, isolation), web, began)
				time.Sleep(maxSilence)
			}
			return chosen, web
		},
		"after another one was refused": func(t *testing.T, a *Assigner, isolation string) (chosen, stays *circuit.Circuit) {
			web := assign(t, a, bank(443, isolation))
			chosen = assign(t, a, bank(port, isolation))
			a.Refused(bank(443, isolation), web)
			return chosen, nil
		},
	} {
		for _, isolation := range []string{"", "alice"} {
			t.Run(fmt.Sprintf("%s/isolation=%q", name, isolation), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := testAssigner(t, openBuilder{&exitBuilder{}}, PoolConfig{Size: 1, MaxAge: 10 * time.Minute})
					time.Sleep(time.Second)
					chosen, stays := try(t, a, isolation)
					switch got := assign(t, a, bank(443, isolation)); {
					case got == chosen:
						t.Error("the web stream is on the circuit that the page has chosen")
					case stays != nil && got != stays:
						t.Error("the web stream has moved")
					}
				})
			})
		}
	}
}

// TestPageDoesNotPickFromStock is TestPageDoesNotChooseExit for a circuit that was ready, and
// whose exit happens to allow the port. The session gets another one for the web.
func TestPageDoesNotPickFromStock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAssigner(t, &exitBuilder{also: []uint16{6881}}, PoolConfig{Size: 3})
		time.Sleep(time.Second)
		chosen := assign(t, a, Request{Host: "page.example", Port: 6881, Isolation: "alice"})
		if assign(t, a, Request{Host: "bank.example", Port: 443, Isolation: "alice"}) == chosen {
			t.Error("the web stream is on the circuit for the other port")
		}
	})
}

// wideBuilder has exits for the web that allow port 6881 too, and the other way round.
type wideBuilder struct{ *exitBuilder }

func (b wideBuilder) BuildExit(port uint16) (*circuit.Circuit, io.Closer, func(uint16) bool, error) {
	circ, link, _, err := b.exitBuilder.BuildExit(port)
	return circ, link, func(p uint16) bool { return p == 6881 || p == 80 || p == 443 }, err
}

// TestLeftoverCircuitIsNotShared is about a circuit that was built for a port, but whose call
// has got one for the web sooner. The next call for the port must not make it one of those
// that all hosts share.
func TestLeftoverCircuitIsNotShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := wideBuilder{&exitBuilder{delays: map[uint16]time.Duration{0: time.Second, 6881: 3 * time.Second}}}
		a := testAssigner(t, builder, PoolConfig{Size: 3})
		assign(t, a, Request{Host: "page1.example", Port: 6881})
		time.Sleep(10 * time.Second)
		if builder.builtForOthers() != 1 {
			t.Fatal("no circuit is left over")
		}
		assign(t, a, Request{Host: "page2.example", Port: 6881})
		for i := range 30 {
			circ := assign(t, a, Request{Host: fmt.Sprintf("host%d.example", i), Port: 443})
			a.mu.Lock()
			if port := a.find(circ).port; port != 0 {
				t.Errorf("host %d is on a circuit that was built for port %d", i, port)
			}
			a.mu.Unlock()
		}
	})
}

// TestPageDoesNotSteerHosts checks that the hosts of a page have no influence on which of the
// shared circuits those of others go on.
func TestPageDoesNotSteerHosts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAssigner(t, &exitBuilder{}, PoolConfig{Size: 3})
		time.Sleep(time.Second)
		wanted := assign(t, a, Request{Host: "page.example", Port: 443})
		for i := range 100 { // They are all on the other two, or share those
			page := Request{Host: fmt.Sprintf("page%d.example", i), Port: 443, Avoid: []*circuit.Circuit{wanted}}
			assign(t, a, page)
		}
		refused := Request{Host: "refused.example", Port: 443}
		a.mu.Lock()
		for u := range a.circuits {
			u.refused[refused.destination()] = true
		}
		a.mu.Unlock()
		added := assign(t, a, refused)
		hosts := 0
		for i := range 300 {
			switch assign(t, a, Request{Host: fmt.Sprintf("host%d.example", i), Port: 443}) {
			case wanted:
				hosts++
			case added:
				t.Fatal("a host is on the circuit that was added for another one")
			}
		}
		if hosts < 50 || hosts > 150 { // 6 standard deviations from 100
			t.Errorf("%d of 300 hosts are on the circuit that has the fewest, want about 100", hosts)
		}
	})
}

// TestWebDoesNotWaitForOtherPorts checks that a web stream does not wait for a circuit for
// another port, which can take long or never come.
func TestWebDoesNotWaitForOtherPorts(t *testing.T) {
	for _, isolation := range []string{"", "alice"} {
		synctest.Test(t, func(t *testing.T) {
			a := testAssigner(t, &exitBuilder{broken: []uint16{22}}, PoolConfig{Size: 3, GetTimeout: 90 * time.Second})
			time.Sleep(time.Second)
			go func() { _, _ = a.Assign(Request{Host: "a.com", Port: 22, Isolation: isolation}) }()
			time.Sleep(time.Second)
			start := time.Now()
			assign(t, a, Request{Host: "a.com", Port: 443, Isolation: isolation})
			if took := time.Since(start); took > 0 {
				t.Errorf("isolation %q: the web stream has waited for %v", isolation, took)
			}
			time.Sleep(90 * time.Second) // until the other call is over
		})
	}
}

// TestSessionAsksForManyPortsAtOnce checks that circuits which are being built count too when
// it is about how many a session can have without a budget.
func TestSessionAsksForManyPortsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &exitBuilder{delays: make(map[uint16]time.Duration)}
		for i := range uint16(20) {
			builder.delays[1000+i] = time.Second
		}
		a := testAssigner(t, builder, PoolConfig{Size: 1})
		for i := range uint16(20) {
			go func() { _, _ = a.Assign(Request{Host: "a.com", Port: 1000 + i, Isolation: "alice"}) }()
		}
		time.Sleep(10 * time.Second)
		if n, most := builder.builtForOthers(), freeCircuits+addBurst; n > most {
			t.Errorf("%d circuits were built, want at most %d", n, most)
		}
	})
}

// TestBudget checks that no time gets lost, whenever a budget is asked.
func TestBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var b budget
		take := func() (n int) {
			for b.take() {
				n++
			}
			return n
		}
		if n := take(); n != addBurst {
			t.Errorf("%d at once, want %d", n, addBurst)
		}
		n := 0
		for range 40 {
			time.Sleep(addInterval * 3 / 4)
			n += take()
		}
		if n != 30 {
			t.Errorf("%d in 30 intervals", n)
		}
		time.Sleep(24 * time.Hour)
		if n := take(); n != addBurst {
			t.Errorf("%d at once after a day, want %d", n, addBurst)
		}
	})
}

// TestSessionWithSeveralPorts checks what circuits a session has that uses other ports next to
// the web: one for the web, and one for the others if they fit on it. The one for the web is
// not replaced by the other when it has expired.
func TestSessionWithSeveralPorts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPool(openBuilder{&exitBuilder{}}, PoolConfig{Size: 1, MaxAge: 10 * time.Minute})
		defer p.Close()
		a := NewAssigner(p)
		get := func(port uint16) *circuit.Circuit {
			circ := assign(t, a, Request{Host: "a.com", Port: port, Isolation: "alice"})
			t.Cleanup(openStream(t, circ))
			return circ
		}
		ssh := get(22)
		time.Sleep(5 * time.Minute)
		web := get(443)
		if web == ssh {
			t.Error("the web is on the circuit for port 22")
		}
		if get(22) != ssh || get(443) != web || get(80) != web {
			t.Error("the ports did not stay where they were")
		}
		time.Sleep(5 * time.Minute)
		if ssh = get(22); ssh == web {
			t.Error("port 22 is on a circuit that does not allow it")
		}
		time.Sleep(5 * time.Minute)
		if again := get(443); again == web || again == ssh {
			t.Error("the web did not get a new circuit of its own")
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
		first := assign(t, a, web)
		if assign(t, a, ssh) != first {
			t.Errorf("isolation %q: SSH is not on the circuit whose exit allows it", isolation)
		}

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
