package circpool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

// testAssigner returns an assigner on a new pool that checks its circuits often
// and closes unused ones at once.
func testAssigner(t *testing.T, builder CircuitBuilder, config PoolConfig) *Assigner {
	t.Helper()
	if config.GetTimeout == 0 {
		config.GetTimeout = 5 * time.Second
	}
	p := NewPool(builder, config)
	t.Cleanup(p.Close)
	return newAssigner(p, 0, 5*time.Millisecond)
}

// getWithin is getBefore with a timeout.
func getWithin(p *Pool, timeout time.Duration, extra bool, port uint16) (*poolEntry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return p.getBefore(ctx, extra, port)
}

func assign(t *testing.T, a *Assigner, req Request) *circuit.Circuit {
	t.Helper()
	circ, err := a.Assign(req)
	if err != nil {
		t.Fatalf("assign %+v: %v", req, err)
	}
	return circ
}

// openStream puts a stream on circ and returns a function that ends it.
func openStream(t *testing.T, circ *circuit.Circuit) (end func()) {
	t.Helper()
	id, _, err := circ.OpenStream(nil)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	return func() { circ.UnregisterStream(id) }
}

// age makes the assigner believe that circ was assigned d earlier than it was.
func age(t *testing.T, a *Assigner, circ *circuit.Circuit, d time.Duration) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.find(circ)
	if u == nil {
		t.Fatal("circuit takes no new streams any more")
	}
	u.observe()
	u.observe()
	u.firstUse = u.firstUse.Add(-d)
	u.lastUse = u.lastUse.Add(-d)
}

// quiet makes the assigner believe that a retired circuit was last looked at d
// earlier than it was.
func quiet(t *testing.T, a *Assigner, circ *circuit.Circuit, d time.Duration) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	for u := range a.retired {
		if u.circ == circ {
			u.lastUse = u.lastUse.Add(-d)
			return
		}
	}
	t.Fatal("circuit is not waiting for its streams to end")
}

// TestCircuitIsKeptForAWhileAfterItsLastStream checks that a circuit is not closed
// right after its last stream, which would lose data that is still on its way.
func TestCircuitIsKeptForAWhileAfterItsLastStream(t *testing.T) {
	p := NewPool(&mockBuilder{}, PoolConfig{Size: 1, GetTimeout: 5 * time.Second})
	t.Cleanup(p.Close)
	for _, tt := range []struct {
		name   string
		retire func(a *Assigner, circ *circuit.Circuit)
	}{
		{"too old", func(a *Assigner, circ *circuit.Circuit) { age(t, a, circ, 10*time.Minute); a.sweep() }},
		{"does not respond", func(a *Assigner, circ *circuit.Circuit) { a.Retire(circ) }},
		{"released", func(a *Assigner, _ *circuit.Circuit) { a.Release("a.com") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := newAssigner(p, idleGrace, time.Hour) // sweeps only when told to
			circ := assign(t, a, Request{Host: "a.com"})
			end := openStream(t, circ)
			tt.retire(a, circ)

			// The stream ends just before a sweep, long after the one before.
			end()
			quiet(t, a, circ, 2*idleGrace)
			a.sweep()
			if !isCircuitHealthy(circ) {
				t.Fatal("circuit destroyed right after its last stream ended")
			}
			quiet(t, a, circ, idleGrace-time.Second)
			a.sweep()
			if !isCircuitHealthy(circ) {
				t.Fatal("circuit destroyed before its time was up")
			}
			quiet(t, a, circ, time.Second)
			a.sweep()
			waitClosed(t, circ)
		})
	}
}

func waitClosed(t *testing.T, circ *circuit.Circuit) {
	t.Helper()
	select {
	case <-circ.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("circuit is still open")
	}
}

func TestCircuitRotatesWithoutCuttingStreams(t *testing.T) {
	for name, req := range map[string]Request{
		"shared":   {Host: "a.com"},
		"isolated": {Host: "a.com", Isolation: "alice"},
	} {
		t.Run(name, func(t *testing.T) {
			a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
			first := assign(t, a, req)
			end := openStream(t, first)

			for range 3 { // using it does not make it younger
				age(t, a, first, 3*time.Minute)
				if assign(t, a, req) != first {
					t.Fatal("circuit replaced before 10 minutes of use")
				}
			}
			age(t, a, first, time.Minute)
			if assign(t, a, req) == first {
				t.Error("new stream put on a circuit after 10 minutes of use")
			}
			time.Sleep(50 * time.Millisecond) // time for several sweeps
			if !isCircuitHealthy(first) {
				t.Fatal("circuit closed while it had a stream")
			}
			end()
			waitClosed(t, first)
		})
	}
}

func TestUnusedCircuitIsClosedAfterMaxAge(t *testing.T) {
	a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
	for _, req := range []Request{{Host: "a.com"}, {Host: "a.com", Isolation: "alice"}} {
		circ := assign(t, a, req)
		age(t, a, circ, 10*time.Minute)
		waitClosed(t, circ)
	}
}

func TestIsolatedStreamsNeverShare(t *testing.T) {
	// Few pool circuits and many hosts, so that the hosts have to share.
	a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 2, GetTimeout: 20 * time.Second})

	var mu sync.Mutex
	var wg sync.WaitGroup
	users := make(map[*circuit.Circuit]string)
	circuits := make(map[string]*circuit.Circuit)
	for i := range 200 {
		req := Request{Host: fmt.Sprintf("%d.com", i%7)}
		if i%2 == 0 {
			req.Isolation = fmt.Sprintf("app %d", i%20)
		}
		wg.Go(func() {
			circ, err := a.Assign(req)
			if err != nil {
				t.Errorf("assign %+v: %v", req, err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if other, ok := users[circ]; ok && other != req.Isolation {
				t.Errorf("isolation %q and %q share a circuit", req.Isolation, other)
			}
			users[circ] = req.Isolation
			if c, ok := circuits[req.Isolation]; ok && c != circ && req.Isolation != "" {
				t.Errorf("isolation %q is on several circuits", req.Isolation)
			}
			circuits[req.Isolation] = circ
		})
	}
	wg.Wait()
	if want := 10 + 2; len(users) != want {
		t.Errorf("%d circuits in use, want %d", len(users), want)
	}
}

// gatedBuilder builds circuits once it is opened.
type gatedBuilder struct {
	mockBuilder
	open chan struct{}
}

func (b *gatedBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	<-b.open
	return b.mockBuilder.Build()
}

func TestWaitingIsolatedStreamIsNotForgotten(t *testing.T) {
	builder := &gatedBuilder{open: make(chan struct{})}
	p := NewPool(builder, PoolConfig{Size: 1, GetTimeout: 5 * time.Second})
	defer p.Close()
	waits := make(chan struct{}, 10)
	p.beforeWait = func() { waits <- struct{}{} }

	// The first circuit goes to the call that waited longest, the shared one.
	// That fills the pool, but the other call needs a circuit too.
	results := make(chan error, 2)
	for _, extra := range []bool{false, true} {
		go func() {
			_, err := getWithin(p, 5*time.Second, extra, 0)
			results <- err
		}()
		<-waits
		p.mu.Lock()   // free once the call has started to wait
		p.mu.Unlock() //nolint:staticcheck // nothing to do with it
	}
	close(builder.open)
	for range 2 {
		if err := <-results; err != nil {
			t.Errorf("the builder works, but: %v", err)
		}
	}
}

func TestIsolatedStreamsDoNotFallBackToSharing(t *testing.T) {
	builder := &mockBuilder{failAfter: 1}
	a := testAssigner(t, builder, PoolConfig{Size: 1, GetTimeout: 50 * time.Millisecond})
	waitFor(t, "a circuit", func() bool { return a.pool.ReadyCount() == 1 })
	assign(t, a, Request{Host: "a.com"})
	if _, err := a.Assign(Request{Host: "a.com", Isolation: "alice"}); err == nil {
		t.Error("isolated stream was given a circuit although none could be built for it")
	}
	if _, err := a.Assign(Request{Host: "b.com"}); err != nil {
		t.Errorf("stream without isolation could not share: %v", err)
	}
}

// TestUnusedCircuitsAreLimited checks that circuits without streams are limited, that a
// request over the limit waits until one can be closed, and that circuits with streams do
// not count.
func TestUnusedCircuitsAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPool(&mockBuilder{}, PoolConfig{Size: 1, MaxExtra: 2})
		defer p.Close()
		a := NewAssigner(p)
		session := func(name string) Request { return Request{Host: "a.com", Isolation: name} }

		start := time.Now()
		var busy []*circuit.Circuit
		var ends []func()
		for i := range 10 {
			circ := assign(t, a, session(fmt.Sprint("busy", i)))
			ends = append(ends, openStream(t, circ))
			busy = append(busy, circ)
		}
		alice := assign(t, a, session("alice"))
		time.Sleep(time.Second)
		bob := assign(t, a, session("bob"))
		if d := time.Since(start); d != time.Second {
			t.Errorf("circuits with streams kept others waiting for %v", d-time.Second)
		}

		// Alice and bob have no streams, and carol is one too many.
		start = time.Now()
		carol := assign(t, a, session("carol"))
		if carol == alice || carol == bob || slices.Contains(busy, carol) {
			t.Fatal("carol was given a circuit of somebody else")
		}
		if d := time.Since(start); d < minIdleGrace || d > minIdleGrace+sweepInterval+limitRetry {
			t.Errorf("carol waited %v", d)
		}
		synctest.Wait()
		if isCircuitHealthy(alice) == isCircuitHealthy(bob) {
			t.Error("one of the circuits of alice and bob should have made room")
		}

		// If many are no longer used at the same time, those over the limit are closed.
		if slices.ContainsFunc(busy, func(c *circuit.Circuit) bool { return !isCircuitHealthy(c) }) {
			t.Fatal("a circuit with a stream was closed to make room")
		}
		for _, end := range ends {
			end()
		}
		time.Sleep(minIdleGrace + 2*sweepInterval)
		open := 0
		for _, circ := range append(busy, alice, bob, carol) {
			if isCircuitHealthy(circ) {
				open++
			}
		}
		if open != 2 {
			t.Errorf("%d circuits without streams are open, want 2", open)
		}
	})
}

// TestManyNewSessionsTakeTurns is about a program that uses a new login for each of many
// short connections.
func TestManyNewSessionsTakeTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &scriptedBuilder{script: func(int) (time.Duration, error) { return time.Second, nil }}
		p := NewPool(builder, PoolConfig{Size: 1, MaxExtra: 4})
		defer p.Close()
		a := NewAssigner(p)
		var wg sync.WaitGroup
		for i := range 20 {
			wg.Go(func() {
				circ, err := a.Assign(Request{Host: "a.com", Isolation: fmt.Sprint(i)})
				if err != nil {
					t.Error(err)
					return
				}
				openStream(t, circ)()
			})
		}
		wg.Wait()
		builder.mu.Lock()
		defer builder.mu.Unlock()
		if builder.most > 5 { // four, and one that the pool keeps ready
			t.Errorf("%d circuits were built at the same time", builder.most)
		}
	})
}

// TestLongConnectionsLeaveRoomForOthers is about an application whose connections stay
// open, so that each circuit it had is still there after it has been replaced.
func TestLongConnectionsLeaveRoomForOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPool(&mockBuilder{}, PoolConfig{Size: 1})
		defer p.Close()
		a := NewAssigner(p)
		for range p.config.MaxExtra + 2 {
			defer openStream(t, assign(t, a, Request{Host: "a.com", Isolation: "alice"}))()
			time.Sleep(p.config.MaxAge)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := a.AssignContext(ctx, Request{Host: "a.com", Isolation: "bob"}); err != nil {
			t.Error(err)
		}
	})
}

func TestRefusedHostMovesAndOthersStay(t *testing.T) {
	a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 2})
	hostA, hostB := Request{Host: "a.com"}, Request{Host: "b.com"}
	first, second := assign(t, a, hostA), assign(t, a, hostB)

	a.Refused(hostA, first)
	if got := assign(t, a, hostA); got != second {
		t.Error("a.com should share the circuit that has not refused it")
	}
	stays := false
	for i := range 50 { // Each has one of the two at random
		stays = stays || assign(t, a, Request{Host: fmt.Sprintf("other%d.com", i)}) == first
	}
	if !stays {
		t.Error("the circuit that refused a.com should still serve other hosts")
	}

	// With every circuit refusing it, it needs another one.
	a.Refused(hostA, second)
	third := assign(t, a, hostA)
	if third == first || third == second {
		t.Error("a.com was given a circuit that refused it")
	}

	alice := Request{Host: "a.com", Isolation: "alice"}
	circ := assign(t, a, alice)
	a.Refused(alice, circ)
	if got := assign(t, a, alice); got == circ || got == first || got == second || got == third {
		t.Error("isolated stream was given a circuit that refused it or that others use")
	}
}

func TestRefusalConcernsOneDestination(t *testing.T) {
	for _, isolation := range []string{"", "alice"} {
		a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
		refused := Request{Host: "a.com", Port: 25, Isolation: isolation}
		first := assign(t, a, refused)
		for _, host := range []string{"b.com", "c.com"} {
			assign(t, a, Request{Host: host, Port: 443, Isolation: isolation})
		}

		// There is no other circuit, so one is added. Nobody else moves to it.
		a.Refused(refused, first)
		second := assign(t, a, refused)
		if second == first {
			t.Errorf("isolation %q: the stream was put on the circuit again whose exit refused it", isolation)
		}
		for _, host := range []string{"a.com", "b.com", "c.com"} {
			if assign(t, a, Request{Host: host, Port: 443, Isolation: isolation}) != first {
				t.Errorf("isolation %q: %s:443 should stay where it was", isolation, host)
			}
		}
		if assign(t, a, refused) != second {
			t.Errorf("isolation %q: the refused destination should keep its new circuit", isolation)
		}
	}
}

func TestAvoidedCircuitsAreNotBlamed(t *testing.T) {
	for _, isolation := range []string{"", "alice"} {
		builder := &mockBuilder{}
		a := testAssigner(t, builder, PoolConfig{Size: 1})
		req := Request{Host: "a.com", Isolation: isolation}
		first := assign(t, a, req)

		// A name that fails everywhere is tried on three circuits, each time it is
		// asked for. The circuits are the same ones.
		for range 3 * addBurst {
			retry := req
			for range 3 {
				circ := assign(t, a, retry)
				if slices.Contains(retry.Avoid, circ) {
					t.Fatalf("isolation %q: got a circuit that was to be avoided", isolation)
				}
				retry.Avoid = append(retry.Avoid, circ)
			}
		}
		if assign(t, a, req) != first {
			t.Errorf("isolation %q: a.com should stay where it was", isolation)
		}
		if n := builder.builtCount(); n > 5 { // three, one that is ready, one of the pool's own
			t.Errorf("isolation %q: built %d circuits", isolation, n)
		}
	}
}

func TestExitThatResolvesNoNamesIsGivenUp(t *testing.T) {
	names := func(n int) (hosts []string) {
		for i := range n {
			hosts = append(hosts, fmt.Sprintf("host%d.com", i))
		}
		return hosts
	}
	for _, tt := range []struct {
		name       string
		hosts      []string
		resolvable bool // by another exit
		works      bool // for other hosts in between
		givenUp    bool
	}{
		{"others resolve them", names(maxUnresolved), true, false, true},
		{"others resolve them, and it does resolve some", names(maxUnresolved), true, true, true},
		{"others resolve them, but few", names(maxUnresolved - 1), true, false, false},
		{"nobody resolves them, and nothing works", names(maxUnresolved), false, false, true},
		{"nobody resolves them, but others work", names(3 * maxUnresolved), false, true, false},
		{"one name that does not exist", []string{"a.com", "a.com", "a.com", "a.com"}, false, false, false},
	} {
		for _, isolation := range []string{"", "alice"} {
			a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
			req := Request{Host: "good.com", Port: 443, Isolation: isolation}
			circ := assign(t, a, req)
			a.mu.Lock()
			a.otherExits = budget{replenished: time.Now()} // is for others
			a.mu.Unlock()
			for _, host := range tt.hosts {
				a.Unresolved(Request{Host: host, Port: 443, Isolation: isolation}, circ, tt.resolvable)
				if tt.works {
					a.Opened(circ)
				}
			}
			if givenUp := assign(t, a, req) != circ; givenUp != tt.givenUp {
				t.Errorf("%s, isolation %q: given up = %v, want %v", tt.name, isolation, givenUp, tt.givenUp)
			}
		}
	}
}

// TestCircuitsAreNotReplacedAtWill checks that a circuit is given up at once for what its exit
// does not do, but no other one with the same isolation in the next 10 minutes. Whoever has a
// server decides which exits it answers, and could get others to an exit of its choice.
func TestCircuitsAreNotReplacedAtWill(t *testing.T) {
	for name, fail := range map[string]func(a *Assigner, req Request, circ *circuit.Circuit){
		"names": func(a *Assigner, req Request, circ *circuit.Circuit) {
			for i := range maxUnresolved {
				req.Host = fmt.Sprintf("name%d.com", i)
				a.Unresolved(req, circ, true)
			}
		},
		"no answers": func(a *Assigner, req Request, circ *circuit.Circuit) {
			for i := range maxUnanswered {
				req.Host = fmt.Sprintf("host%d.com", i)
				a.Unanswered(req, circ, time.Now().Add(-maxSilence))
			}
		},
		"no answer, but to another exit": func(a *Assigner, req Request, circ *circuit.Circuit) {
			req.Host = "host.com"
			assign(t, a, req)
			a.Unanswered(req, circ, time.Now().Add(-maxSilence))
			req.Avoid = []*circuit.Circuit{circ}
			a.Answered(req, assign(t, a, req), true)
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := NewPool(&mockBuilder{}, PoolConfig{Size: 1, MaxAge: 10 * time.Minute})
				defer p.Close()
				a := NewAssigner(p)
				replaced := func(isolation string) bool {
					req := Request{Host: "good.com", Isolation: isolation}
					circ := assign(t, a, req)
					fail(a, req, circ)
					return assign(t, a, req) != circ
				}
				for _, isolation := range []string{"", "alice", "bob"} {
					if !replaced(isolation) {
						t.Errorf("isolation %q: a circuit whose exit does not work was kept", isolation)
					}
					if replaced(isolation) {
						t.Errorf("isolation %q: another one was given up right after it", isolation)
					}
				}
				time.Sleep(p.config.MaxAge - time.Second)
				if replaced("alice") {
					t.Error("another one was given up too early")
				}
				time.Sleep(time.Second + sweepInterval)
				if !replaced("alice") {
					t.Error("no other one was given up after a while")
				}
				time.Sleep(p.config.MaxAge + sweepInterval)
				a.mu.Lock()
				defer a.mu.Unlock()
				if len(a.replaced) != 0 {
					t.Errorf("%d isolations are still remembered", len(a.replaced))
				}
			})
		})
	}
}

func TestNamesThatDoNotExistDoNotReplaceCircuitsForEver(t *testing.T) {
	builder := &mockBuilder{}
	a := testAssigner(t, builder, PoolConfig{Size: 1})
	for i := range 10 * addBurst {
		req := Request{Host: fmt.Sprintf("missing%d.com", i)}
		a.Unresolved(req, assign(t, a, req), false)
	}
	if n := builder.builtCount(); n > 3 { // the first one, one in its place, and one that is ready
		t.Errorf("built %d circuits", n)
	}
}

// TestNamesThatDoNotExistBlameNobody checks that such names do not add up at the exits that
// they are tried on after the one in use, which opens other streams. If they did, a circuit
// would be given up for nothing, and one whose exit is broken could not be for a while.
func TestNamesThatDoNotExistBlameNobody(t *testing.T) {
	for _, isolation := range []string{"", "alice"} {
		a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 3})
		good := Request{Host: "good.com", Port: 443, Isolation: isolation}
		first := assign(t, a, good)
		seen := map[*circuit.Circuit]bool{first: true}
		for i := range 5 * maxUnresolved {
			req := Request{Host: fmt.Sprintf("missing%d.com", i), Port: 443, Isolation: isolation, Avoid: []*circuit.Circuit{first}}
			a.Unresolved(req, first, false)
			for range 2 {
				circ := assign(t, a, req)
				a.Unresolved(req, circ, false)
				req.Avoid, seen[circ] = append(req.Avoid, circ), true
			}
			a.Opened(first)
		}
		if len(seen) != 3 {
			t.Errorf("isolation %q: names were tried on %d circuits, want 3", isolation, len(seen))
		}

		// An exit that is really broken is still noticed, although others work.
		for i := range maxUnresolved {
			req := Request{Host: fmt.Sprintf("name%d.com", i), Port: 443, Isolation: isolation, Avoid: []*circuit.Circuit{first}}
			other := assign(t, a, req)
			a.Unresolved(req, other, false) // when it was asked before
			a.Unresolved(req, first, true)
			a.Opened(other)
		}
		if assign(t, a, good) == first {
			t.Errorf("isolation %q: a circuit whose exit does not work was kept", isolation)
		}
	}
}

// TestExitThatDoesNotAnswerIsGivenUp checks what it takes for that: a host can be dead
// itself, and a caller may only have waited for a moment.
func TestExitThatDoesNotAnswerIsGivenUp(t *testing.T) {
	const long, short = maxSilence, maxSilence / 2
	for _, tt := range []struct {
		name    string
		hosts   int
		waited  time.Duration
		answers string // when the exit answers for another host: "", "before", "since" or "after"
		givenUp bool
	}{
		{"several hosts", maxUnanswered, long, "", true},
		{"several hosts, and another one before", maxUnanswered, long, "before", true},
		{"several hosts, but another one since", maxUnanswered, long, "since", false},
		{"several hosts, but another one after most", maxUnanswered, long, "after", false},
		{"several hosts, for a moment", maxUnanswered, short, "", false},
		{"few hosts", maxUnanswered - 1, long, "", false},
		{"one host at several ports", maxUnanswered, long, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
				defer a.pool.Close()
				other := Request{Host: "other.com", Isolation: "alice"}
				circ := assign(t, a, other)
				answer := func(when string) {
					if when == tt.answers {
						a.Answered(other, circ, true)
					}
				}
				answer("before")
				time.Sleep(time.Second)
				begun := time.Now()
				time.Sleep(time.Second)
				answer("since")
				time.Sleep(tt.waited - time.Second)
				for i := range tt.hosts {
					if i == tt.hosts-1 {
						answer("after")
					}
					req := Request{Host: fmt.Sprint(i, ".com"), Isolation: "alice"}
					if tt.name == "one host at several ports" {
						req = Request{Host: "a.com", Port: uint16(i + 1), Isolation: "alice"}
					}
					a.Unanswered(req, circ, begun)
				}
				if givenUp := assign(t, a, other) != circ; givenUp != tt.givenUp {
					t.Errorf("given up: %v, want %v", givenUp, tt.givenUp)
				}
			})
		})
	}
}

// TestAnswerElsewhereBlamesSilentExit checks when it is the fault of an exit that it did
// not answer for a host: if another one could open the stream.
func TestAnswerElsewhereBlamesSilentExit(t *testing.T) {
	for _, tt := range []struct {
		name    string
		waited  time.Duration
		opened  bool // by the other exit, or else that could not either
		others  bool // whether the first exit answers for another host
		givenUp bool
	}{
		{"opened", maxSilence, true, false, true},
		{"opened after a moment", maxSilence / 2, true, false, false},
		{"not opened", maxSilence, false, false, false},
		{"first one answers for others", maxSilence, true, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
				defer a.pool.Close()
				req, other := Request{Host: "a.com", Isolation: "alice"}, Request{Host: "b.com", Isolation: "alice"}
				first := assign(t, a, req)
				begun := time.Now()
				time.Sleep(tt.waited)
				if tt.others {
					a.Answered(other, first, true)
				}
				a.Unanswered(req, first, begun)
				req.Avoid = []*circuit.Circuit{first}
				a.Answered(req, assign(t, a, req), tt.opened)
				if givenUp := assign(t, a, other) != first; givenUp != tt.givenUp {
					t.Errorf("given up: %v, want %v", givenUp, tt.givenUp)
				}
			})
		})
	}
}

// TestCanceledStreamsDoNotMoveHost checks that a host stays on its circuit if its streams
// are sometimes cancelled before the exit answers, but others are opened.
func TestCanceledStreamsDoNotMoveHost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
		defer a.pool.Close()
		req := Request{Host: "a.com"}
		circ := assign(t, a, req)
		for range 3 {
			a.Unanswered(req, circ, time.Now())
			time.Sleep(maxSilence)
			a.Answered(req, circ, true)
		}
		if assign(t, a, req) != circ {
			t.Error("the host was given another circuit")
		}
	})
}

// TestDeadHostsDoNotReplaceCircuitsForEver checks that there is an end to it if all hosts
// are dead, that a single one always gets a circuit without costing many, and that others
// can still go to another exit.
func TestDeadHostsDoNotReplaceCircuitsForEver(t *testing.T) {
	for _, tt := range []struct {
		hosts, limit int
	}{
		{1, maxMoves + 1}, // One is ready
		{1000, 3},         // The first one, one in its place, and one that is ready
	} {
		for _, isolation := range []string{"", "alice"} {
			builder := &mockBuilder{}
			a := testAssigner(t, builder, PoolConfig{Size: 1})
			for i := range 1000 {
				req := Request{Host: fmt.Sprint(i%tt.hosts, ".com"), Isolation: isolation}
				a.Unanswered(req, assign(t, a, req), time.Now().Add(-maxSilence))
			}
			if n := builder.builtCount(); n > tt.limit {
				t.Errorf("%d dead hosts, isolation %q: built %d circuits, want at most %d", tt.hosts, isolation, n, tt.limit)
			}
			refused := Request{Host: "a.com"}
			a.Refused(refused, assign(t, a, refused))
			assign(t, a, refused)
		}
	}
}

func TestEverySessionCanTryAgain(t *testing.T) {
	a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
	// More sessions than addBurst allows to have further circuits, each with a host
	// that the first exits cannot reach.
	for i := range 2 * addBurst {
		req := Request{Host: "a.com", Isolation: fmt.Sprint(i)}
		for range freeCircuits {
			req.Avoid = append(req.Avoid, assign(t, a, req))
		}
	}
}

func TestLimitClosesTheCircuitUnusedForLongest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPool(&mockBuilder{}, PoolConfig{Size: 1, MaxExtra: 2})
		defer p.Close()
		a := newAssigner(p, idleGrace, time.Hour)
		get := func(session string) *circuit.Circuit {
			circ := assign(t, a, Request{Host: "a.com", Isolation: session})
			a.sweep() // sees that it has no streams
			return circ
		}

		retired := get("retired")
		a.Retire(retired)
		time.Sleep(time.Second)
		second := get("second")
		time.Sleep(2 * minIdleGrace) // so that both can be closed
		third := get("third")
		synctest.Wait()
		if isCircuitHealthy(retired) || !isCircuitHealthy(second) {
			t.Fatal("closed another one than the circuit that was unused for longest")
		}
		get("fourth")
		synctest.Wait()
		if isCircuitHealthy(second) || !isCircuitHealthy(third) {
			t.Fatal("closed another one than the circuit that was unused for longest")
		}

		ctx, cancel := context.WithTimeout(context.Background(), minIdleGrace/2)
		defer cancel()
		_, err := a.AssignContext(ctx, Request{Host: "a.com", Isolation: "fifth"})
		if !errors.Is(err, errTooMany) || !isCircuitHealthy(third) {
			t.Errorf("error %v, want one that says why there is no circuit, and all still open", err)
		}
	})
}

func TestRefusalsDoNotBuildCircuitsForEver(t *testing.T) {
	for _, req := range []Request{{Host: "a.com"}, {Host: "a.com", Isolation: "alice"}} {
		builder := &mockBuilder{}
		a := testAssigner(t, builder, PoolConfig{Size: 1})
		var circ *circuit.Circuit
		var err error
		for range 5 * addBurst {
			if circ, err = a.Assign(req); err != nil {
				break
			}
			a.Refused(req, circ)
		}
		if err == nil {
			t.Errorf("%+v: %d circuits refused the host and there was no end to it", req, 5*addBurst)
		}
		// Those added, the first one, and one that is ready.
		limit := addBurst + 2
		if req.Isolation != "" {
			limit += freeCircuits - 1
		}
		if n := builder.builtCount(); n > limit {
			t.Errorf("%+v: built %d circuits", req, n)
		}
	}
}

func TestRetiredCircuitFreesItsSlotAndKeepsItsStreams(t *testing.T) {
	a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
	req := Request{Host: "a.com"}
	first := assign(t, a, req)
	end := openStream(t, first)

	a.Retire(first)
	if assign(t, a, req) == first {
		t.Fatal("new stream put on a retired circuit")
	}
	if !isCircuitHealthy(first) {
		t.Fatal("retired circuit closed while it had a stream")
	}
	end()
	waitClosed(t, first)
}

func TestCircuitIsNotClosedBeforeItsStreamOpens(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPool(&mockBuilder{}, PoolConfig{Size: 1, MaxExtra: 1})
		defer p.Close()
		a := NewAssigner(p)
		alice := assign(t, a, Request{Isolation: "alice"})
		ctx, cancel := context.WithTimeout(context.Background(), minIdleGrace/2)
		defer cancel()
		if _, err := a.AssignContext(ctx, Request{Isolation: "bob"}); err == nil {
			t.Error("the circuit just given to alice was closed to make room for bob")
		}
		openStream(t, alice)()

		// Nor is it closed if it expires in the meantime.
		p = NewPool(&mockBuilder{}, PoolConfig{Size: 1})
		defer p.Close()
		a = newAssigner(p, time.Hour, time.Millisecond)
		for _, req := range []Request{{Isolation: "alice"}, {Host: "a.com"}} {
			circ := assign(t, a, req)
			age(t, a, circ, p.config.MaxAge)
			time.Sleep(time.Second) // time for many sweeps
			openStream(t, circ)()
		}
	})
}

// TestShortStreamCountsAsUse checks that a circuit is not closed to make room when a
// stream on it has just ended, even if that stream came and went between two sweeps.
func TestShortStreamCountsAsUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPool(&mockBuilder{}, PoolConfig{Size: 1, MaxExtra: 1})
		defer p.Close()
		a := newAssigner(p, idleGrace, time.Hour)
		alice := assign(t, a, Request{Isolation: "alice"})
		a.sweep() // sees no stream yet
		end := openStream(t, alice)
		a.Opened(alice)
		time.Sleep(minIdleGrace)
		end()

		start := time.Now()
		assign(t, a, Request{Isolation: "bob"})
		if d := time.Since(start); d < minIdleGrace {
			t.Errorf("the circuit was closed %v after its last stream", d)
		}
	})
}
