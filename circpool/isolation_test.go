package circpool

import (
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
	a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
	req := Request{Host: "a.com"}
	first := assign(t, a, req)
	end := openStream(t, first)

	age(t, a, first, 9*time.Minute)
	if assign(t, a, req) != first {
		t.Error("circuit replaced after 9 minutes")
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
}

func TestUnusedCircuitIsClosedAfterMaxAge(t *testing.T) {
	a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
	for _, req := range []Request{{Host: "a.com"}, {Host: "a.com", Isolation: "alice"}} {
		circ := assign(t, a, req)
		age(t, a, circ, 10*time.Minute)
		waitClosed(t, circ)
	}
}

func TestIsolatedCircuitIsKeptWhileInUse(t *testing.T) {
	a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 1})
	req := Request{Host: "a.com", Isolation: "alice"}
	circ := assign(t, a, req)

	// Used again and again, and then for one long download.
	for range 3 {
		age(t, a, circ, 9*time.Minute)
		if assign(t, a, req) != circ {
			t.Fatal("the session of an application was moved to another circuit")
		}
	}
	end := openStream(t, circ)
	age(t, a, circ, time.Hour)
	if assign(t, a, req) != circ {
		t.Fatal("a session with an open stream was moved to another circuit")
	}
	end()
	age(t, a, circ, time.Hour)
	waitClosed(t, circ)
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
			_, err := p.getBefore(time.Now().Add(5*time.Second), extra, 0)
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

func TestIsolatedCircuitsAreLimited(t *testing.T) {
	builder := &mockBuilder{}
	a := testAssigner(t, builder, PoolConfig{Size: 1, MaxExtra: 2})
	alice := assign(t, a, Request{Isolation: "alice"})
	endAlice := openStream(t, alice)
	bob := assign(t, a, Request{Isolation: "bob"})
	defer openStream(t, bob)()

	if _, err := a.Assign(Request{Isolation: "carol"}); err == nil {
		t.Fatal("a third isolated circuit was allowed")
	}
	assign(t, a, Request{Host: "a.com"}) // streams without isolation still work

	endAlice()
	carol := assign(t, a, Request{Isolation: "carol"})
	if carol == alice || carol == bob {
		t.Fatal("carol was given a circuit of somebody else")
	}
	waitClosed(t, alice)
	if !isCircuitHealthy(bob) {
		t.Fatal("a circuit with a stream was closed to make room")
	}
}

func TestRefusedHostMovesAndOthersStay(t *testing.T) {
	a := testAssigner(t, &mockBuilder{}, PoolConfig{Size: 2})
	hostA, hostB, hostC := Request{Host: "a.com"}, Request{Host: "b.com"}, Request{Host: "c.com"}
	first, second := assign(t, a, hostA), assign(t, a, hostB)

	a.Refused(hostA, first)
	if got := assign(t, a, hostA); got != second {
		t.Error("a.com should share the circuit that has not refused it")
	}
	if got := assign(t, a, hostC); got != first {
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
			if tt.resolvable {
				a.mu.Lock()
				a.additions = 0 // the limit is not for exits that are proven to be bad
				a.mu.Unlock()
			}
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

func TestNamesThatDoNotExistDoNotReplaceCircuitsForEver(t *testing.T) {
	builder := &mockBuilder{}
	a := testAssigner(t, builder, PoolConfig{Size: 1})
	for i := range 10 * addBurst {
		req := Request{Host: fmt.Sprintf("missing%d.com", i)}
		a.Unresolved(req, assign(t, a, req), false)
	}
	if n := builder.builtCount(); n > addBurst+2 { // the first one, and one that is ready
		t.Errorf("built %d circuits", n)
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
	p := NewPool(&mockBuilder{}, PoolConfig{Size: 1, MaxExtra: 3, GetTimeout: 5 * time.Second})
	t.Cleanup(p.Close)
	a := newAssigner(p, idleGrace, time.Hour)
	request := func(session string) Request { return Request{Host: "a.com", Isolation: session} }

	busy := assign(t, a, request("busy"))
	defer openStream(t, busy)()
	retired := assign(t, a, request("retired"))
	a.Retire(retired)
	recent := assign(t, a, request("recent"))
	if _, err := a.Assign(request("early")); err == nil {
		t.Fatal("a circuit was closed that had only just been assigned")
	}

	age(t, a, recent, minIdleGrace)
	quiet(t, a, retired, minIdleGrace+time.Second)
	assign(t, a, request("new"))
	waitClosed(t, retired)
	if !isCircuitHealthy(recent) || !isCircuitHealthy(busy) {
		t.Fatal("closed more than the circuit that was unused for longest")
	}
	assign(t, a, request("newer"))
	waitClosed(t, recent)
	if _, err := a.Assign(request("one too many")); err == nil {
		t.Error("exceeded the limit")
	}
	if !isCircuitHealthy(busy) {
		t.Error("closed a circuit with a stream on it")
	}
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
	p := NewPool(&mockBuilder{}, PoolConfig{Size: 1, MaxExtra: 1, GetTimeout: 5 * time.Second})
	defer p.Close()
	a := newAssigner(p, time.Hour, time.Millisecond)
	alice := assign(t, a, Request{Isolation: "alice"})
	shared := assign(t, a, Request{Host: "a.com"})
	if _, err := a.Assign(Request{Isolation: "bob"}); err == nil {
		t.Error("the circuit just given to alice was closed to make room for bob")
	}
	age(t, a, alice, 10*time.Minute)
	age(t, a, shared, 10*time.Minute)
	time.Sleep(50 * time.Millisecond) // time for many sweeps
	openStream(t, alice)()
	openStream(t, shared)()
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

		if _, err := a.Assign(Request{Isolation: "bob"}); err == nil {
			t.Error("the circuit was closed right after its last stream")
		}
		time.Sleep(minIdleGrace)
		assign(t, a, Request{Isolation: "bob"})
	})
}
