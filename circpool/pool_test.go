package circpool

import (
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/link"
)

// mockBuilder implements CircuitBuilder for tests.
type mockBuilder struct {
	mu        sync.Mutex
	built     int
	failAfter int // if > 0, fail after this many builds
	failErr   error
	delay     time.Duration // artificial build delay
}

func (m *mockBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	if m.delay > 0 {
		time.Sleep(m.delay)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAfter > 0 && m.built >= m.failAfter {
		if m.failErr != nil {
			return nil, nil, m.failErr
		}
		return nil, nil, errors.New("mock build failure")
	}
	m.built++
	circ := newTestPoolCircuit()
	return circ, io.NopCloser(nil), nil
}

func (m *mockBuilder) builtCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.built
}

// newTestPoolCircuit creates a minimal circuit for pool tests.
func newTestPoolCircuit() *circuit.Circuit {
	return circuit.NewTestCircuit(0x80000001, &nopCellReader{})
}

// nopCellReader blocks forever (circuit won't read cells in pool tests).
type nopCellReader struct{}

func (n *nopCellReader) ReadCell() (cell.Cell, error) {
	select {} //nolint:gosimple // intentional block forever
}

func TestPoolStartsWithNCircuits(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 3})
	defer p.Close()

	// Wait for pool to fill.
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatalf("pool did not fill: built=%d, want 3", builder.builtCount())
		default:
		}
		if builder.builtCount() >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if builder.builtCount() != 3 {
		t.Fatalf("expected 3 circuits built, got %d", builder.builtCount())
	}
}

func TestPoolGetAndReturn(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 2})
	defer p.Close()

	// Wait for pool to fill.
	waitForBuilt(t, builder, 2)

	circ, err := p.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if circ == nil {
		t.Fatal("Get returned nil circuit")
	}

	// Return it.
	p.Return(circ)

	// Should be able to get it again.
	circ2, err := p.Get()
	if err != nil {
		t.Fatalf("Get after Return: %v", err)
	}
	if circ2 == nil {
		t.Fatal("Get after Return returned nil")
	}
}

func TestPoolGetBlocksWhenEmpty(t *testing.T) {
	// Builder with delay so pool starts empty.
	builder := &mockBuilder{delay: 200 * time.Millisecond}
	p := NewPool(builder, PoolConfig{Size: 1, GetTimeout: 2 * time.Second})
	defer p.Close()

	start := time.Now()
	circ, err := p.Get()
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if circ == nil {
		t.Fatal("Get returned nil")
	}
	if elapsed < 100*time.Millisecond {
		t.Fatalf("Get returned too quickly (%v), expected to block", elapsed)
	}
}

func TestPoolGetTimesOut(t *testing.T) {
	// Builder that always fails - pool never fills.
	builder := &mockBuilder{failAfter: 0, failErr: errors.New("always fail")}
	builder.failAfter = 1
	builder.built = 1 // already at limit

	p := NewPool(builder, PoolConfig{Size: 1, GetTimeout: 100 * time.Millisecond})
	defer p.Close()

	start := time.Now()
	_, err := p.Get()
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed < 80*time.Millisecond {
		t.Fatalf("Get returned too quickly (%v), expected timeout", elapsed)
	}
}

func TestPoolGetTimesOutWhenTimerFiresEarly(t *testing.T) {
	// The builder is stuck, so that only the timeout can end the wait.
	builder := &stuckBuilder{stop: make(chan struct{})}
	builder.tries.Store(1)
	p := NewPool(builder, PoolConfig{Size: 1, GetTimeout: time.Millisecond})
	defer p.Close()
	defer close(builder.stop)
	p.beforeWait = func() { time.Sleep(20 * time.Millisecond) } // the timer fires now

	got := make(chan error, 1)
	go func() {
		_, err := p.Get()
		got <- err
	}()
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("expected timeout error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Get is still waiting long after its timeout")
	}
}

func TestPoolRebuildsOnCircuitDeath(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 2})
	defer p.Close()

	waitForBuilt(t, builder, 2)

	// Get a circuit and destroy it, then return it.
	circ, err := p.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	_ = circ.Destroy()
	p.Return(circ)

	// Pool should rebuild. Wait for builder to have built more than 2.
	waitForBuilt(t, builder, 3)
}

func TestPoolRotatesAfterMaxAge(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{
		Size:   1,
		MaxAge: 100 * time.Millisecond,
	})
	defer p.Close()

	used, err := p.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	p.Return(used)

	// Wait for the circuit to expire.
	time.Sleep(200 * time.Millisecond)

	// Get should return a new circuit (the expired one should be replaced).
	circ, err := p.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if circ == nil || circ == used {
		t.Fatal("Get returned no new circuit")
	}

	// Builder should have built more than 1 circuit (the expired one was replaced).
	if builder.builtCount() < 2 {
		t.Fatalf("expected at least 2 builds (rotation), got %d", builder.builtCount())
	}
}

func TestPoolCloseClean(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 3})

	waitForBuilt(t, builder, 3)

	p.Close()

	// Get after close should fail.
	_, err := p.Get()
	if err == nil {
		t.Fatal("expected error on Get after Close")
	}

	// Second close should not panic.
	p.Close()
}

func TestPoolConcurrentGetReturn(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 5, GetTimeout: 5 * time.Second})
	defer p.Close()

	waitForBuilt(t, builder, 5)

	var wg sync.WaitGroup
	var gets atomic.Int32

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			circ, err := p.Get()
			if err != nil {
				return // pool may be under pressure, that's fine
			}
			gets.Add(1)
			time.Sleep(5 * time.Millisecond) // simulate usage
			p.Return(circ)
		}()
	}

	wg.Wait()
	if gets.Load() == 0 {
		t.Fatal("no successful Gets in concurrent test")
	}
}

func TestPoolBuildFailureDoesNotCrash(t *testing.T) {
	// Builder that fails on every attempt.
	builder := &mockBuilder{
		failAfter: 1,
		built:     1, // already at limit, will fail on every Build call
		failErr:   errors.New("build broken"),
	}

	p := NewPool(builder, PoolConfig{Size: 2, GetTimeout: 100 * time.Millisecond})
	defer p.Close()

	// Should not crash. Get should timeout.
	_, err := p.Get()
	if err == nil {
		t.Fatal("expected timeout error when builder always fails")
	}
}

// waitForBuilt polls until builder.builtCount() >= n.
func waitForBuilt(t *testing.T, builder *mockBuilder, n int) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatalf("timeout waiting for %d circuits to be built (got %d)", n, builder.builtCount())
		default:
		}
		if builder.builtCount() >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitFor polls until cond is true.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for start := time.Now(); !cond(); time.Sleep(time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatalf("timeout waiting for %s", what)
		}
	}
}

// Verify that the mock creates circuits with working Done channels.
func TestMockCircuitDone(t *testing.T) {
	circ := newTestPoolCircuit()
	select {
	case <-circ.Done():
		t.Fatal("circuit should not be done yet")
	default:
	}

	_ = circ.Destroy()

	select {
	case <-circ.Done():
	case <-time.After(time.Second):
		t.Fatal("circuit Done not closed after Destroy")
	}
}

// mockCloser tracks whether Close was called.
type mockCloser struct {
	closed atomic.Bool
}

func (m *mockCloser) Close() error {
	m.closed.Store(true)
	return nil
}

// closerBuilder returns mockClosers to verify they get closed.
type closerBuilder struct {
	mu      sync.Mutex
	closers []*mockCloser
}

func (cb *closerBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	circ := newTestPoolCircuit()
	mc := &mockCloser{}
	cb.mu.Lock()
	cb.closers = append(cb.closers, mc)
	cb.mu.Unlock()
	return circ, mc, nil
}

func TestPoolReturnAfterClose(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 2})

	waitForBuilt(t, builder, 2)

	circ, err := p.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	p.Close()

	// Return after Close should not panic (tests that inUse map is not nil).
	p.Return(circ)
}

func TestPoolReturnUnknownCircuit(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 1})
	defer p.Close()

	waitForBuilt(t, builder, 1)

	// Return a circuit that was never checked out.
	unknown := newTestPoolCircuit()
	p.Return(unknown) // should not panic
}

func TestPoolFillerCountsInUse(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 2, GetTimeout: 2 * time.Second})
	defer p.Close()

	waitForBuilt(t, builder, 2)

	// Get both circuits (both now in-use).
	c1, err := p.Get()
	if err != nil {
		t.Fatalf("Get 1: %v", err)
	}
	c2, err := p.Get()
	if err != nil {
		t.Fatalf("Get 2: %v", err)
	}

	// The filler should NOT build more circuits because in-use count
	// is included in the deficit calculation: need = Size - ready - inUse.
	time.Sleep(100 * time.Millisecond)
	if builder.builtCount() != 2 {
		t.Fatalf("expected exactly 2 builds (in-use circuits count), got %d", builder.builtCount())
	}

	p.Return(c1)
	p.Return(c2)
}

// useAll checks out as many circuits as the pool has, and returns them.
func useAll(t *testing.T, p *Pool) {
	t.Helper()
	var used []*circuit.Circuit
	for range p.Size() {
		circ, err := p.Get()
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		used = append(used, circ)
	}
	for _, circ := range used {
		p.Return(circ)
	}
}

func TestPoolSignalFillerOnEviction(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{
		Size:       2,
		MaxAge:     50 * time.Millisecond,
		GetTimeout: 5 * time.Second,
	})
	defer p.Close()

	waitForBuilt(t, builder, 2)
	useAll(t, p)

	// Wait for circuits to expire, then Get should trigger eviction + rebuild.
	time.Sleep(100 * time.Millisecond)

	circ, err := p.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if circ == nil {
		t.Fatal("Get returned nil")
	}

	// Builder should have built replacements.
	if builder.builtCount() < 3 {
		t.Fatalf("expected at least 3 builds after eviction, got %d", builder.builtCount())
	}
}

func TestPoolCloseDestroysAllCircuits(t *testing.T) {
	cb := &closerBuilder{}
	p := NewPool(cb, PoolConfig{Size: 3})

	// Wait for pool to fill.
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("timeout waiting for pool to fill")
		default:
		}
		cb.mu.Lock()
		n := len(cb.closers)
		cb.mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Get one circuit (so it's in-use, not ready).
	circ, err := p.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	_ = circ // just holding it

	p.Close()

	// All closers should have been called.
	cb.mu.Lock()
	defer cb.mu.Unlock()
	for i, mc := range cb.closers {
		if !mc.closed.Load() {
			t.Errorf("closer %d was not closed", i)
		}
	}
}

// stalledLink is a link to a guard that has stopped reading: a write blocks
// until the link is closed.
type stalledLink struct {
	closed chan struct{}
	once   sync.Once
}

func (l *stalledLink) Write([]byte) (int, error) {
	<-l.closed
	return 0, io.ErrClosedPipe
}

func (l *stalledLink) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

type stalledBuilder struct{ mockBuilder }

func (b *stalledBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	circ, _, err := b.mockBuilder.Build()
	l := &stalledLink{closed: make(chan struct{})}
	circ.Link = &link.Link{Writer: cell.NewWriter(l)}
	return circ, l, err
}

func TestPoolCloseWhenGuardsStopReading(t *testing.T) {
	builder := &stalledBuilder{}
	p := NewPool(builder, PoolConfig{Size: 3})
	waitForBuilt(t, &builder.mockBuilder, 3)
	circ, err := p.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	closed := make(chan struct{})
	go func() {
		p.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close is stuck on a circuit whose guard does not read")
	}
	select {
	case <-circ.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("circuit still open after Close")
	}
}

// TestDestroyDoesNotDelayBuilds checks that a new circuit is not built only after the guards
// have been told that old ones are over. That takes a while if they do not read.
func TestDestroyDoesNotDelayBuilds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const maxAge = sweepInterval / 2 // so that nothing but Get finds out that they are old
		p := NewPool(&stalledBuilder{}, PoolConfig{Size: 3, MaxAge: maxAge})
		defer p.Close()
		useAll(t, p)
		time.Sleep(maxAge)
		start := time.Now()
		if _, err := p.Get(); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took > 0 {
			t.Errorf("Get took %v", took)
		}
	})
}

// flakyBuilder fails until it is told that the network is back.
type flakyBuilder struct {
	mockBuilder
	tries atomic.Int32
	up    atomic.Bool
}

func (b *flakyBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	b.tries.Add(1)
	if !b.up.Load() {
		return nil, nil, errors.New("network is down")
	}
	return b.mockBuilder.Build()
}

// syncBuffer is a log destination that can be read while it is written to.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestPoolSaysWhyThereAreNoCircuits(t *testing.T) {
	var log syncBuffer
	builder := &flakyBuilder{}
	p := NewPool(builder, PoolConfig{
		Size:       1,
		GetTimeout: 100 * time.Millisecond,
		Logger:     slog.New(slog.NewTextHandler(&log, nil)),
	})
	defer p.Close()
	a := NewAssigner(p)

	waitFor(t, "a build to fail", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.demands[0].err != nil
	})

	// Two hosts, so that one gets the error from the pool and the other while
	// it waits for the first.
	var wg sync.WaitGroup
	for _, origin := range []string{"a.example", "b.example"} {
		wg.Go(func() {
			if _, err := a.AssignCircuit(origin); err == nil || !strings.Contains(err.Error(), "network is down") {
				t.Errorf("error does not say why there is no circuit: %v", err)
			}
		})
	}
	wg.Wait()
	waitFor(t, "more builds to fail", func() bool { return builder.tries.Load() >= 3 })
	if n := strings.Count(log.String(), "network is down"); n != 1 {
		t.Errorf("failure logged %d times, want once:\n%s", n, log.String())
	}

	builder.up.Store(true)
	waitFor(t, "a circuit", func() bool { return p.ReadyCount() == 1 })
	if _, err := a.AssignCircuit("a.example"); err != nil {
		t.Errorf("assign after the network came back: %v", err)
	}
	if strings.Contains(log.String(), "example") {
		t.Errorf("destination in the log:\n%s", log.String())
	}
	if !strings.Contains(log.String(), "built again") {
		t.Errorf("recovery not logged:\n%s", log.String())
	}
}
