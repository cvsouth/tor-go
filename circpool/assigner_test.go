package circpool

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

func TestSameOriginGetsSameCircuit(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 3, GetTimeout: 5 * time.Second})
	defer p.Close()
	waitForBuilt(t, builder, 3)

	a := NewAssigner(p)

	c1, err := a.AssignCircuit("example.com")
	if err != nil {
		t.Fatalf("first assign: %v", err)
	}
	c2, err := a.AssignCircuit("example.com")
	if err != nil {
		t.Fatalf("second assign: %v", err)
	}
	if c1 != c2 {
		t.Fatal("same origin should return the same circuit")
	}
}

func TestDifferentOriginsGetDifferentCircuits(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 3, GetTimeout: 5 * time.Second})
	defer p.Close()
	waitForBuilt(t, builder, 3)

	a := NewAssigner(p)

	c1, err := a.AssignCircuit("example.com")
	if err != nil {
		t.Fatalf("assign example.com: %v", err)
	}
	c2, err := a.AssignCircuit("other.com")
	if err != nil {
		t.Fatalf("assign other.com: %v", err)
	}
	if c1 == c2 {
		t.Fatal("different origins should get different circuits when pool has capacity")
	}
}

func TestFallbackWhenPoolExhausted(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 2, GetTimeout: 5 * time.Second})
	defer p.Close()
	waitForBuilt(t, builder, 2)

	a := NewAssigner(p)

	// Assign all pool circuits to different origins.
	_, err := a.AssignCircuit("a.com")
	if err != nil {
		t.Fatalf("assign a.com: %v", err)
	}
	_, err = a.AssignCircuit("b.com")
	if err != nil {
		t.Fatalf("assign b.com: %v", err)
	}

	// Pool is exhausted; third origin should fall back to reusing a circuit.
	c3, err := a.AssignCircuit("c.com")
	if err != nil {
		t.Fatalf("assign c.com: %v", err)
	}
	if c3 == nil {
		t.Fatal("expected fallback circuit, got nil")
	}
}

func TestAssignerCleansUpExpiredMappings(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 3, GetTimeout: 5 * time.Second})
	defer p.Close()
	waitForBuilt(t, builder, 3)

	a := NewAssigner(p)

	c1, err := a.AssignCircuit("example.com")
	if err != nil {
		t.Fatalf("assign: %v", err)
	}

	// Kill the circuit.
	_ = c1.Destroy()

	// Wait for Done channel to close.
	select {
	case <-c1.Done():
	case <-time.After(time.Second):
		t.Fatal("circuit Done not closed after Destroy")
	}

	// Next assign for same origin should get a new circuit.
	c2, err := a.AssignCircuit("example.com")
	if err != nil {
		t.Fatalf("re-assign after destroy: %v", err)
	}
	if c2 == c1 {
		t.Fatal("should have gotten a new circuit after old one died")
	}
}

func TestAssignerConcurrentSafe(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 5, GetTimeout: 5 * time.Second})
	defer p.Close()
	waitForBuilt(t, builder, 5)

	a := NewAssigner(p)

	origins := []string{"a.com", "b.com", "c.com", "d.com", "e.com"}
	var wg sync.WaitGroup
	errs := make(chan error, 50)

	for i := 0; i < 50; i++ {
		wg.Add(1)
		origin := origins[i%len(origins)]
		go func(o string) {
			defer wg.Done()
			_, err := a.AssignCircuit(o)
			if err != nil {
				errs <- err
			}
		}(origin)
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent assign error: %v", err)
	}
}

func TestAssignerOnionIsolation(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 5, GetTimeout: 5 * time.Second})
	defer p.Close()
	waitForBuilt(t, builder, 5)

	a := NewAssigner(p)

	// Get a clearnet circuit.
	clearCirc, err := a.AssignCircuit("example.com")
	if err != nil {
		t.Fatalf("assign clearnet: %v", err)
	}

	// Get an onion circuit.
	onionCirc, err := a.AssignCircuit("abc123.onion")
	if err != nil {
		t.Fatalf("assign onion: %v", err)
	}

	// Onion circuit must be different from clearnet.
	if onionCirc == clearCirc {
		t.Fatal("onion circuit must not be shared with clearnet")
	}

	// Two different onion addresses must get different circuits.
	onionCirc2, err := a.AssignCircuit("def456.onion")
	if err != nil {
		t.Fatalf("assign second onion: %v", err)
	}
	if onionCirc2 == onionCirc {
		t.Fatal("different onion addresses must get different circuits")
	}

	// Same onion address should reuse the same circuit.
	onionCirc3, err := a.AssignCircuit("abc123.onion")
	if err != nil {
		t.Fatalf("re-assign same onion: %v", err)
	}
	if onionCirc3 != onionCirc {
		t.Fatal("same onion address should reuse its circuit")
	}
}

func TestAssignerRelease(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 3, GetTimeout: 5 * time.Second})
	defer p.Close()
	waitForBuilt(t, builder, 3)

	a := NewAssigner(p)

	c1, err := a.AssignCircuit("example.com")
	if err != nil {
		t.Fatalf("assign: %v", err)
	}

	a.Release("example.com")

	// After release, same origin may get a different circuit.
	c2, err := a.AssignCircuit("example.com")
	if err != nil {
		t.Fatalf("re-assign after release: %v", err)
	}
	// The circuit was returned to pool, so it might be the same or different.
	// The key thing is that the mapping was removed.
	_ = c1
	_ = c2
}

func TestAssignedCircuitsAreReplacedWhenTheyDie(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 3, GetTimeout: 5 * time.Second})
	defer p.Close()
	a := NewAssigner(p)

	origins := []string{"a.com", "b.com", "c.com"}
	dead := make(map[*circuit.Circuit]bool)
	for _, o := range origins {
		circ, err := a.AssignCircuit(o)
		if err != nil {
			t.Fatalf("assign %s: %v", o, err)
		}
		dead[circ] = true
	}
	for circ := range dead {
		_ = circ.Destroy()
	}

	// The pool refills by itself, before anybody asks for a circuit again.
	waitForBuilt(t, builder, 6)
	for _, o := range origins {
		circ, err := a.AssignCircuit(o)
		if err != nil {
			t.Fatalf("assign %s after its circuit died: %v", o, err)
		}
		if dead[circ] {
			t.Fatalf("%s was given a dead circuit", o)
		}
	}
}

// stuckBuilder builds one circuit, then blocks until stop is closed.
type stuckBuilder struct {
	mockBuilder
	stop chan struct{}
}

func (b *stuckBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	if b.builtCount() > 0 {
		<-b.stop
		return nil, nil, errors.New("stopped")
	}
	return b.mockBuilder.Build()
}

func TestWaitingOriginDoesNotBlockOthers(t *testing.T) {
	builder := &stuckBuilder{stop: make(chan struct{})}
	p := NewPool(builder, PoolConfig{Size: 2, GetTimeout: time.Minute})
	a := NewAssigner(p)
	if _, err := a.AssignCircuit("a.com"); err != nil {
		t.Fatalf("assign a.com: %v", err)
	}

	waiterDone := make(chan struct{})
	go func() {
		defer close(waiterDone)
		_, _ = a.AssignCircuit("b.com") // needs the build that is stuck
	}()
	defer func() {
		close(builder.stop)
		p.Close()
		<-waiterDone
	}()
	for start := time.Now(); ; time.Sleep(time.Millisecond) {
		if time.Since(start) > 5*time.Second {
			t.Fatal("b.com is not waiting, or holds the lock while it does")
		}
		if a.mu.TryLock() {
			waiting := len(a.waiting)
			a.mu.Unlock()
			if waiting == 1 {
				break
			}
		}
	}

	got := make(chan error, 1)
	go func() {
		_, err := a.AssignCircuit("a.com")
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("assign a.com again: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an origin with a healthy circuit waited for another origin")
	}
}

func TestMoreOriginsThanCircuitsShareWithoutTimingOut(t *testing.T) {
	builder := &mockBuilder{delay: 20 * time.Millisecond}
	p := NewPool(builder, PoolConfig{Size: 2, GetTimeout: 12 * time.Second})
	defer p.Close()
	a := NewAssigner(p)

	var mu sync.Mutex
	var wg sync.WaitGroup
	unique := make(map[*circuit.Circuit]bool)
	start := time.Now()
	for i := range 10 {
		wg.Go(func() {
			circ, err := a.AssignCircuit(fmt.Sprintf("%d.com", i))
			if err != nil {
				t.Errorf("assign %d.com: %v", i, err)
			}
			mu.Lock()
			unique[circ] = true
			mu.Unlock()
		})
	}
	wg.Wait()
	if d := time.Since(start); d > 6*time.Second {
		t.Fatalf("10 origins on 2 circuits took %v", d)
	}
	if len(unique) != 2 {
		t.Fatalf("10 origins got %d circuits, want 2", len(unique))
	}
}

func TestReleasedCircuitIsNotReused(t *testing.T) {
	builder := &mockBuilder{}
	p := NewPool(builder, PoolConfig{Size: 1, GetTimeout: 5 * time.Second})
	defer p.Close()
	a := NewAssigner(p)

	first, err := a.AssignCircuit("a.com")
	if err != nil {
		t.Fatalf("assign a.com: %v", err)
	}
	if shared, err := a.AssignCircuit("b.com"); err != nil || shared != first {
		t.Fatalf("b.com should share the only circuit (err=%v)", err)
	}

	a.Release("a.com")
	if !isCircuitHealthy(first) {
		t.Fatal("circuit destroyed while b.com still uses it")
	}
	a.Release("b.com")
	if isCircuitHealthy(first) {
		t.Fatal("circuit still open after its last origin was released")
	}
	next, err := a.AssignCircuit("c.com")
	if err != nil {
		t.Fatalf("assign c.com: %v", err)
	}
	if next == first {
		t.Fatal("c.com was given a circuit that other origins had used")
	}
}
