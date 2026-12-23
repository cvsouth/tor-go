package circpool

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

// scriptedBuilder has script decide how long the nth build takes, counted from 1,
// and whether it fails.
type scriptedBuilder struct {
	script func(n int) (time.Duration, error)

	mu       sync.Mutex
	started  []time.Time
	building int
	most     int // builds at the same time
}

func (b *scriptedBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	b.mu.Lock()
	b.started = append(b.started, time.Now())
	n := len(b.started)
	b.building++
	b.most = max(b.most, b.building)
	b.mu.Unlock()

	delay, err := b.script(n)
	time.Sleep(delay)

	b.mu.Lock()
	b.building--
	b.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	return newTestPoolCircuit(), io.NopCloser(nil), nil
}

// assignMany assigns circuits to n isolated streams at once. It returns how many
// calls failed, and how long the last one took.
func assignMany(p *Pool, n int) (failed int, took time.Duration) {
	a := NewAssigner(p)
	start := time.Now()
	errs := make(chan error)
	for i := range n {
		go func() {
			_, err := a.Assign(Request{Host: "a.com", Isolation: fmt.Sprint(i)})
			errs <- err
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			failed++
		}
	}
	return failed, time.Since(start)
}

func TestHangingBuildDoesNotHoldUpOthers(t *testing.T) {
	for hanging := 1; hanging <= 3; hanging++ {
		synctest.Test(t, func(t *testing.T) {
			builder := &scriptedBuilder{script: func(n int) (time.Duration, error) {
				if n <= hanging {
					return time.Minute, errors.New("no answer")
				}
				return time.Second, nil
			}}
			p := NewPool(builder, PoolConfig{Size: 3})
			defer p.Close()
			if failed, took := assignMany(p, 8); failed > 0 || took > 3*time.Second {
				t.Errorf("%d builds hang: %d of 8 streams got no circuit, the last after %v", hanging, failed, took)
			}
		})
	}
}

func TestNumberOfParallelBuildsIsLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &scriptedBuilder{script: func(int) (time.Duration, error) { return time.Second, nil }}
		p := NewPool(builder, PoolConfig{Size: 3})
		defer p.Close()
		if failed, took := assignMany(p, 60); failed > 0 || took > 5*time.Second {
			t.Errorf("%d of 60 streams got no circuit, the last after %v", failed, took)
		}
		time.Sleep(time.Minute)
		if builder.most > maxBuilds || builder.most < maxBuilds/2 {
			t.Errorf("%d builds at the same time, want up to %d", builder.most, maxBuilds)
		}
		if n := len(builder.started); n != 63 {
			t.Errorf("built %d circuits for 60 streams and 3 in stock", n)
		}
	})
}

func TestFailedBuildsAreNotRepeatedAllAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const outage = 40 // the first builds fail
		builder := &scriptedBuilder{script: func(n int) (time.Duration, error) {
			switch {
			case n == 1:
				return 10 * time.Minute, errors.New("no answer") // Must not stop the others
			case n <= outage:
				return 100 * time.Millisecond, errors.New("network is down")
			}
			return 100 * time.Millisecond, nil
		}}
		p := NewPool(builder, PoolConfig{Size: 3})
		defer p.Close()

		if failed, _ := assignMany(p, 20); failed != 20 {
			t.Fatalf("%d of 20 streams failed, want all", failed)
		}
		builder.mu.Lock()
		started := builder.started
		builder.mu.Unlock()
		if n := len(started); n < maxBuilds+5 || n > maxBuilds+10 {
			t.Errorf("%d builds in 30 s, want %d at once and then some more", n, maxBuilds)
		}
		for i := maxBuilds; i < len(started); i++ {
			if d := started[i].Sub(started[i-1]); d < minRetryWait-100*time.Millisecond {
				t.Errorf("build %d started %v after the one before", i+1, d)
			}
		}

		for len(started) <= outage {
			time.Sleep(maxRetryWait)
			builder.mu.Lock()
			started = builder.started
			builder.mu.Unlock()
		}
		time.Sleep(maxRetryWait)
		if failed, took := assignMany(p, 8); failed > 0 || took > time.Second {
			t.Errorf("%d of 8 streams failed after the outage, the last after %v", failed, took)
		}
	})
}

func TestClosedPoolStartsNoBuilds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &scriptedBuilder{script: func(int) (time.Duration, error) { return time.Second, nil }}
		p := NewPool(builder, PoolConfig{Size: 3})
		p.Close()
		n := len(builder.started)
		p.startBuilds() // as the filler does if it was woken just before
		time.Sleep(time.Minute)
		if got := len(builder.started); got != n {
			t.Errorf("%d builds started after Close", got-n)
		}
	})
}

// TestExtraCallGetsCircuitIfAnotherTookIts checks that a call for an extra circuit is
// still served if a plain Get takes the circuit that was built for it, so that more
// than Size circuits are in use.
func TestExtraCallGetsCircuitIfAnotherTookIts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &scriptedBuilder{script: func(int) (time.Duration, error) { return time.Second, nil }}
		p := NewPool(builder, PoolConfig{Size: 1})
		defer p.Close()
		if _, err := p.Get(); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		errs := make(chan error)
		for _, get := range []func() error{
			func() error { _, err := p.Get(); return err }, // waits first, so it is the first to wake
			func() error { _, err := p.getBefore(start.Add(20*time.Second), true); return err },
		} {
			go func() { errs <- get() }()
			synctest.Wait()
		}
		for range 2 {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("both had their circuits only after %v", d)
		}
	})
}
