package circpool

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

// chaosBuilder builds circuits that die after a random time. Every fifth build
// fails. It checks what the assigner does with the circuits.
type chaosBuilder struct {
	t     *testing.T
	grace time.Duration // a circuit must not be closed sooner after its last use

	mu       sync.Mutex
	rng      *rand.Rand
	circuits map[*circuit.Circuit]*chaosCircuit
	closing  bool // the pool is being closed
}

// chaosUser is what the streams on a circuit must have in common.
type chaosUser struct {
	isolation string
	onion     bool
}

type chaosCircuit struct {
	user     chaosUser // of its first stream
	firstUse time.Time
	lastUse  time.Time // when it was last assigned or a stream on it ended
	ports    []uint16  // that its exit allows, nil for all
	died     bool      // by itself; the client did not close it
	closed   int       // how often its link was closed
}

func (b *chaosBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	b.mu.Lock()
	delay := time.Duration(b.rng.IntN(5)) * time.Second
	life := time.Duration(b.rng.IntN(40*60)) * time.Second
	fail := b.rng.IntN(5) == 0
	b.mu.Unlock()

	time.Sleep(delay)
	if fail {
		return nil, nil, errors.New("random failure")
	}
	circ, c := newTestPoolCircuit(), &chaosCircuit{}
	b.mu.Lock()
	b.circuits[circ] = c
	b.mu.Unlock()
	go func() {
		select {
		case <-circ.Done():
		case <-time.After(life):
			b.mu.Lock()
			c.died = true
			b.mu.Unlock()
			_ = circ.Destroy()
		}
	}()
	return circ, closerFunc(func() { b.closed(c) }), nil
}

// chaosExits is a chaosBuilder whose exits each allow some ports only.
type chaosExits struct{ *chaosBuilder }

func (b chaosExits) HasExit(port uint16) bool { return port != 6667 }

func (b chaosExits) BuildExit(port uint16) (*circuit.Circuit, io.Closer, func(uint16) bool, error) {
	circ, link, err := b.Build()
	if err != nil {
		return nil, nil, nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	allowed := []uint16{port}
	if port == 0 || b.rng.IntN(2) == 0 {
		allowed = append(allowed, 80, 443)
	}
	if b.rng.IntN(3) == 0 {
		allowed = append(allowed, 22)
	}
	b.circuits[circ].ports = allowed
	return circ, link, func(p uint16) bool { return slices.Contains(allowed, p) }, nil
}

type closerFunc func()

func (f closerFunc) Close() error { f(); return nil }

// closed checks that the client did not close a circuit too early.
func (b *chaosBuilder) closed(c *chaosCircuit) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c.closed++
	if unused := time.Since(c.lastUse); !c.died && !b.closing && unused < b.grace {
		b.t.Errorf("circuit of %+v was closed %v after its last use", c.user, unused)
	}
}

// assigned checks that a stream for req may be put on circ.
func (b *chaosBuilder) assigned(req Request, circ *circuit.Circuit) {
	user := chaosUser{req.Isolation, strings.Contains(strings.ToLower(req.Host), ".onion")}
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.circuits[circ]
	c.lastUse = time.Now()
	if c.firstUse.IsZero() {
		c.user, c.firstUse = user, time.Now()
	}
	if c.user != user {
		b.t.Errorf("stream %+v was put on a circuit of %+v", req, c.user)
	}
	if age := time.Since(c.firstUse); age >= 10*time.Minute {
		b.t.Errorf("new stream on a circuit that has been in use for %v", age)
	}
	if c.ports != nil && !user.onion && !slices.Contains(c.ports, req.Port) {
		b.t.Errorf("stream to port %d was put on a circuit whose exit allows %v", req.Port, c.ports)
	}
	if slices.Contains(req.Avoid, circ) {
		b.t.Error("stream was put on a circuit that it is to avoid")
	}
}

// use has a stream on circ for some time.
func (b *chaosBuilder) use(a *Assigner, circ *circuit.Circuit, d time.Duration) {
	id, _, err := circ.OpenStream(nil)
	if err != nil {
		return // it has just died
	}
	a.Opened(circ)
	time.Sleep(d)
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.circuits[circ]
	if !isCircuitHealthy(circ) && !c.died {
		b.t.Errorf("circuit of %+v was closed while it had a stream", c.user)
	}
	c.lastUse = time.Now()
	circ.UnregisterStream(id)
}

// open returns how many circuits the client has open that were used, and how many others.
func (b *chaosBuilder) open() (used, unused int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for circ, c := range b.circuits {
		switch {
		case !isCircuitHealthy(circ):
		case c.firstUse.IsZero():
			unused++
		default:
			used++
		}
	}
	return used, unused
}

// stream opens a random stream the way the SOCKS server does, on up to three
// circuits in turn.
func (b *chaosBuilder) stream(a *Assigner, rng *rand.Rand) {
	hosts := []string{"a.example", "b.example", "c.example", "d.example", "x.onion", "Y.onion."}
	req := Request{
		Host:      hosts[rng.IntN(len(hosts))],
		Port:      []uint16{80, 443, 22, 25, 6667}[rng.IntN(5)],
		Isolation: []string{"", "", "", "one", "two", "x.onion"}[rng.IntN(6)],
	}
	for range 3 {
		patience := a.pool.config.GetTimeout
		if rng.IntN(4) == 0 {
			patience = time.Duration(rng.IntN(5000)) * time.Millisecond
		}
		ctx, cancel := context.WithTimeout(context.Background(), patience)
		start := time.Now()
		circ, err := a.AssignContext(ctx, req)
		cancel()
		if d := time.Since(start); d > patience {
			b.t.Errorf("AssignContext took %v, want at most %v", d, patience)
		}
		if err != nil {
			return
		}
		b.assigned(req, circ)

		switch rng.IntN(16) {
		case 0:
			a.Refused(req, circ)
		case 1:
			a.Retire(circ)
		case 2: // failed for another reason
		case 12, 13:
			a.Unresolved(req, circ, rng.IntN(2) == 0)
		case 14:
			a.Unanswered(req, circ, start)
		case 15:
			a.Answered(req, circ, rng.IntN(2) == 0)
		case 3:
			a.Release(req.Host)
			return
		default:
			d := time.Duration(rng.IntN(20*60)) * time.Second >> rng.IntN(10)
			b.use(a, circ, d.Truncate(5*time.Second)) // so that many end at once
			return
		}
		req.Avoid = append(req.Avoid, circ)
	}
}

// TestAssignerChaos has many streams come and go for hours, on a clock that skips
// the waiting, while circuits die and builds fail. Whatever happens, streams that
// must be kept apart must never share a circuit.
func TestAssignerChaos(t *testing.T) {
	const size = 3
	for seed := range uint64(6) {
		synctest.Test(t, func(t *testing.T) {
			// The limit is reached all the time, sometimes, or never. Where it can be,
			// circuits without streams may have to make room for others sooner.
			maxExtra, grace := []int{2, 12, 1000}[seed%3], minIdleGrace
			if maxExtra == 1000 {
				grace = idleGrace
			}
			b := &chaosBuilder{t: t, grace: grace, rng: rand.New(rand.NewPCG(seed, 0)), circuits: make(map[*circuit.Circuit]*chaosCircuit)}
			var builder CircuitBuilder = b
			if seed%2 == 1 {
				builder = chaosExits{b}
			}
			p := NewPool(builder, PoolConfig{Size: size, MaxExtra: maxExtra, Logger: slog.New(slog.DiscardHandler)})
			a := NewAssigner(p)

			var wg sync.WaitGroup
			for worker := range uint64(20) {
				wg.Go(func() {
					rng := rand.New(rand.NewPCG(seed, worker+1))
					for range 100 {
						b.stream(a, rng)
					}
				})
			}
			wg.Wait()

			// What is no longer used must be closed, and new streams must still work.
			time.Sleep(12 * time.Minute) // a little more than MaxAge and idleGrace
			if used, _ := b.open(); used > 0 {
				t.Errorf("%d circuits are open long after the last stream on them", used)
			}
			// Some were built for streams that did not wait until the end. They are for others.
			time.Sleep(2*readyTime + readyTime/10)
			if _, unused := b.open(); unused > 0 {
				t.Errorf("%d circuits are ready long after the last stream", unused)
			}
			a.mu.Lock()
			if n := len(a.waiting); n > 0 {
				t.Errorf("%d keys are waiting for a circuit long after the last stream", n)
			}
			a.mu.Unlock()
			for _, req := range []Request{{Host: "a.example", Port: 80}, {Host: "a.example", Port: 22}, {Host: "x.onion"}, {Host: "a.example", Port: 443, Isolation: "one"}} {
				if _, err := a.Assign(req); err != nil {
					t.Errorf("afterwards: %+v: %v", req, err)
				}
			}

			b.mu.Lock()
			b.closing = true
			b.mu.Unlock()
			p.Close()
			for _, c := range b.circuits {
				if c.closed != 1 {
					t.Errorf("the link of a circuit was closed %d times", c.closed)
				}
			}
			if used, unused := b.open(); used+unused > 0 {
				t.Errorf("%d circuits are open after Close", used+unused)
			}
		})
	}
}
