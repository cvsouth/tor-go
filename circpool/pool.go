// Package circpool maintains a pool of pre-built Tor circuits ready for use.
package circpool

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

// CircuitBuilder creates a new circuit and returns the circuit plus an
// io.Closer for the underlying link (or other resources).
type CircuitBuilder interface {
	// Build creates a new circuit. It is called several times at once. Close blocks
	// until all of these calls have returned; future context support could make this
	// interruptible.
	Build() (*circuit.Circuit, io.Closer, error)
}

// PoolConfig configures the circuit pool.
type PoolConfig struct {
	Size       int           // Number of ready circuits to maintain (default 3)
	MaxAge     time.Duration // Max time a circuit waits in the pool, or is given new streams by an Assigner (default 10 minutes)
	GetTimeout time.Duration // Max time to wait for a circuit (default 30s)

	// MaxExtra limits the circuits an Assigner uses on top of Size (default 64).
	// Those are the circuits of isolated streams, and circuits that take no new
	// streams any more but still have some. An isolated stream that would exceed
	// it gets an error; streams that are already open are never cut.
	MaxExtra int

	Logger *slog.Logger // default slog.Default()
}

func (c *PoolConfig) defaults() {
	if c.Size <= 0 {
		c.Size = 3
	}
	if c.MaxAge <= 0 {
		c.MaxAge = 10 * time.Minute
	}
	if c.GetTimeout <= 0 {
		c.GetTimeout = 30 * time.Second
	}
	if c.MaxExtra <= 0 {
		c.MaxExtra = 64
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// poolEntry holds a circuit with its metadata and link closer.
type poolEntry struct {
	circ      *circuit.Circuit
	closer    io.Closer
	createdAt time.Time
}

// isHealthy returns true if the circuit takes streams and is not expired.
func (e *poolEntry) isHealthy(maxAge time.Duration) bool {
	if !e.circ.AcceptsStreams() {
		return false
	}
	if maxAge > 0 && time.Since(e.createdAt) >= maxAge {
		return false
	}
	return true
}

// destroyTimeout is how long destroy waits for the guard to take the DESTROY
// cell before it closes the link anyway.
const destroyTimeout = 2 * time.Second

// destroy tears down the circuit and closes the link. A guard that has stopped
// reading blocks the DESTROY cell for as long as the link is open, so the wait
// for it is bounded; closing the link then ends the blocked write.
func (e *poolEntry) destroy() {
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_ = e.circ.Destroy()
	}()
	timer := time.NewTimer(destroyTimeout)
	defer timer.Stop()
	select {
	case <-sent:
	case <-timer.C:
	}
	if e.closer != nil {
		_ = e.closer.Close()
	}
}

const (
	// maxBuilds is how many circuits are built at the same time. C Tor allows 32.
	// A build can take several attempts, and guards may refuse a client that has
	// them create more than about 60 circuits at once.
	maxBuilds = 16

	// After a failed build, only one new build is started at a time, with a wait
	// before each that doubles until a build succeeds.
	minRetryWait = 500 * time.Millisecond
	maxRetryWait = 5 * time.Second
)

// Pool maintains a set of pre-built circuits ready for immediate use.
//
// Close forcibly destroys all circuits, including those currently checked out
// via Get. Callers holding such circuits will see errors on subsequent
// operations. Close blocks until all builds in progress complete.
type Pool struct {
	builder      CircuitBuilder
	config       PoolConfig
	mu           sync.Mutex
	cond         *sync.Cond
	ready        []*poolEntry
	inUse        map[*circuit.Circuit]*poolEntry
	extra        map[*circuit.Circuit]*poolEntry // checked out, but not counted towards Size
	extraWaiting int                             // calls waiting for an extra circuit
	building     int                             // builds in progress
	buildErr     error                           // why the last build failed, nil if it did not
	retryWait    time.Duration                   // current wait between builds after a failure
	retryAt      time.Time                       // when the next build can start then
	closed       bool
	fillerSignal chan struct{}
	done         chan struct{}
	closeOnce    sync.Once
	wg           sync.WaitGroup
	beforeWait   func() // set by tests to run just before getBefore waits

	warnedAt time.Time // when a failed build was last logged as a warning
	warned   bool      // whether that was after the last successful build
}

// NewPool creates and starts a circuit pool. A background goroutine fills
// the pool to config.Size and replaces dead or expired circuits.
func NewPool(builder CircuitBuilder, config PoolConfig) *Pool {
	config.defaults()
	p := &Pool{
		builder:      builder,
		config:       config,
		ready:        make([]*poolEntry, 0, config.Size),
		inUse:        make(map[*circuit.Circuit]*poolEntry),
		extra:        make(map[*circuit.Circuit]*poolEntry),
		fillerSignal: make(chan struct{}, 1),
		done:         make(chan struct{}),
	}
	p.cond = sync.NewCond(&p.mu)

	// Signal filler to start initial fill.
	p.signalFiller()

	p.wg.Add(1)
	go p.filler()
	return p
}

// Get returns an available circuit, blocking up to GetTimeout if none are
// ready. Returns an error if the pool is closed or the timeout expires.
func (p *Pool) Get() (*circuit.Circuit, error) {
	entry, err := p.getBefore(time.Now().Add(p.config.GetTimeout), false)
	if err != nil {
		return nil, err
	}
	return entry.circ, nil
}

// getBefore is Get with an explicit deadline. An extra circuit does not count
// towards Size: the pool builds one more to take its place.
func (p *Pool) getBefore(deadline time.Time, extra bool) (*poolEntry, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if extra {
		p.extraWaiting++
		defer func() { p.extraWaiting-- }()
	}

	for {
		// Try to pop a healthy circuit from the ready slice.
		for len(p.ready) > 0 {
			last := len(p.ready) - 1
			entry := p.ready[last]
			p.ready = p.ready[:last]

			if entry.isHealthy(p.config.MaxAge) {
				if extra {
					p.extra[entry.circ] = entry
				} else {
					p.inUse[entry.circ] = entry
				}
				// Either there is one less in stock now, or this was the one
				// built for a call that is still waiting for an extra circuit.
				p.signalFiller()
				return entry, nil
			}

			// Unhealthy - destroy outside the lock.
			p.mu.Unlock()
			entry.destroy()
			p.signalFiller()
			p.mu.Lock()
		}

		if p.closed {
			return nil, fmt.Errorf("pool is closed")
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, timeoutError(p.buildErr)
		}

		if extra {
			p.signalFiller() // the pool may be up to Size and still have none ready
		}

		// Wait with timeout using a timer that broadcasts on expiry. It has to
		// hold the lock for that: otherwise it can fire before Wait listens, and
		// this call would sleep on.
		timer := time.AfterFunc(remaining, func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.cond.Broadcast()
		})
		if p.beforeWait != nil {
			p.beforeWait()
		}
		p.cond.Wait()
		timer.Stop()
	}
}

// timeoutError returns the error for a call that waited for a circuit in vain.
// buildErr is the reason for the last failed build, if any.
func timeoutError(buildErr error) error {
	if buildErr != nil {
		return fmt.Errorf("timeout waiting for circuit, last build failed: %w", buildErr)
	}
	return fmt.Errorf("timeout waiting for circuit")
}

// lastBuildError returns why the last build failed, or nil if it succeeded.
func (p *Pool) lastBuildError() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.buildErr
}

// Return gives a circuit back to the pool. If the circuit is still healthy
// it goes back into the ready pool; otherwise it is destroyed and the filler
// goroutine is signaled to build a replacement.
func (p *Pool) Return(circ *circuit.Circuit) {
	p.mu.Lock()
	entry, ok := p.inUse[circ]
	if !ok {
		p.mu.Unlock()
		return
	}
	delete(p.inUse, circ)

	if entry.isHealthy(p.config.MaxAge) && !p.closed {
		p.ready = append(p.ready, entry)
		p.cond.Signal()
		p.mu.Unlock()
	} else {
		p.mu.Unlock()
		p.signalFiller()
		entry.destroy()
	}
}

// detach stops counting a checked-out circuit towards Size, so that the filler
// builds a replacement while the circuit is still in use.
func (p *Pool) detach(circ *circuit.Circuit) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if entry, ok := p.inUse[circ]; ok {
		delete(p.inUse, circ)
		p.extra[circ] = entry
		p.signalFiller()
	}
}

// discard destroys a checked-out circuit, whatever its state, and has the
// filler build a replacement if needed.
func (p *Pool) discard(circ *circuit.Circuit) {
	p.mu.Lock()
	entry, ok := p.inUse[circ]
	if !ok {
		entry, ok = p.extra[circ]
	}
	delete(p.inUse, circ)
	delete(p.extra, circ)
	p.mu.Unlock()

	if ok {
		p.signalFiller()
		entry.destroy()
	}
}

// Close tears down all circuits (ready and in-use) and stops the filler.
// Close forcibly destroys all circuits, including those currently checked out
// via Get. Callers holding such circuits will see errors on subsequent
// operations. Close blocks until all builds in progress complete.
func (p *Pool) Close() {
	p.closeOnce.Do(func() {
		close(p.done)
		p.wg.Wait()

		// Take all circuits, ready and in use. We keep the maps allocated to
		// avoid races with concurrent Return calls after Close.
		p.mu.Lock()
		p.closed = true
		entries := p.ready
		p.ready = nil
		for _, m := range []map[*circuit.Circuit]*poolEntry{p.inUse, p.extra} {
			for circ, entry := range m {
				entries = append(entries, entry)
				delete(m, circ)
			}
		}
		p.cond.Broadcast()
		p.mu.Unlock()

		// Destroy them outside the lock and at the same time, because each
		// one can take up to destroyTimeout.
		var wg sync.WaitGroup
		for _, entry := range entries {
			wg.Go(entry.destroy)
		}
		wg.Wait()
	})
}

// Size returns the configured pool size.
func (p *Pool) Size() int {
	return p.config.Size
}

// ReadyCount returns the number of circuits currently in the ready queue.
func (p *Pool) ReadyCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.ready)
}

// signalFiller sends a non-blocking signal to the filler goroutine.
func (p *Pool) signalFiller() {
	select {
	case p.fillerSignal <- struct{}{}:
	default:
	}
}

// filler is the background goroutine that keeps the pool filled to config.Size.
// It blocks on fillerSignal rather than polling.
func (p *Pool) filler() {
	defer p.wg.Done()

	for {
		select {
		case <-p.done:
			return
		case <-p.fillerSignal:
		}

		p.evictExpired()
		p.startBuilds()
	}
}

// startBuilds starts a build for each circuit that the pool lacks or that a call
// waits for, unless builds fail: see minRetryWait.
func (p *Pool) startBuilds() {
	select {
	case <-p.done:
		return // Close would wait for them
	default:
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	need := max(p.config.Size-len(p.inUse), 0) + p.extraWaiting - len(p.ready) - p.building
	need = min(need, maxBuilds-p.building)
	if need > 0 && p.buildErr != nil {
		if time.Now().Before(p.retryAt) {
			return // delayRetry has set a timer
		}
		need = 1
		p.delayRetry()
	}
	for range need {
		p.building++
		p.wg.Go(p.build)
	}
}

// delayRetry sets when the next build can start if builds fail. Caller must hold
// p.mu.
func (p *Pool) delayRetry() {
	p.retryWait = min(max(2*p.retryWait, minRetryWait), maxRetryWait)
	p.retryAt = time.Now().Add(p.retryWait)
	time.AfterFunc(p.retryWait, p.signalFiller)
}

// build builds one circuit and adds it to those that are ready.
func (p *Pool) build() {
	circ, closer, err := p.builder.Build()

	p.mu.Lock()
	p.building--
	if err == nil {
		p.ready = append(p.ready, &poolEntry{circ: circ, closer: closer, createdAt: time.Now()})
		p.cond.Signal()
	}
	p.noteBuild(err)
	p.mu.Unlock()

	p.signalFiller()
}

// buildWarnInterval is how often a failed build is logged as a warning. Without a
// network every build fails, and they are retried all the time.
const buildWarnInterval = time.Minute

// noteBuild records and logs the outcome of a build. Caller must hold p.mu.
func (p *Pool) noteBuild(err error) {
	if err != nil && p.buildErr == nil {
		p.retryWait = 0
		p.delayRetry()
	}
	p.buildErr = err
	if err == nil {
		if p.warned {
			p.warned = false
			p.config.Logger.Info("pool: circuits can be built again")
		}
		return
	}
	level := slog.LevelDebug
	if time.Since(p.warnedAt) >= buildWarnInterval {
		level = slog.LevelWarn
		p.warnedAt = time.Now()
		p.warned = true
	}
	p.config.Logger.Log(context.Background(), level, "pool: build failed", "err", err)
}

// evictExpired removes and destroys expired circuits from the ready slice.
func (p *Pool) evictExpired() {
	p.mu.Lock()
	var evicted []*poolEntry
	kept := p.ready[:0]
	for _, entry := range p.ready {
		if entry.isHealthy(p.config.MaxAge) {
			kept = append(kept, entry)
		} else {
			evicted = append(evicted, entry)
		}
	}
	p.ready = kept
	p.mu.Unlock()

	for _, entry := range evicted {
		entry.destroy()
	}

	if len(evicted) > 0 {
		p.signalFiller()
	}
}
