// Package circpool maintains a pool of pre-built Tor circuits ready for use.
package circpool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"slices"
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

// ExitBuilder is a CircuitBuilder that can choose the exit of a circuit by the
// destination port. A Pool whose builder is one calls BuildExit, never Build, and
// an Assigner then puts a stream only on a circuit whose exit allows its port.
type ExitBuilder interface {
	CircuitBuilder
	// BuildExit is Build for a circuit whose exit allows the port, or both web
	// ports, 80 and 443, if the port is 0. It also returns a function that
	// reports whether the exit allows a port. It is called several times at once.
	BuildExit(port uint16) (circ *circuit.Circuit, link io.Closer, allows func(port uint16) bool, err error)
	// HasExit reports whether there is any exit that allows the port.
	HasExit(port uint16) bool
}

// PoolConfig configures the circuit pool.
type PoolConfig struct {
	Size       int           // Number of ready circuits to maintain (default 3)
	MaxAge     time.Duration // Max time after its first use that Get returns a circuit again, or an Assigner gives it new streams (default 10 minutes)
	GetTimeout time.Duration // Max time to wait for a circuit (default 90s)

	// MaxExtra limits the circuits an Assigner keeps or gets on top of Size without a
	// stream on them (default 64), such as those of isolated sessions. If there are
	// too many, it closes the one that was unused for longest, or waits until one is
	// unused. Circuits with streams do not count: there are no more of them than the
	// caller has streams, and those are never cut.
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
		c.GetTimeout = 90 * time.Second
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
	port      uint16                 // what it was built for, 0 being the web ports
	allows    func(port uint16) bool // nil if the policy of the exit is not known
	expires   time.Time              // when to give it up if nobody has used it by then
	firstUsed time.Time              // when it was first checked out, zero if it was not
}

// serves reports whether the exit allows the port, or both web ports if the port
// is 0.
func (e *poolEntry) serves(port uint16) bool {
	switch {
	case e.allows == nil:
		return true
	case port == 0:
		return e.allows(80) && e.allows(443)
	}
	return e.allows(port)
}

// isFor reports whether a call that wants a circuit for the port can get this one. One that
// was built for another port is not for it: whoever asked for that has chosen the exit, if
// few allow the port.
func (e *poolEntry) isFor(port uint16) bool {
	return (e.port == 0 || e.port == port) && e.serves(port)
}

// isHealthy returns true if the circuit takes streams and is not expired.
func (e *poolEntry) isHealthy(maxAge time.Duration) bool {
	if !e.circ.AcceptsStreams() {
		return false
	}
	if e.firstUsed.IsZero() {
		return time.Now().Before(e.expires)
	}
	return time.Since(e.firstUsed) < maxAge
}

// destroy tears down the circuit and closes the link. That takes up to a second if the
// guard has stopped reading.
func (e *poolEntry) destroy() {
	_ = e.circ.Destroy()
	if e.closer != nil {
		_ = e.closer.Close()
	}
}

const (
	// maxBuilds is how many circuits are built at the same time. C Tor allows 32.
	// A build can take several attempts, and guards may refuse a client that has
	// them create more than about 60 circuits at once.
	maxBuilds = 16

	// maxPortBuilds is the limit for a port other than the web's. If no exit for it
	// answers, there is still room to build circuits for others.
	maxPortBuilds = maxBuilds / 2

	// After a failed build, only one new build is started at a time, with a wait
	// before each that doubles until a build succeeds. Ports for which builds fail
	// take turns; those of others go on.
	minRetryWait = 500 * time.Millisecond
	maxRetryWait = 5 * time.Second
	// maxIdleRetryWait is the limit for that wait while no call waits for a circuit,
	// so that a client without a network does not keep trying for nothing.
	maxIdleRetryWait = time.Minute

	// readyTime is for how long after its last use a pool keeps circuits ready. It is
	// up to twice that, at random, so that the end does not show when the last use was.
	// C Tor does the same (nf_conntimeout_clients).
	readyTime = 30 * time.Minute
)

// demand is about the circuits that are needed for one port.
type demand struct {
	waiting  int       // calls waiting for an extra circuit
	building int       // builds in progress
	ended    int       // builds that are over
	err      error     // why the last build failed, nil if it did not
	tried    time.Time // when the last build began
}

// Pool maintains a set of pre-built circuits ready for immediate use. It replaces
// those that are used or die until it has not been used for half an hour to an hour.
// Then it closes them, and the next use has to wait for a circuit.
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
	demands      map[uint16]*demand              // by port, 0 being the web ports; that one is always there
	building     int                             // builds in progress, for all ports
	retryWait    time.Duration                   // current wait between builds after a failure
	retried      time.Time                       // when that wait began
	waiting      int                             // calls of getBefore in progress
	lastUse      time.Time                       // see noteUse
	readyFor     time.Duration                   // how long after lastUse to keep circuits ready
	spare        int                             // how many of them to keep ready even if Size are in use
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
		demands:      map[uint16]*demand{0: {}},
		fillerSignal: make(chan struct{}, 1),
		done:         make(chan struct{}),
	}
	p.cond = sync.NewCond(&p.mu)
	p.noteUse() // which starts the initial fill

	p.wg.Add(1)
	go p.filler()
	return p
}

// Get returns an available circuit, blocking up to GetTimeout if none are
// ready. Returns an error if the pool is closed or the timeout expires.
func (p *Pool) Get() (*circuit.Circuit, error) {
	p.noteUse()
	ctx, cancel := context.WithTimeout(context.Background(), p.config.GetTimeout)
	defer cancel()
	entry, err := p.getBefore(ctx, false, 0)
	if err != nil {
		return nil, err
	}
	return entry.circ, nil
}

// poolPort returns what a circuit for the port is asked from the pool with. That
// is 0 for the web ports, which every circuit that is built in advance allows, and
// for all ports if the builder does not choose exits by port.
func (p *Pool) poolPort(port uint16) uint16 {
	if _, ok := p.builder.(ExitBuilder); !ok || port == 80 || port == 443 {
		return 0
	}
	return port
}

// hasExit reports whether a circuit for the port can be built at all.
func (p *Pool) hasExit(port uint16) bool {
	exits, ok := p.builder.(ExitBuilder)
	return !ok || p.poolPort(port) == 0 || exits.HasExit(port)
}

// getBefore is Get with an explicit port, and waits until ctx is done. An extra
// circuit does not count towards Size: the pool builds one more to take its place.
// Only for an extra circuit can the port be other than 0.
func (p *Pool) getBefore(ctx context.Context, extra bool, port uint16) (*poolEntry, error) {
	// This has to hold the lock: otherwise it can run before Wait listens, and this
	// call would sleep on.
	stop := context.AfterFunc(ctx, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.cond.Broadcast()
	})
	defer stop()

	p.mu.Lock()
	defer p.mu.Unlock()
	p.waiting++
	defer func() { p.waiting-- }()

	d := p.demands[port]
	if d == nil {
		d = &demand{}
		p.demands[port] = d
	}
	if extra {
		d.waiting++
		defer func() {
			d.waiting--
			p.forgetDemand(port, d)
		}()
	}

	for {
		if entry := p.take(extra, port); entry != nil {
			return entry, nil
		}

		if p.closed {
			return nil, fmt.Errorf("pool is closed")
		}

		if err := ctx.Err(); err != nil {
			return nil, p.waitError(err, port)
		}

		// The pool may be up to Size and still have none ready, or be in a long wait
		// between builds that fail.
		p.signalFiller()

		if p.beforeWait != nil {
			p.beforeWait()
		}
		p.cond.Wait()
	}
}

// take checks out a ready circuit that allows the port. If there is none, it
// returns nil. Caller must hold p.mu.
func (p *Pool) take(extra bool, port uint16) *poolEntry {
	for i, entry := range slices.Backward(p.ready) {
		if !entry.isHealthy(p.config.MaxAge) {
			p.signalFiller() // to have it destroyed
			continue
		}
		if !entry.isFor(port) || !extra && entry.port != 0 {
			// All hosts share those that are not extra. Whoever has asked for an unusual port
			// may have chosen the exit with it.
			continue
		}
		p.ready = slices.Delete(p.ready, i, i+1)
		if entry.firstUsed.IsZero() {
			entry.firstUsed = time.Now()
		}
		if extra {
			p.extra[entry.circ] = entry
		} else {
			p.inUse[entry.circ] = entry
		}
		// Either there is one less in stock now, or this was the one built for a
		// call that is still waiting for an extra circuit.
		p.signalFiller()
		return entry
	}
	return nil
}

// takeUnclaimed waits until the builds for the port that are in progress are over. It
// returns a circuit as soon as there is one that no call waits for, or nil.
func (p *Pool) takeUnclaimed(port uint16) *poolEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.demands[port]
	if d == nil {
		d = &demand{} // the last build is over
	}
	for end := d.ended + d.building; ; p.cond.Wait() {
		if d.waiting == 0 {
			if entry := p.take(true, port); entry != nil {
				return entry
			}
		}
		if p.closed || d.ended >= end {
			return nil
		}
	}
}

// takeReady is take for a caller that does not hold p.mu and will not wait.
func (p *Pool) takeReady(port uint16) *poolEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.take(false, port)
}

// waitError returns the error for a call that waited in vain for a circuit for the
// port, until its context was done with err. Caller must hold p.mu.
func (p *Pool) waitError(err error, port uint16) error {
	d := p.demands[port]
	switch {
	case !errors.Is(err, context.DeadlineExceeded):
		return err
	case d != nil && d.err != nil:
		return fmt.Errorf("timeout waiting for circuit: last build failed: %w", d.err)
	case d != nil && d.building > 0:
		return fmt.Errorf("timeout waiting for circuit: builds in progress: %d", d.building)
	}
	return errors.New("timeout waiting for circuit")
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
		p.cond.Broadcast()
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
		// one can take a second.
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

// noteUse has the pool keep circuits ready from now on, for some time: see
// readyTime.
func (p *Pool) noteUse() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Since(p.lastUse) >= p.readyFor {
		p.readyFor = readyTime + rand.N(readyTime)
		p.signalFiller()
	}
	p.lastUse = time.Now()
}

// filler is the background goroutine that keeps the pool filled to config.Size. It
// runs when signalled, and now and then to replace circuits that have expired or died.
func (p *Pool) filler() {
	defer p.wg.Done()

	timer := time.NewTimer(sweepInterval)
	defer timer.Stop()
	for {
		select {
		case <-p.done:
			return
		case <-p.fillerSignal:
		case <-timer.C:
		}

		p.evictExpired()
		timer.Reset(p.startBuilds())
	}
}

// startBuilds starts a build for each circuit that the pool lacks or that a call
// waits for, unless builds fail: see minRetryWait. It returns how long to wait
// before calling it again, if nothing happens until then.
func (p *Pool) startBuilds() time.Duration {
	select {
	case <-p.done:
		return sweepInterval // Close would wait for them
	default:
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	var retry *demand
	var retryPort uint16
	for port, d := range p.demands {
		if port != 0 && d.waiting == 0 && d.building == 0 && time.Since(d.tried) >= readyTime {
			delete(p.demands, port) // the last build failed, but nobody asks any more
			continue
		}
		need := p.lacking(port, d)
		if need > 0 && d.err != nil {
			if retry == nil || d.tried.Before(retry.tried) {
				retry, retryPort = d, port
			}
			continue
		}
		for range need {
			p.startBuild(port, d)
		}
	}
	if retry == nil || p.building >= maxBuilds {
		return sweepInterval
	}
	if early := time.Until(p.retryAt()); early > 0 {
		return min(early, sweepInterval)
	}
	p.delayRetry()
	p.startBuild(retryPort, retry)
	return sweepInterval
}

// lacking returns how many builds to start for the port. Caller must hold p.mu.
func (p *Pool) lacking(port uint16, d *demand) int {
	need, limit := d.waiting, maxPortBuilds
	if port == 0 {
		limit = maxBuilds
		if time.Since(p.lastUse) < p.readyFor {
			need += max(p.config.Size-len(p.inUse), p.spare)
		}
	}
	for _, entry := range p.ready {
		if entry.isFor(port) {
			need--
		}
	}
	return min(need-d.building, limit-d.building, maxBuilds-p.building)
}

// startBuild starts one build for the port. Caller must hold p.mu.
func (p *Pool) startBuild(port uint16, d *demand) {
	p.building++
	d.building++
	d.tried = time.Now()
	p.wg.Go(func() { p.build(port, d) })
}

// forgetDemand removes the state of a port that nothing is left to do for. Caller
// must hold p.mu.
func (p *Pool) forgetDemand(port uint16, d *demand) {
	if port != 0 && d.waiting == 0 && d.building == 0 && d.err == nil {
		delete(p.demands, port)
	}
}

// delayRetry starts the wait before the next build, which is twice as long as the
// last one. Caller must hold p.mu.
func (p *Pool) delayRetry() {
	p.retryWait = min(max(2*p.retryWait, minRetryWait), maxIdleRetryWait)
	p.retried = time.Now()
}

// retryAt returns when that wait is over. Caller must hold p.mu.
func (p *Pool) retryAt() time.Time {
	if p.waiting > 0 {
		return p.retried.Add(min(p.retryWait, maxRetryWait))
	}
	return p.retried.Add(p.retryWait)
}

// build builds one circuit for the port and adds it to those that are ready. One that is of
// no use for the port counts as a failed build. Otherwise the next one would be started at
// once, and so on.
func (p *Pool) build(port uint16, d *demand) {
	entry, err := p.buildEntry(port)
	if err == nil && (!entry.circ.AcceptsStreams() || !entry.serves(port)) {
		entry.destroy()
		err = errors.New("the circuit takes no streams, or its exit does not allow the port")
	}

	p.mu.Lock()
	p.building--
	d.building--
	d.ended++
	if err == nil {
		// As in C Tor, it is not replaced while there still are to be some, and not all are
		// closed at the same time.
		left := max(time.Until(p.lastUse.Add(p.readyFor)), 0)
		entry.expires = time.Now().Add(left + rand.N(left/20+1))
		p.ready = append(p.ready, entry)
	}
	p.cond.Broadcast() // not every call that waits can use it
	p.noteBuild(d, err)
	p.forgetDemand(port, d)
	p.mu.Unlock()

	p.signalFiller()
}

func (p *Pool) buildEntry(port uint16) (*poolEntry, error) {
	entry := &poolEntry{port: port}
	var err error
	if exits, ok := p.builder.(ExitBuilder); ok {
		entry.circ, entry.closer, entry.allows, err = exits.BuildExit(port)
	} else {
		entry.circ, entry.closer, err = p.builder.Build()
	}
	return entry, err
}

// buildWarnInterval is how often a failed build is logged as a warning. Without a
// network every build fails, and they are retried all the time.
const buildWarnInterval = time.Minute

// noteBuild records and logs the outcome of a build. Caller must hold p.mu.
func (p *Pool) noteBuild(d *demand, err error) {
	failed := d.err != nil
	d.err = err
	if err != nil && !failed && !time.Now().Before(p.retryAt()) {
		p.retryWait = 0
		p.delayRetry()
	}
	if err == nil {
		if failed {
			p.retryWait = 0 // the network is back, so do not keep others waiting
		}
		if failed && p.warned {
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
		p.wg.Go(entry.destroy) // builds must not wait for it
	}

	if len(evicted) > 0 {
		p.signalFiller()
	}
}
