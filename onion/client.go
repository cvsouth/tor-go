package onion

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/stream"
)

const (
	// circuitReuse is how long after its last new stream a rendezvous circuit is
	// given more, and stays open without any. As in C Tor (MaxCircuitDirtiness),
	// each stream starts this time again, because a rendezvous is expensive for
	// the service and the network too.
	circuitReuse = 10 * time.Minute
	// maxUnused is how many services without open streams a Client remembers. How
	// many have open streams is up to the caller.
	maxUnused = 64
	// attemptGrace is how long an attempt to connect to a service goes on when nobody
	// waits for it any more. Those who give up often try again at once, as a browser does
	// when the user reloads a page, and need not start from the beginning then. In this
	// time, an attempt hardly begins more circuits than the three of its start. There can
	// be maxUnused such attempts.
	attemptGrace = 2 * time.Second
)

// Client connects to onion services. It keeps the descriptor and the rendezvous
// circuit of a service for the next connections to it, in memory only.
type Client struct {
	// SecondLink, if set, reports whether the guard may count two connections from this
	// client, as link.Links.MayBeSecond does. A guard limits how many circuits such a
	// client can create, and the Client then keeps within that. It must not call the
	// Client. Set it before the first call of Connect.
	SecondLink func() bool

	// ClientKey, if set, returns the client's X25519 key for a service with client
	// authorization, or nil if there is none. It is called with the public key from the
	// service's address, as DecodeOnion returns it, each time such a service is looked
	// up. The key is for the streams of all isolation tokens. It must not call the Client.
	// Set it before the first call of Connect.
	ClientKey func(service [32]byte) *ecdh.PrivateKey

	builder   CircuitBuilder
	consensus func() *directory.Consensus
	logger    *slog.Logger
	reuse     time.Duration // circuitReuse, or 0 to give each stream a circuit of its own
	builds    buildQueue
	ctx       context.Context
	cancel    context.CancelFunc // Called by Close, with mu held

	mu       sync.Mutex
	services map[serviceKey]*service
}

// serviceKey says which streams share what a Client knows about a service. That
// includes the descriptor: a service could give each client that fetches it a
// different one, and so recognise streams that share it.
type serviceKey struct {
	pubkey    [32]byte
	isolation string
}

// service is what a Client knows about a service. Client.mu guards it.
type service struct {
	desc    *ConnectResult // For the next attempt to begin with; nil if it has to fetch one
	circuit *sharedCircuit // Takes new streams; nil if there is none
	lastUse time.Time      // When a stream was last put on circuit
}

// sharedCircuit is a rendezvous circuit and its use by streams.
type sharedCircuit struct {
	service *service
	ready   chan struct{} // Closed when the rendezvous is over and built or err is set
	built   *BuiltCircuit
	err     error
	giveUp  context.CancelFunc // Ends the rendezvous, and closes built if it is set

	// Guarded by Client.mu.
	streams     int         // Those open and those waiting for the circuit
	unanswered  time.Time   // When a caller first left without the service's answer; zero after an answer
	left        time.Time   // When there was last a stream
	lingerUntil time.Time   // Until then, the service may not have got all data of a stream
	closing     bool        // settle has closed it, or left that to lingering
	expiry      *time.Timer // Calls settle again; nil until the circuit first had no streams
}

// NewClient returns a Client that builds its circuits with builder. It calls
// consensus for the current consensus each time it connects to a service. That can wait
// for a new one, which counts towards the time that the connection may take.
func NewClient(builder CircuitBuilder, consensus func() *directory.Consensus, logger *slog.Logger) *Client {
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		ctx:       ctx,
		cancel:    cancel,
		builder:   builder,
		consensus: consensus,
		logger:    logger,
		reuse:     circuitReuse,
		services:  make(map[serviceKey]*service),
	}
	c.builds.limited = func() bool { return c.SecondLink != nil && c.SecondLink() }
	return c
}

// errClientClosed is what Connect returns after Close.
var errClientClosed = fmt.Errorf("onion client is closed: %w", net.ErrClosed)

// errTimeUp is why an attempt to connect to a service ended that took connectTimeout.
var errTimeUp = fmt.Errorf("gave up after %v", connectTimeout)

// Close closes the circuits that no stream uses, and ends all calls of Connect with
// an error that wraps net.ErrClosed. It does not wait.
//
// Streams that are open go on, and it is up to the caller to close them. A circuit is
// closed with its last stream. But a circuit on which the caller closed a stream less
// than 2 minutes ago stays open for another 2 minutes, because the service may not have
// received all of an upload yet. If the program ends sooner, that can be lost.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancel()
	for _, s := range c.services {
		if s.circuit != nil {
			c.settle(s.circuit)
		}
	}
}

// Connect opens a stream to a port of an onion service. Streams to the same
// service share a circuit if they have the same isolation token. Those with
// different tokens share nothing that would let the service link them.
func (c *Client) Connect(address string, port uint16, isolation string) (io.ReadWriteCloser, error) {
	return c.ConnectContext(context.Background(), address, port, isolation)
}

// ConnectContext is Connect for a caller that may stop waiting sooner, when ctx is done.
// The attempt to reach the service then ends too, unless others wait for it or ask for the
// same service within 2 seconds. ctx has no influence on a stream that is open.
func (c *Client) ConnectContext(ctx context.Context, address string, port uint16, isolation string) (io.ReadWriteCloser, error) {
	conn, err := c.connectStream(ctx, address, port, isolation)
	if err != nil && c.ctx.Err() != nil {
		return nil, errClientClosed
	}
	return conn, err
}

func (c *Client) connectStream(ctx context.Context, address string, port uint16, isolation string) (io.ReadWriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err // so that no circuit is built for nothing
	}
	pubkey, err := DecodeOnion(address)
	if err != nil {
		return nil, fmt.Errorf("decode .onion address: %w", err)
	}
	key := serviceKey{pubkey, isolation}
	deadline := time.Now().Add(connectTimeout)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	defer context.AfterFunc(c.ctx, cancel)()

	for retried := false; ; retried = true {
		circ, err := c.circuit(ctx, key)
		for errors.Is(err, errTimeUp) && time.Now().Before(deadline) {
			// That attempt had begun before this connection, which has time for another.
			circ, err = c.circuit(ctx, key)
		}
		if err != nil {
			return nil, err
		}
		c.logger.Debug("opening stream to onion service", "port", port)
		s, err := within(ctx, func() (*stream.Stream, error) {
			return beginStream(ctx, circ.built.Circuit, port, retried)
		}, func(s *stream.Stream) { _ = s.Close() })
		var end *stream.EndError
		refused := errors.As(err, &end)
		silent := c.noteAnswer(circ, err == nil || refused)
		if err == nil {
			return &onionStream{Stream: s, release: func(ended bool) { c.release(circ, !ended) }}, nil
		}

		timeUp := ctx.Err() != nil // The service may have had no time to answer
		if !refused && !timeUp || silent {
			c.retire(circ) // The circuit is dead, or the service or link is silent
		}
		c.release(circ, false)
		if refused || timeUp || retried {
			return nil, fmt.Errorf("stream begin: %w", err)
		}
	}
}

// beginStream opens a stream on the circuit to a service. The circuit may be dead
// without a sign of it, so the first attempt ends in time for another one. That one waits
// for as long as ctx allows, as C Tor does: the server behind the service may be slow.
func beginStream(ctx context.Context, circ *circuit.Circuit, port uint16, retried bool) (*stream.Stream, error) {
	if !retried {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, beginTimeout)
		defer cancel()
	}
	// Per rend-spec-v3 the address is left empty: services look only at the port.
	return stream.BeginContext(ctx, circ, fmt.Sprintf(":%d", port))
}

// noteAnswer notes whether the service has answered a stream on circ. It returns whether
// the circuit seems to be dead, because callers have left without an answer for beginTimeout.
// Each of them alone may have left too soon to tell.
func (c *Client) noteAnswer(circ *sharedCircuit, answered bool) (silent bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if answered {
		circ.unanswered = time.Time{}
		return false
	}
	if circ.unanswered.IsZero() {
		circ.unanswered = time.Now()
	}
	return time.Since(circ.unanswered) >= beginTimeout
}

// circuit returns the circuit to a service for one more stream, which counts as
// being on it until release is called. If there is none, all calls wait for the
// same new one.
func (c *Client) circuit(ctx context.Context, key serviceKey) (*sharedCircuit, error) {
	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		return nil, errClientClosed
	}
	s := c.services[key]
	if s == nil {
		s = &service{}
		c.services[key] = s
	}
	circ := s.circuit
	if circ != nil && circ.built != nil && (time.Since(s.lastUse) >= c.reuse || !circ.built.Circuit.AcceptsStreams()) {
		s.circuit = nil // It gets no more streams. Those it has go on.
		c.settle(circ)
		circ = nil
	}
	began := time.Now()
	isNew := circ == nil
	if isNew {
		attempt, giveUp := context.WithCancel(context.Background())
		circ = &sharedCircuit{service: s, ready: make(chan struct{}), giveUp: giveUp}
		s.circuit = circ
		go c.connect(attempt, key, circ, s.desc)
		s.desc = nil // It gets one attempt, see keep
	}
	circ.streams++
	s.lastUse = time.Now()
	c.mu.Unlock()

	select {
	case <-circ.ready:
		return circ, circ.err
	case <-ctx.Done():
	}
	if isNew && time.Since(began) >= connectTimeout {
		// The attempt ends at the same time, and knows the reason.
		select {
		case <-circ.ready:
			return circ, circ.err
		case <-time.After(time.Second):
		}
	}
	c.release(circ, false)
	return nil, fmt.Errorf("no connection to the onion service yet: %w", ctx.Err())
}

// keep has the next attempt to connect to s begin with desc, which was just fetched or has
// just led to the service. It gets no second attempt, even if the first is given up early:
// nobody knows then whether its introduction points are slow or gone. Fetching a good
// descriptor again usually takes a second. But with one whose introduction points are gone,
// callers with little patience would never get to the service.
func (c *Client) keep(s *service, desc *ConnectResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s.desc = desc
}

// connect makes circ ready, unless ctx ends first, which circ.giveUp does. known is the
// descriptor from an earlier attempt, if there was one.
func (c *Client) connect(ctx context.Context, key serviceKey, circ *sharedCircuit, known *ConnectResult) {
	built, err := c.rendezvous(ctx, key, circ, known)

	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(circ.ready)
	if err != nil {
		circ.err = err
		s := circ.service
		if s.circuit == circ {
			s.circuit, s.desc = nil, nil
		}
		// If nobody waited any more, there can be a descriptor or another attempt.
		if s.circuit == nil && s.desc == nil && c.services[key] == s {
			delete(c.services, key)
		}
		return
	}
	circ.built = built
	go func() {
		<-built.Circuit.Done()
		c.retire(circ)
	}()
	c.settle(circ)
	c.forgetUnused()
}

// release ends the use of a circuit by one stream. linger is whether data of the
// stream can still be on its way to the service.
func (c *Client) release(circ *sharedCircuit, linger bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	circ.streams--
	circ.left = time.Now()
	if linger {
		circ.lingerUntil = time.Now().Add(circuitLinger)
	}
	c.settle(circ)
	c.forgetUnused()
}

// retire stops a circuit from being given new streams.
func (c *Client) retire(circ *sharedCircuit) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if circ.service.circuit == circ {
		circ.service.circuit = nil
	}
	c.settle(circ)
}

// settle closes a circuit that has no streams and will get no more, or comes back
// to it when that is the case. If the circuit is not there yet, it ends the attempt to
// connect. Caller must hold c.mu.
func (c *Client) settle(circ *sharedCircuit) {
	if circ.streams > 0 || circ.closing {
		return
	}
	if s := circ.service; s.circuit == circ {
		end := s.lastUse.Add(c.reuse)
		if circ.built == nil {
			end = circ.left.Add(attemptGrace)
		}
		if wait := time.Until(end); wait > 0 && c.ctx.Err() == nil {
			if circ.expiry != nil {
				circ.expiry.Reset(wait)
				return
			}
			circ.expiry = time.AfterFunc(wait, func() {
				c.mu.Lock()
				defer c.mu.Unlock()
				c.settle(circ)
			})
			return
		}
		s.circuit = nil
	}

	circ.closing = true
	if circ.expiry != nil {
		circ.expiry.Stop()
	}
	switch {
	case circ.built == nil:
		circ.giveUp()
	case time.Now().Before(circ.lingerUntil):
		lingering.add(circ.built)
	default:
		go func() { _ = circ.built.LinkCloser.Close() }() // May block
	}
}

// forgetUnused limits how many services without open streams are remembered, by
// dropping those that were used least recently. Services that nobody waits for any more
// have a limit of their own, so that they do not take the place of others. Caller must
// hold c.mu.
func (c *Client) forgetUnused() {
	var unused, left []serviceKey
	for key, s := range c.services {
		switch circ := s.circuit; {
		case circ == nil || circ.built != nil && circ.streams == 0:
			unused = append(unused, key)
		case circ.streams == 0:
			left = append(left, key)
		}
	}
	c.forgetOldest(unused)
	c.forgetOldest(left)
}

// forgetOldest drops all but maxUnused of the services, of which none has streams. Caller
// must hold c.mu.
func (c *Client) forgetOldest(unused []serviceKey) {
	if len(unused) <= maxUnused {
		return
	}
	slices.SortFunc(unused, func(a, b serviceKey) int {
		return c.services[a].lastUse.Compare(c.services[b].lastUse)
	})
	for _, key := range unused[:len(unused)-maxUnused] {
		s := c.services[key]
		delete(c.services, key)
		if circ := s.circuit; circ != nil {
			s.circuit = nil
			c.settle(circ)
		}
	}
}

// rendezvous builds a circuit to the service of circ. It takes no longer than
// connectTimeout.
func (c *Client) rendezvous(ctx context.Context, key serviceKey, circ *sharedCircuit, known *ConnectResult) (*BuiltCircuit, error) {
	timer := time.AfterFunc(connectTimeout, circ.giveUp)
	// ctx is not a child of c.ctx: once this has succeeded, it must not end, or the
	// circuit would be closed under its streams.
	detach := context.AfterFunc(c.ctx, circ.giveUp)
	built, err := c.tryRendezvous(ctx, key, circ.service, known)
	if !detach() {
		timer.Stop()
		return nil, errClientClosed
	}
	if timer.Stop() {
		if err != nil {
			circ.giveUp() // so that nothing is left of the circuits
		}
		return built, err
	}
	if err == nil { // the timeout has just closed the new circuit
		err = context.DeadlineExceeded
	}
	return nil, fmt.Errorf("%w: %w", errTimeUp, err)
}

func (c *Client) tryRendezvous(ctx context.Context, key serviceKey, s *service, known *ConnectResult) (*BuiltCircuit, error) {
	builder := newTimedBuilder(ctx, c.builder, &c.builds, key.isolation)
	latest := func() (*directory.Consensus, error) { // nil at the end of ctx
		return within(ctx, func() (*directory.Consensus, error) { return c.consensus(), nil }, func(*directory.Consensus) {})
	}
	consensus, err := latest()
	if err != nil {
		return nil, fmt.Errorf("wait for a new consensus: %w", err)
	}
	for {
		built, err := c.tryConsensus(consensus, key.pubkey, s, known, builder)
		if err == nil {
			return built, nil
		}
		previous := consensus
		if consensus, _ = latest(); consensus == nil || TimePeriodFromConsensus(consensus) == TimePeriodFromConsensus(previous) {
			return nil, err
		}
		// The computer was suspended or offline for so long that the consensus was out of
		// date. Now there is a new one, with other HSDirs for the service.
	}
}

func (c *Client) tryConsensus(consensus *directory.Consensus, pubkey [32]byte, s *service, known *ConnectResult, builder *timedBuilder) (*BuiltCircuit, error) {
	blindedKey, err := blindForPeriod(pubkey, consensus)
	if err != nil {
		return nil, err
	}

	// A descriptor is good until the next time period, which has another blinded
	// key. The service may have replaced it before, though. Half of the attempts
	// find out.
	attempts, minRevision := maxIntroAttempts, uint64(0)
	if known != nil && known.BlindedKey == blindedKey {
		attempts /= 2
		built, err := meetOnionService(known, attempts, builder, c.logger)
		if err == nil {
			c.keep(s, known)
			built.Circuit.StartReadLoop()
			return built, nil
		}
		c.logger.Debug("fetching the descriptor again")
		minRevision = known.Descriptor.RevisionCounter
	}

	// Logs must not record which services were visited. That rules out the address, and
	// also the relays: only one service, or a few, use a given introduction point.
	c.logger.Debug("resolving onion service")
	builder.prepare()
	desc, err := resolve(pubkey, blindedKey, consensus, minRevision, builder, c.ClientKey)
	if err != nil {
		return nil, fmt.Errorf("resolve onion service: %w", err)
	}
	c.logger.Debug("resolved onion service", "intro_points", len(desc.IntroPoints))
	c.keep(s, desc) // Now, in case nobody waits for the rest
	built, err := meetOnionService(desc, attempts, builder, c.logger)
	if err != nil {
		return nil, err
	}
	// Now that all hops, including the service itself, are added.
	built.Circuit.StartReadLoop()
	return built, nil
}
