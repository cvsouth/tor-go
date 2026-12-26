// Package onion connects to v3 onion services, also to those with client authorization if
// Client.ClientKey has a key for them. It does not host services.
package onion

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/stream"
)

// Timeouts for the introduction/rendezvous protocol. They bound waits for the
// relay/service to reply so a silent peer can't stall a connect attempt
// indefinitely.
const (
	// targetTimeout is how long building a circuit to an HSDir or introduction point
	// may take before the next one is tried. Live, it took less than 1 second in 90
	// of 91 cases.
	targetTimeout          = 15 * time.Second
	rendEstablishedTimeout = 30 * time.Second
	introduceAckTimeout    = 30 * time.Second
	// rendezvous2Timeout is how long the service gets to build a circuit to the
	// rendezvous point after an introduction, before the next introduction point
	// is tried. Of 90 answers from live services, the slowest took 18 seconds. C Tor
	// waits 3 times the circuit build timeout that it has learned, plus 1 second.
	rendezvous2Timeout = 20 * time.Second
	descriptorTimeout  = 30 * time.Second
	beginTimeout       = 30 * time.Second // see beginStream
)

// Limits on one connection. The service writes the list of introduction points,
// so the list must not decide what a connection costs.
const (
	// maxIntroAttempts is how many introductions are tried.
	maxIntroAttempts = 6
	// connectTimeout bounds the whole connection attempt. It is shorter than the 2 minutes
	// socks.Server allows, so that the server can still report the failure.
	connectTimeout = 110 * time.Second
)

// Relays drop what is still queued on a circuit when it is closed. So the circuit
// of a stream that we ended stays open for a while, or the service could miss the
// end of what the application sent.
const (
	// circuitLinger is how long. Up to 500 cells, or 250 kB, can be on their way.
	circuitLinger = 2 * time.Minute
	// maxLingering is how many such circuits there can be before the oldest is
	// closed early.
	maxLingering = 64
)

// ConnectResult holds the information needed to establish a stream to an
// onion service after the introduction/rendezvous protocol completes.
type ConnectResult struct {
	IntroPoints []IntroPoint
	BlindedKey  [32]byte
	Subcred     [32]byte
	Descriptor  *DescriptorOuter
}

// ResolveOnionService resolves a .onion address to a set of introduction points
// by fetching and decrypting the service descriptor. This is the first step
// before the introduction/rendezvous protocol.
//
// Parameters:
//   - address: the v3 .onion address (with or without .onion suffix)
//   - consensus: the current consensus
//   - builder: builds the circuits to fetch the descriptor through; without one,
//     ResolveOnionService always fails
func ResolveOnionService(address string, consensus *directory.Consensus, builder ...CircuitBuilder) (*ConnectResult, error) {
	pubkey, err := DecodeOnion(address)
	if err != nil {
		return nil, fmt.Errorf("decode .onion address: %w", err)
	}
	blindedKey, err := blindForPeriod(pubkey, consensus)
	if err != nil {
		return nil, err
	}
	var cb CircuitBuilder
	if len(builder) > 0 {
		cb = builder[0]
	}
	return resolve(pubkey, blindedKey, consensus, 0, cb, nil)
}

// blindForPeriod returns the service's blinded key for the time period that the
// consensus is in.
func blindForPeriod(pubkey [32]byte, consensus *directory.Consensus) ([32]byte, error) {
	blindedKey, err := BlindPublicKey(pubkey, TimePeriodFromConsensus(consensus), timePeriodLength(consensus))
	if err != nil {
		return blindedKey, fmt.Errorf("blind public key: %w", err)
	}
	return blindedKey, nil
}

// resolve fetches the descriptor for a blinded key from blindForPeriod. The client
// has seen the one with minRevision, so an older one is out of date. clientKey is
// Client.ClientKey and can be nil.
func resolve(pubkey, blindedKey [32]byte, consensus *directory.Consensus, minRevision uint64, cb CircuitBuilder, clientKey func([32]byte) *ecdh.PrivateKey) (*ConnectResult, error) {
	srv, err := GetSRVForClient(consensus)
	if err != nil {
		return nil, fmt.Errorf("get SRV: %w", err)
	}

	hsdirs, err := SelectHSDirs(consensus, blindedKey, TimePeriodFromConsensus(consensus), timePeriodLength(consensus), srv)
	if err != nil {
		return nil, fmt.Errorf("select HSDirs: %w", err)
	}

	// Ask in random order, so that no one HSDir is always the first to answer.
	rand.Shuffle(len(hsdirs), func(i, j int) { hsdirs[i], hsdirs[j] = hsdirs[j], hsdirs[i] })

	maxSize := consensusParam(consensus, "HSV3MaxDescriptorSize", 50000, 1, math.MaxInt32)
	open := func(text string) (*ConnectResult, error) {
		if int64(len(text)) >= maxSize {
			return nil, fmt.Errorf("descriptor is too large: %d bytes", len(text))
		}
		return openDescriptor(text, blindedKey, Subcredential(pubkey, blindedKey), minRevision, func() *ecdh.PrivateKey {
			if clientKey == nil {
				return nil
			}
			return clientKey(pubkey)
		})
	}
	return fetchDescriptorFromHSDirs(hsdirs, blindedKey, open, cb)
}

// fetchDescriptorFromHSDirs returns the service's descriptor.
//
// If it does not let this client in, it can be an old one, from before the owner did so: an
// HSDir may have missed the new one, or keep it to itself. So the client also asks the next
// HSDir that has one, and the newer of the two counts. C Tor asks only one HSDir, but not the
// same one again within 15 minutes, so its next attempt finds out. Whether the client has a
// key must make no difference here, as the service may see how many HSDirs are asked.
func fetchDescriptorFromHSDirs(hsdirs []*directory.Relay, blindedKey [32]byte, open func(text string) (*ConnectResult, error), cb CircuitBuilder) (*ConnectResult, error) {
	result, others, err := askHSDirs(hsdirs, blindedKey, open, cb)
	if !errors.Is(err, ErrNeedsClientKey) && !errors.Is(err, ErrWrongClientKey) {
		return result, err
	}
	second, _, secondErr := askHSDirs(others, blindedKey, open, cb)
	if secondErr != nil || second.Descriptor.RevisionCounter < result.Descriptor.RevisionCounter {
		return nil, err
	}
	return second, nil
}

// askHSDirs asks the HSDirs in turn until one returns a descriptor that open accepts, or
// that does not let this client in. It also returns the HSDirs that it did not ask. They are
// not trusted: a bad reply is treated like no reply.
func askHSDirs(hsdirs []*directory.Relay, blindedKey [32]byte, open func(text string) (*ConnectResult, error), cb CircuitBuilder) (*ConnectResult, []*directory.Relay, error) {
	var lastErr error
	for i, hsdir := range hsdirs {
		text, err := fetchFromHSDir(hsdir, blindedKey, cb)
		if err != nil {
			lastErr = err
			continue
		}
		result, err := open(text)
		if err == nil || errors.Is(err, ErrNeedsClientKey) || errors.Is(err, ErrWrongClientKey) {
			return result, hsdirs[i+1:], err
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no reachable HSDirs")
	}
	return nil, nil, fmt.Errorf("failed to fetch descriptor from all HSDirs: %w", lastErr)
}

// openDescriptor authenticates and decrypts a descriptor, which must not be older than
// minRevision. It calls clientKey for the client's key, or nil, if the service needs one.
// If it can authenticate the descriptor but not decrypt it, only Descriptor is set.
func openDescriptor(text string, blindedKey, subcred [32]byte, minRevision uint64, clientKey func() *ecdh.PrivateKey) (*ConnectResult, error) {
	outer, err := ParseDescriptorOuter(text, blindedKey, time.Now())
	if err != nil {
		return nil, fmt.Errorf("parse descriptor: %w", err)
	}
	if outer.RevisionCounter < minRevision {
		return nil, errors.New("HSDir returned an outdated descriptor")
	}

	introPoints, err := decryptDescriptor(outer, blindedKey, subcred, clientKey)
	if err != nil {
		return &ConnectResult{Descriptor: outer}, fmt.Errorf("decrypt descriptor: %w", err)
	}

	if len(introPoints) == 0 {
		return nil, fmt.Errorf("no introduction points in descriptor")
	}

	return &ConnectResult{
		IntroPoints: introPoints,
		BlindedKey:  blindedKey,
		Subcred:     subcred,
		Descriptor:  outer,
	}, nil
}

func fetchFromHSDir(hsdir *directory.Relay, blindedKey [32]byte, cb CircuitBuilder) (string, error) {
	if cb == nil {
		return "", fmt.Errorf("no circuit builder available to fetch from HSDir")
	}
	hsdirInfo := &descriptor.RelayInfo{
		NodeID:       hsdir.Identity,
		NtorOnionKey: hsdir.NtorOnionKey,
		Address:      hsdir.Address,
		ORPort:       hsdir.ORPort,
		Ed25519ID:    hsdir.Ed25519ID,
	}
	built, err := cb.BuildCircuit(hsdirInfo)
	if err != nil {
		return "", fmt.Errorf("build circuit to HSDir: %w", err)
	}
	defer func() { _ = built.LinkCloser.Close() }()
	// Reads from the stream have no timeout of their own.
	timer := time.AfterFunc(descriptorTimeout, func() { _ = built.LinkCloser.Close() })
	defer timer.Stop()
	built.Circuit.StartReadLoop()
	text, err := FetchDescriptorViaCircuit(built.Circuit, blindedKey)
	if err != nil {
		// The error can quote the URL. Callers log errors, and the blinded key in
		// the URL shows which service was looked up.
		key := base64.RawStdEncoding.EncodeToString(blindedKey[:])
		return "", errors.New(strings.ReplaceAll(err.Error(), key, "<blinded key>"))
	}
	return text, nil
}

// IsOnionAddress returns true if the target, which may have a port, is a name in
// .onion. The name need not be a valid address, and any trailing dots are ignored.
func IsOnionAddress(target string) bool {
	// Remove port if present.
	host := target
	if idx := strings.LastIndex(target, ":"); idx >= 0 {
		host = target[:idx]
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimRight(host, ".")), ".onion")
}

// TimePeriodFromConsensus computes the time period number using the
// consensus valid-after time (not the system clock), per rend-spec-v3.
func TimePeriodFromConsensus(consensus *directory.Consensus) int64 {
	return TimePeriod(consensus.ValidAfter, timePeriodLength(consensus))
}

// PeriodOver reports whether services no longer publish descriptors for the time period
// of the consensus. They stop when there is a new shared random value after its end
// (rend-spec-v3, WHEN-HSDESC).
func PeriodOver(consensus *directory.Consensus, now time.Time) bool {
	return TimePeriodFromConsensus(consensus) < TimePeriod(srvStart(now), timePeriodLength(consensus))
}

// CurrentTimePeriod computes the time period from the current time and the default length.
// Prefer TimePeriodFromConsensus when a consensus is available.
func CurrentTimePeriod() int64 {
	return TimePeriod(time.Now(), defaultTimePeriodLength)
}

// BuiltCircuit holds a circuit and the metadata about the last hop,
// needed for the onion service protocol.
type BuiltCircuit struct {
	Circuit    *circuit.Circuit
	LinkCloser io.Closer             // Ends this circuit, but not others on the same link
	LastHop    *descriptor.RelayInfo // Info about the last relay in the circuit
	// Path has the identities of the relays after the first. The circuit is not extended
	// to one of these: relays do not extend one to themselves or to the relay before them.
	Path [][20]byte
}

// CircuitBuilder abstracts the ability to build a Tor circuit.
type CircuitBuilder interface {
	// BuildCircuit builds a circuit to target, which is an HSDir or an introduction
	// point. An onion service may have chosen it, so there must be at least three hops
	// before it, and it must not decide which guard is used. If target is nil, the
	// circuit ends at a random relay that can be the rendezvous point. The circuit's
	// read loop must not be running yet: the introduction and rendezvous messages are
	// read with ReceiveRelaySetup, which cannot be used once it is.
	//
	// The error should wrap ErrNoEntry if it says nothing about the target.
	BuildCircuit(target *descriptor.RelayInfo) (*BuiltCircuit, error)
}

// An Extender is a CircuitBuilder that can extend a circuit to its target later. A Client
// then has circuits begun before it knows where they are to end.
type Extender interface {
	// ExtendCircuit is like BuildCircuit, but uses a circuit that BuildCircuit built
	// without a target, and closes it if that fails.
	ExtendCircuit(built *BuiltCircuit, target *descriptor.RelayInfo) (*BuiltCircuit, error)
}

// A ContextBuilder is a CircuitBuilder that can be told when a circuit is no longer needed.
// A Client then uses this method for all circuits.
type ContextBuilder interface {
	// BuildCircuitContext is like BuildCircuit, or like ExtendCircuit if begun is not nil,
	// which it only is for an Extender. When ctx is done, it should begin no more circuits
	// and return once the one in progress has ended. The Client closes that if it was built.
	BuildCircuitContext(ctx context.Context, begun *BuiltCircuit, target *descriptor.RelayInfo) (*BuiltCircuit, error)
}

// ErrNoEntry means that a CircuitBuilder did not get past the first relay, for example
// because the computer is offline. A Client then builds the circuit again until that
// works or the time for the connection is up, and does not blame the target.
var ErrNoEntry = errors.New("cannot enter the Tor network")

// timedBuilder is a CircuitBuilder that stops at the end of ctx: a build in
// progress is abandoned and every circuit it has built is closed, which ends
// whatever is waiting on one. A build to a target is abandoned after targetTimeout.
// Each build waits for its turn in the queue. It is for one connection.
type timedBuilder struct {
	ctx       context.Context
	builder   CircuitBuilder
	queue     *buildQueue
	isolation string
	prepared  chan *BuiltCircuit // The outcomes of the builds that prepare began; nil if one failed

	// Guarded by queue.mu.
	arrival int   // 1 for the first connection in the queue, and so on
	builds  int   // How many it has begun
	unused  int   // How many of prepared no BuildCircuit has asked for
	missed  error // Why one still had to wait at the end of ctx
}

func newTimedBuilder(ctx context.Context, builder CircuitBuilder, queue *buildQueue, isolation string) *timedBuilder {
	return &timedBuilder{
		ctx: ctx, builder: builder, queue: queue, isolation: isolation,
		prepared: make(chan *BuiltCircuit, connectBuilds),
	}
}

// prepare begins to build the circuits that a connection needs. All have the same path
// up to the target: guard, second-layer relay, middle. So BuildCircuit can take any of
// them, and the connection does not have to wait for them one after the other. A service
// that does not exist costs no more circuits than otherwise, as each HSDir gets one.
func (b *timedBuilder) prepare() {
	if _, ok := b.builder.(Extender); !ok {
		return
	}
	b.queue.mu.Lock()
	defer b.queue.mu.Unlock()
	for ; b.unused < connectBuilds; b.unused++ {
		go func() {
			built, _ := b.finish(nil, nil) // After an error, BuildCircuit tries again
			b.prepared <- built
		}()
	}
}

// takePrepared returns a circuit from prepare that can be extended to target, or nil if
// there is none.
func (b *timedBuilder) takePrepared(target *descriptor.RelayInfo) *BuiltCircuit {
	b.queue.mu.Lock()
	if b.unused == 0 {
		b.queue.mu.Unlock()
		return nil
	}
	b.unused--
	b.queue.mu.Unlock()
	built := <-b.prepared
	if built != nil && target != nil && slices.Contains(built.Path, target.NodeID) {
		_ = built.LinkCloser.Close()
		return nil
	}
	return built
}

func (b *timedBuilder) BuildCircuit(target *descriptor.RelayInfo) (*BuiltCircuit, error) {
	built := b.takePrepared(target)
	if built != nil && target == nil {
		return built, nil
	}
	return b.finish(built, target)
}

// finish builds a circuit to target, from begun if that is not nil.
func (b *timedBuilder) finish(begun *BuiltCircuit, target *descriptor.RelayInfo) (*BuiltCircuit, error) {
	for {
		turn, err := b.queue.wait(b, begun != nil)
		if err != nil {
			return nil, fmt.Errorf("build circuit: %w", err)
		}
		built, err := b.build(turn, begun, target)
		b.queue.done(turn, err)
		if !errors.Is(err, ErrNoEntry) {
			return built, err
		}
		begun = nil // It is closed
	}
}

func (b *timedBuilder) build(turn *buildTurn, begun *BuiltCircuit, target *descriptor.RelayInfo) (*BuiltCircuit, error) {
	ctx := b.ctx
	if target != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, targetTimeout)
		defer cancel()
	}
	built, err := within(ctx, func() (*BuiltCircuit, error) {
		defer close(turn.ended)
		if builder, ok := b.builder.(ContextBuilder); ok {
			return builder.BuildCircuitContext(ctx, begun, target)
		}
		if begun != nil {
			return b.builder.(Extender).ExtendCircuit(begun, target)
		}
		return b.builder.BuildCircuit(target)
	}, func(built *BuiltCircuit) { _ = built.LinkCloser.Close() })
	if err != nil {
		return nil, fmt.Errorf("build circuit: %w", err)
	}
	context.AfterFunc(b.ctx, func() { _ = built.LinkCloser.Close() })
	return built, nil
}

// within returns what f does, but stops waiting for it at the end of ctx. If f
// succeeds after that, its result is given to discard.
func within[T any](ctx context.Context, f func() (T, error), discard func(T)) (T, error) {
	type result struct {
		value T
		err   error
	}
	done := make(chan result)
	go func() {
		value, err := f()
		select {
		case done <- result{value, err}:
		case <-ctx.Done():
			if err == nil {
				discard(value)
			}
		}
	}()

	select {
	case r := <-done:
		return r.value, r.err
	case <-ctx.Done():
		var none T
		return none, ctx.Err()
	}
}

// ConnectOnionService performs the full v3 onion service connection protocol:
// resolve descriptor, establish rendezvous, introduce, and complete handshake.
// Returns an io.ReadWriteCloser for the connected stream. The circuit serves only
// this stream and is closed soon after it. Use a Client to share circuits.
func ConnectOnionService(
	address string,
	port uint16,
	consensus *directory.Consensus,
	builder CircuitBuilder,
	logger *slog.Logger,
) (io.ReadWriteCloser, error) {
	client := NewClient(builder, func() *directory.Consensus { return consensus }, logger)
	client.reuse = 0
	return client.Connect(address, port, "")
}

// meetOnionService introduces us to the service through its introduction points,
// in random order, until one of up to the given number of attempts succeeds. It
// returns the rendezvous circuit with the service as its last hop.
func meetOnionService(result *ConnectResult, attempts int, builder CircuitBuilder, logger *slog.Logger) (*BuiltCircuit, error) {
	type candidate struct {
		ip    IntroPoint
		relay *descriptor.RelayInfo
	}
	var candidates []candidate
	var lastErr error
	for _, ip := range result.IntroPoints {
		relay, err := introPointRelay(ip)
		if err != nil {
			logger.Warn("skipping unusable introduction point", "error", err)
			lastErr = err
			continue
		}
		candidates = append(candidates, candidate{ip, relay})
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no usable introduction points: %w", lastErr)
	}
	rand.Shuffle(len(candidates), func(i, j int) { candidates[i], candidates[j] = candidates[j], candidates[i] })

	var rend *pendingRendezvous
	var intro *BuiltCircuit // to the first candidate; nil until it is built
	for attempt := 1; attempt <= attempts && len(candidates) > 0; attempt++ {
		// Like C Tor, build both circuits at the same time.
		if rend == nil {
			rend = beginRendezvous(builder, logger)
		}
		c := candidates[0]
		var err error
		if intro == nil {
			logger.Debug("building intro circuit", "attempt", attempt)
			if intro, err = builder.BuildCircuit(c.relay); err != nil {
				logger.Warn("intro point failed", "attempt", attempt, "error", err)
				lastErr = fmt.Errorf("build intro circuit: %w", err)
				candidates = candidates[1:]
				continue
			}
		}
		if <-rend.done; rend.err != nil {
			logger.Warn("rendezvous point failed", "error", rend.err)
			lastErr = rend.err
			rend = nil
			continue
		}

		err = introduce(c.ip, result.Subcred, rend.rendezvous, intro, logger)
		if err == nil {
			return rend.BuiltCircuit, nil
		}
		logger.Warn("intro point failed", "attempt", attempt, "error", err)
		lastErr = err
		candidates, intro = candidates[1:], nil

		if rend.introduced {
			// The service may have seen the cookie, and it drops an introduction
			// that repeats one as a replay.
			_ = rend.LinkCloser.Close()
			rend = nil
		}
	}

	if intro != nil {
		_ = intro.LinkCloser.Close()
	}
	if rend != nil {
		go func() { // It may take a while until it is done
			if <-rend.done; rend.err == nil {
				_ = rend.LinkCloser.Close()
			}
		}()
	}
	return nil, fmt.Errorf("all introduction points failed: %w", lastErr)
}

// introPointRelay returns the relay of an introduction point, or an error if the
// descriptor lacks something needed to use it.
func introPointRelay(ip IntroPoint) (*descriptor.RelayInfo, error) {
	specs, err := ParseLinkSpecifiers(ip.LinkSpecifiers)
	if err != nil {
		return nil, fmt.Errorf("parse link specifiers: %w", err)
	}
	addr, _ := netip.ParseAddr(specs.Address)
	switch {
	case !addr.Is4() || specs.ORPort == 0:
		return nil, fmt.Errorf("no IPv4 address")
	case isLocal(addr):
		return nil, fmt.Errorf("the relay has an address of a local network")
	case specs.Identity == [20]byte{}:
		return nil, fmt.Errorf("no RSA identity")
	case ip.OnionKey == [32]byte{}:
		return nil, fmt.Errorf("no onion key")
	case ip.AuthKey == [32]byte{}:
		return nil, fmt.Errorf("no authentication key")
	case ip.EncKey == [32]byte{}:
		return nil, fmt.Errorf("no encryption key")
	}
	return &descriptor.RelayInfo{
		NodeID:       specs.Identity,
		NtorOnionKey: ip.OnionKey,
		Address:      specs.Address,
		ORPort:       specs.ORPort,
		Ed25519ID:    specs.Ed25519ID,
	}, nil
}

// isLocal reports whether an IPv4 address is for local networks or multicast. C Tor does
// not ask relays to connect there (extend_info_addr_is_allowed).
func isLocal(addr netip.Addr) bool {
	b := addr.As4()
	return b[0] == 0 || b[0] == 100 && b[1]&0xc0 == 64 || // "This network" and carrier-grade NAT
		addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast()
}

// rendezvous is a circuit whose last hop is waiting for the service to join it.
type rendezvous struct {
	*BuiltCircuit
	cookie     [20]byte
	linkSpecs  []byte // of the rendezvous point, for INTRODUCE1
	introduced bool   // cookie has been sent to an introduction point
}

// pendingRendezvous is a rendezvous that is being established.
type pendingRendezvous struct {
	done chan struct{} // Closed when the others are set
	*rendezvous
	err error
}

func beginRendezvous(builder CircuitBuilder, logger *slog.Logger) *pendingRendezvous {
	p := &pendingRendezvous{done: make(chan struct{})}
	go func() {
		defer close(p.done)
		p.rendezvous, p.err = establishRendezvous(builder, logger)
	}()
	return p
}

// establishRendezvous builds a circuit to a random relay and makes that relay a
// rendezvous point.
func establishRendezvous(builder CircuitBuilder, logger *slog.Logger) (*rendezvous, error) {
	logger.Debug("building rendezvous circuit")
	built, err := builder.BuildCircuit(nil)
	if err != nil {
		return nil, fmt.Errorf("build rendezvous circuit: %w", err)
	}
	rend := &rendezvous{BuiltCircuit: built}
	if err := rend.establish(logger); err != nil {
		_ = built.LinkCloser.Close()
		return nil, err
	}
	return rend, nil
}

func (r *rendezvous) establish(logger *slog.Logger) error {
	var err error
	if r.cookie, err = GenerateRendezvousCookie(); err != nil {
		return fmt.Errorf("generate cookie: %w", err)
	}
	r.linkSpecs, err = BuildRendLinkSpecs(r.LastHop.NodeID, r.LastHop.Address, r.LastHop.ORPort, r.LastHop.Ed25519ID, r.LastHop.IPv6)
	if err != nil {
		return fmt.Errorf("build rend link specs: %w", err)
	}

	logger.Debug("sending ESTABLISH_RENDEZVOUS")
	if err := r.Circuit.SendRelay(circuit.RelayEstablishRendezvous, 0, r.cookie[:]); err != nil {
		return fmt.Errorf("send ESTABLISH_RENDEZVOUS: %w", err)
	}
	_, relayCmd, _, _, err := r.Circuit.ReceiveRelaySetup(rendEstablishedTimeout)
	if err != nil {
		return fmt.Errorf("receive RENDEZVOUS_ESTABLISHED: %w", err)
	}
	if relayCmd != circuit.RelayRendezvousEstablished {
		return fmt.Errorf("expected RENDEZVOUS_ESTABLISHED (39), got %d", relayCmd)
	}
	logger.Debug("rendezvous established")
	return nil
}

// introduce has the service join rend, by way of the circuit to the introduction point ip. It
// closes that circuit.
func introduce(
	ip IntroPoint,
	subcred [32]byte,
	rend *rendezvous,
	introBuilt *BuiltCircuit,
	logger *slog.Logger,
) error {
	closeIntro := sync.OnceFunc(func() {
		go func() { _ = introBuilt.LinkCloser.Close() }() // May block
	})
	defer closeIntro()

	// Build the INTRODUCE1 payload.
	// authKey: the intro point's auth key certificate (contains the ed25519 key)
	// encKey: the service's encryption key (from descriptor)
	// subcredential: computed from the service's identity
	// rendCookie: the cookie we sent in ESTABLISH_RENDEZVOUS
	// rendNodeOnionKey: the rend point's ntor key
	// rendLinkSpecs: the rend point's link specifiers
	introduce1, hsState, err := BuildINTRODUCE1(
		ip.AuthKey[:],
		ip.EncKey,
		subcred,
		rend.cookie,
		rend.LastHop.NtorOnionKey,
		rend.linkSpecs,
	)
	if err != nil {
		return fmt.Errorf("build INTRODUCE1: %w", err)
	}

	// Send INTRODUCE1 on the intro circuit.
	logger.Debug("sending INTRODUCE1")
	rend.introduced = true
	if err := introBuilt.Circuit.SendRelay(circuit.RelayIntroduce1, 0, introduce1); err != nil {
		return fmt.Errorf("send INTRODUCE1: %w", err)
	}

	// Wait for INTRODUCE_ACK on the intro circuit, and for RENDEZVOUS2 on the rendezvous
	// circuit. That can come first, and as in C Tor it is good then.
	acked := receiveSetup(introBuilt.Circuit, circuit.RelayIntroduceAck, introduceAckTimeout)
	joined := receiveSetup(rend.Circuit, circuit.RelayRendezvous2, introduceAckTimeout+rendezvous2Timeout)
	var timeUp <-chan time.Time
	for {
		select {
		case ack := <-acked:
			if ack.err != nil {
				return fmt.Errorf("receive INTRODUCE_ACK: %w", ack.err)
			}
			if err := checkIntroduceAck(ack.data); err != nil {
				return err
			}
			logger.Debug("INTRODUCE_ACK received (success)")
			closeIntro() // The relay can see how long it stays, and C Tor closes it at once
			logger.Debug("waiting for RENDEZVOUS2")
			timeUp = time.After(rendezvous2Timeout)
		case <-timeUp:
			return fmt.Errorf("receive RENDEZVOUS2: no answer within %v", rendezvous2Timeout)
		case rend2 := <-joined:
			if rend2.err != nil {
				return fmt.Errorf("receive RENDEZVOUS2: %w", rend2.err)
			}
			logger.Debug("RENDEZVOUS2 received")
			return rend.join(hsState, rend2.data, logger)
		}
	}
}

type setupAnswer struct {
	data []byte
	err  error
}

// receiveSetup waits for a relay command on a circuit, in the background. That ends when the
// circuit is closed.
func receiveSetup(circ *circuit.Circuit, want uint8, timeout time.Duration) <-chan setupAnswer {
	answer := make(chan setupAnswer, 1)
	go func() {
		_, got, _, data, err := circ.ReceiveRelaySetup(timeout)
		if err == nil && got != want {
			err = fmt.Errorf("expected relay command %d, got %d", want, got)
		}
		answer <- setupAnswer{data, err}
	}()
	return answer
}

// join completes the handshake with the service and makes it the last hop of the circuit.
func (r *rendezvous) join(state *HsNtorClientState, rend2Data []byte, logger *slog.Logger) error {
	// Complete the hs-ntor handshake.
	keys, err := CompleteRendezvous(state, rend2Data)
	if err != nil {
		return fmt.Errorf("complete rendezvous: %w", err)
	}

	// Add the virtual onion-service hop to the rendezvous circuit.
	// This hop uses SHA3-256 digests and AES-256-CTR encryption.
	hop, err := initOnionHop(keys)
	if err != nil {
		return fmt.Errorf("init onion hop: %w", err)
	}
	r.Circuit.AddHop(hop)
	logger.Debug("onion service virtual hop added")
	return nil
}

// checkIntroduceAck returns an error if the introduction point has not passed INTRODUCE1 on to
// the service. As in C Tor, a malformed answer is no success either.
func checkIntroduceAck(data []byte) error {
	if len(data) < 2 {
		return fmt.Errorf("INTRODUCE_ACK too short: %d bytes", len(data))
	}
	if status := binary.BigEndian.Uint16(data); status != 0 {
		return fmt.Errorf("INTRODUCE_ACK status=%d (non-zero)", status)
	}
	// After the status come the number of extensions, and the type, the length and the content
	// of each.
	if len(data) < 3 {
		return fmt.Errorf("INTRODUCE_ACK too short: %d bytes", len(data))
	}
	rest := data[3:]
	for range data[2] {
		if len(rest) < 2 || len(rest)-2 < int(rest[1]) {
			return fmt.Errorf("INTRODUCE_ACK has an extension that is cut off")
		}
		rest = rest[2+int(rest[1]):]
	}
	return nil
}

// initOnionHop creates a circuit hop with SHA3-256 digests and AES-256-CTR,
// as used for the virtual onion service hop after RENDEZVOUS2.
func initOnionHop(keys *RendezvousKeys) (*circuit.Hop, error) {
	zeroIV := make([]byte, aes.BlockSize)

	fwdBlock, err := aes.NewCipher(keys.Kf[:])
	if err != nil {
		return nil, fmt.Errorf("AES-256-CTR forward: %w", err)
	}
	bwdBlock, err := aes.NewCipher(keys.Kb[:])
	if err != nil {
		return nil, fmt.Errorf("AES-256-CTR backward: %w", err)
	}

	dfHash, dbHash := NewRendezvousDigests(keys.Df, keys.Db)

	return circuit.NewHop(
		cipher.NewCTR(fwdBlock, zeroIV),
		cipher.NewCTR(bwdBlock, zeroIV),
		dfHash,
		dbHash,
	), nil
}

// onionStream is a stream that counts as one on its circuit until it is closed.
type onionStream struct {
	*stream.Stream
	release   func(ended bool)
	ended     atomic.Bool // Read got to the end, so the service takes no more data
	closeOnce sync.Once
}

// Read is like stream.Stream.Read, but takes an END with reason MISC for the end of
// the data. C Tor services send DONE when the destination closes normally, but Arti
// services send MISC. They send it after a reset too, so data cut off by a reset
// behind an Arti service cannot be told apart from complete data.
func (s *onionStream) Read(p []byte) (int, error) {
	n, err := s.Stream.Read(p)
	if err != nil {
		s.ended.Store(true)
	}
	var end *stream.EndError
	if errors.As(err, &end) && end.Reason == stream.EndReasonMisc {
		err = io.EOF
	}
	return n, err
}

// Close ends the stream. It does not wait for the circuit, which is closed later
// if data can still be on its way to the service.
func (s *onionStream) Close() error {
	ended := s.ended.Load() // Before closing the stream, as that ends a Read in progress
	err := s.Stream.Close()
	s.closeOnce.Do(func() { s.release(ended) })
	return err
}

// lingering holds the circuits that stay open although their stream has ended.
var lingering lingeringCircuits

type lingeringCircuits struct {
	mu    sync.Mutex
	evict []chan struct{} // One per circuit, oldest first. Closing it closes the circuit.
}

// add closes the circuit after circuitLinger, or as soon as it dies or there are
// too many others.
func (l *lingeringCircuits) add(built *BuiltCircuit) {
	l.mu.Lock()
	defer l.mu.Unlock()
	evicted := make(chan struct{})
	l.evict = append(l.evict, evicted)
	if len(l.evict) > maxLingering {
		close(l.evict[0])
		l.evict = l.evict[1:]
	}

	go func() {
		timer := time.NewTimer(circuitLinger)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-built.Circuit.Done():
		case <-evicted:
		}
		_ = built.LinkCloser.Close()

		l.mu.Lock()
		defer l.mu.Unlock()
		l.evict = slices.DeleteFunc(l.evict, func(c chan struct{}) bool { return c == evicted })
	}()
}
