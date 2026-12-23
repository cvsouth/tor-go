package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/link"
	"github.com/cvsouth/tor-go/onion"
	"github.com/cvsouth/tor-go/pathselect"
	"github.com/cvsouth/tor-go/socks"
)

// Version is set at build time via ldflags.
var Version = "dev"

func main() {
	debugLog := flag.String("debug-log", "", "write a debug log, which includes relay addresses, to `file`")
	flag.Parse()

	logger, logFile := setupLogging(*debugLog)
	defer func() { _ = logFile.Close() }()

	fmt.Printf("=== Daphne Tor Client %s ===\n", Version)
	fmt.Println()

	cache := &directory.Cache{Dir: directory.DefaultCacheDir()}
	consensus, err := bootstrap(cache, logger)
	if err != nil {
		fmt.Printf("Bootstrap failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("\nStarting circuit pool...")
	cb := &circuitBuilder{consensus: consensus, logger: logger}
	cb.guards.Dir, cb.guards.Logger = cache.Dir, logger
	go refreshConsensus(context.Background(), cb, func() (*directory.Consensus, error) {
		return fetchConsensus(cache, logger)
	})
	pool := circpool.NewPool(&poolBuilder{cb: cb}, circpool.PoolConfig{Size: 3})
	assigner := circpool.NewAssigner(pool)

	runSOCKSProxy(pool, assigner, cb, logger)
}

// setupLogging logs to stdout and, if debugLog is not empty, in more detail to
// that file. The returned file is nil if there is none.
func setupLogging(debugLog string) (*slog.Logger, *os.File) {
	stdoutHandler := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	if debugLog == "" {
		return slog.New(stdoutHandler), nil
	}
	logFile, err := os.OpenFile(debugLog, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create log file: %v\n", err)
		os.Exit(1)
	}
	fileHandler := slog.NewJSONHandler(logFile, &slog.HandlerOptions{Level: slog.LevelDebug})
	logger := slog.New(&multiHandler{handlers: []slog.Handler{fileHandler, stdoutHandler}})
	return logger, logFile
}

// bootstrapData holds all data fetched during bootstrap.
type bootstrapData struct {
	consensusText string
	keyCerts      []directory.KeyCert
}

// bootstrap returns a validated consensus with enough microdescriptors to build
// circuits. What the cache does not hold is fetched from the directory
// authorities, over a single bootstrap circuit to each one that is asked.
func bootstrap(cache *directory.Cache, logger *slog.Logger) (*directory.Consensus, error) {
	consensus := consensusFromCache(cache, logger)
	if consensus == nil {
		return fetchConsensus(cache, logger)
	}
	if err := populateMicrodescriptors(consensus, cache, logger); err != nil {
		return nil, err
	}
	return consensus, nil
}

// fetchConsensus fetches a consensus from the directory authorities, and those
// of its microdescriptors that are not in the cache.
func fetchConsensus(cache *directory.Cache, logger *slog.Logger) (*directory.Consensus, error) {
	consensus, err := fetchFromAuthorities(bootstrapFromAuthority, cache, logger)
	if err != nil {
		return nil, err
	}
	if err := populateMicrodescriptors(consensus, cache, logger); err != nil {
		return nil, err
	}
	return consensus, nil
}

// consensusFromCache returns the cached consensus, or nil if there is none or it
// does not validate.
func consensusFromCache(cache *directory.Cache, logger *slog.Logger) *directory.Consensus {
	data := loadFromCache(cache)
	if data == nil {
		return nil
	}
	consensus, err := validateAndParseConsensus(data.consensusText, data.keyCerts, cache, logger)
	if err != nil {
		fmt.Printf("  Not using the cached consensus: %v\n", err)
		return nil
	}
	return consensus
}

// loadFromCache attempts to load consensus and key certs from the local cache.
// Returns nil if either is missing.
func loadFromCache(cache *directory.Cache) *bootstrapData {
	consensusText, hasCons := cache.LoadConsensus()
	keyCerts, err := cache.LoadKeyCerts()
	if !hasCons || err != nil || len(keyCerts) == 0 {
		return nil
	}
	fmt.Println("Loaded consensus and key certs from cache")
	return &bootstrapData{consensusText: consensusText, keyCerts: keyCerts}
}

// fetchFromAuthorities asks each directory authority in shuffled order, using
// fetch, until one supplies a consensus and key certs that validate.
// Shuffling avoids always hitting the same authority first, distributing load
// and reducing predictability for network observers.
func fetchFromAuthorities(
	fetch func(*directory.DirAuthority, *slog.Logger) (*bootstrapData, error),
	cache *directory.Cache, logger *slog.Logger,
) (*directory.Consensus, error) {
	fmt.Println("Fetching consensus from directory authorities...")
	auths := shuffleAuthorities()
	for i := range auths {
		data, err := fetch(&auths[i], logger)
		if err != nil {
			logger.Warn("bootstrap from authority failed", "authority", auths[i].Nickname, "error", err)
			continue
		}
		consensus, err := validateAndParseConsensus(data.consensusText, data.keyCerts, cache, logger)
		if err != nil {
			logger.Warn("authority sent an unusable consensus", "authority", auths[i].Nickname, "error", err)
			continue
		}
		cacheBootstrapData(data, cache, logger)
		return consensus, nil
	}
	return nil, errors.New("no directory authority supplied a valid consensus")
}

// shuffleAuthorities returns a shuffled copy of DirAuthorities to distribute
// load and reduce predictability for network observers.
func shuffleAuthorities() []directory.DirAuthority {
	auths := make([]directory.DirAuthority, len(directory.DirAuthorities))
	copy(auths, directory.DirAuthorities)
	rand.Shuffle(len(auths), func(i, j int) { auths[i], auths[j] = auths[j], auths[i] })
	return auths
}

// bootstrapFromAuthority fetches consensus and key certs from a single
// directory authority over one bootstrap circuit. The sequence is:
// (1) fetch ntor key via FetchAuthorityDescriptor (plaintext HTTP),
// (2) build 1-hop bootstrap circuit via BootstrapCircuit with identity pinning,
// (3) fetch consensus via FetchConsensus(circ),
// (4) fetch key certs via FetchKeyCerts(circ),
// (5) close bootstrap circuit and link.
func bootstrapFromAuthority(auth *directory.DirAuthority, logger *slog.Logger) (*bootstrapData, error) {
	relayInfo, err := directory.FetchAuthorityDescriptor(auth)
	if err != nil {
		return nil, fmt.Errorf("fetch descriptor: %w", err)
	}
	circ, l, err := directory.BootstrapCircuit(auth, relayInfo, logger)
	if err != nil {
		return nil, fmt.Errorf("bootstrap circuit: %w", err)
	}
	defer func() { _ = circ.Destroy(); _ = l.Close() }()

	text, err := directory.FetchConsensus(circ)
	if err != nil {
		return nil, fmt.Errorf("fetch consensus: %w", err)
	}
	fmt.Printf("  Fetched consensus (%d bytes)\n", len(text))

	keyCerts, err := directory.FetchKeyCerts(circ)
	if err != nil {
		return nil, fmt.Errorf("fetch key certs: %w", err)
	}
	fmt.Printf("  Fetched %d authority key certificates\n", len(keyCerts))

	return &bootstrapData{consensusText: text, keyCerts: keyCerts}, nil
}

// cacheBootstrapData saves fetched key certs to the local cache.
// Note: consensus caching happens separately in validateAndParseConsensus,
// after signature validation, so that only verified consensuses are cached.
func cacheBootstrapData(data *bootstrapData, cache *directory.Cache, logger *slog.Logger) {
	if err := cache.SaveKeyCerts(data.keyCerts); err != nil {
		logger.Warn("failed to cache key certs", "error", err)
	}
}

// validateAndParseConsensus checks and parses a consensus, and caches it if it
// is valid.
func validateAndParseConsensus(text string, keyCerts []directory.KeyCert, cache *directory.Cache, logger *slog.Logger) (*directory.Consensus, error) {
	if err := directory.ValidateSignatures(text, keyCerts); err != nil {
		return nil, fmt.Errorf("validate signatures: %w", err)
	}
	fmt.Println("  Consensus cryptographically verified (≥5 RSA signatures)")

	consensus, err := directory.ParseConsensus(text)
	if err != nil {
		return nil, fmt.Errorf("parse consensus: %w", err)
	}
	fmt.Printf("  Parsed: %d relays, valid until %s\n", len(consensus.Relays), consensus.ValidUntil.Format(time.RFC3339))

	if err := directory.ValidateFreshness(consensus); err != nil {
		return nil, fmt.Errorf("validate freshness: %w", err)
	}
	if err := cache.SaveConsensus(text, consensus.FreshUntil, consensus.ValidUntil); err != nil {
		logger.Warn("failed to cache consensus", "error", err)
	}
	return consensus, nil
}

// populateMicrodescriptors reduces the consensus to its useful relays and fills
// in their microdescriptors from the cache and the authorities. It returns an
// error if too few are available to build circuits safely.
func populateMicrodescriptors(consensus *directory.Consensus, cache *directory.Cache, logger *slog.Logger) error {
	fmt.Println("Fetching microdescriptors...")
	usefulRelays := filterUsefulRelays(consensus.Relays)
	consensus.Relays = usefulRelays
	fmt.Printf("  %d relays with useful flags\n", len(usefulRelays))

	cachedCount := cache.LoadMicrodescriptors(usefulRelays)
	if cachedCount > 0 {
		fmt.Printf("  Loaded %d relays from microdescriptor cache\n", cachedCount)
	}

	err := fetchMissingMicrodescriptors(fetchMicrodescFromAuthority, consensus, logger)

	ntorCount := countNtorKeys(usefulRelays)
	fmt.Printf("  %d relays with ntor keys\n", ntorCount)

	if err := cache.SaveMicrodescriptors(usefulRelays); err != nil {
		logger.Warn("failed to cache microdescriptors", "error", err)
	}
	return err
}

// filterUsefulRelays returns relays with Running+Valid and at least one useful flag.
func filterUsefulRelays(relays []directory.Relay) []directory.Relay {
	var useful []directory.Relay
	for _, r := range relays {
		if r.Flags.Running && r.Flags.Valid && (r.Flags.Guard || r.Flags.Exit || r.Flags.Fast || r.Flags.HSDir) {
			useful = append(useful, r)
		}
	}
	return useful
}

// fetchMissingMicrodescriptors asks directory authorities in shuffled order,
// using fetch, for the microdescriptors the consensus still lacks. One authority
// is enough if it leaves the client able to build most paths. Otherwise the next
// is asked, so that no single authority can choose which relays the client uses.
func fetchMissingMicrodescriptors(
	fetch func(*directory.DirAuthority, []directory.Relay, *slog.Logger) error,
	consensus *directory.Consensus, logger *slog.Logger,
) error {
	needFetch := countMissingNtorKeys(consensus.Relays)
	if needFetch > 0 {
		fmt.Printf("  Fetching microdescriptors for %d relays...\n", needFetch)
		auths := shuffleAuthorities()
		for i := range auths {
			if err := fetch(&auths[i], consensus.Relays, logger); err != nil {
				logger.Warn("microdesc fetch from authority failed", "authority", auths[i].Nickname, "error", err)
				continue
			}
			if directory.PathFraction(consensus) >= directory.MinPathFraction {
				return nil
			}
			logger.Warn("authority sent too few microdescriptors", "authority", auths[i].Nickname,
				"still_missing", countMissingNtorKeys(consensus.Relays))
		}
	}
	if fraction := directory.PathFraction(consensus); fraction < directory.MinPathFraction {
		return fmt.Errorf("have the microdescriptors for %.0f%% of paths, need %.0f%%", fraction*100, directory.MinPathFraction*100)
	}
	return nil
}

// countMissingNtorKeys returns the number of relays without an ntor key.
func countMissingNtorKeys(relays []directory.Relay) int {
	count := 0
	for _, r := range relays {
		if !r.HasNtorKey {
			count++
		}
	}
	return count
}

// fetchMicrodescFromAuthority builds a bootstrap circuit to the given authority
// and fetches microdescriptors via UpdateRelaysWithMicrodescriptors.
func fetchMicrodescFromAuthority(auth *directory.DirAuthority, relays []directory.Relay, logger *slog.Logger) error {
	relayInfo, err := directory.FetchAuthorityDescriptor(auth)
	if err != nil {
		return fmt.Errorf("fetch descriptor: %w", err)
	}
	circ, l, err := directory.BootstrapCircuit(auth, relayInfo, logger)
	if err != nil {
		return fmt.Errorf("bootstrap circuit: %w", err)
	}
	defer func() { _ = circ.Destroy(); _ = l.Close() }()
	return directory.UpdateRelaysWithMicrodescriptors(circ, relays)
}

func countNtorKeys(relays []directory.Relay) int {
	count := 0
	for _, r := range relays {
		if r.HasNtorKey {
			count++
		}
	}
	return count
}

func runSOCKSProxy(pool *circpool.Pool, assigner *circpool.Assigner, cb *circuitBuilder, logger *slog.Logger) {
	socksAddr := "127.0.0.1:9050"
	fmt.Printf("\nStarting SOCKS5 proxy on %s...\n", socksAddr)

	srv := &socks.Server{
		Addr:   socksAddr,
		Logger: logger,
		GetCirc: func(target string) (*circuit.Circuit, error) {
			return assigner.AssignCircuit(target)
		},
		OnionHandler: func(onionAddr string, port uint16) (io.ReadWriteCloser, error) {
			return onion.ConnectOnionService(onionAddr, port, cb.currentConsensus(), cb, logger)
		},
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigCh
		fmt.Println("\nShutting down...")
		_ = srv.Close()
		pool.Close()
	}()

	fmt.Println("Ready. Use: curl --socks5-hostname 127.0.0.1:9050 http://example.com")
	if err := srv.ListenAndServe(); err != nil {
		fmt.Printf("SOCKS5 server error: %v\n", err)
	}
}

func relayInfoFromConsensus(relay *directory.Relay) *descriptor.RelayInfo {
	return &descriptor.RelayInfo{
		NodeID:       relay.Identity,
		NtorOnionKey: relay.NtorOnionKey,
		Address:      relay.Address,
		ORPort:       relay.ORPort,
		Ed25519ID:    relay.Ed25519ID,
	}
}

// poolBuilder wraps circuitBuilder to implement circpool.CircuitBuilder.
// It builds circuits with a random exit (target=nil).
type poolBuilder struct {
	cb *circuitBuilder
}

func (pb *poolBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	built, err := pb.cb.BuildCircuit(nil)
	if err != nil {
		return nil, nil, err
	}
	built.Circuit.StartReadLoop()
	return built.Circuit, built.LinkCloser, nil
}

// circuitBuilder implements onion.CircuitBuilder. It leaves starting the read
// loop to the caller, as that interface requires.
type circuitBuilder struct {
	consensusMu sync.RWMutex
	consensus   *directory.Consensus // replaced by refreshConsensus, so read it with currentConsensus
	logger      *slog.Logger
	guards      pathselect.Guards
}

func (cb *circuitBuilder) currentConsensus() *directory.Consensus {
	cb.consensusMu.RLock()
	defer cb.consensusMu.RUnlock()
	return cb.consensus
}

func (cb *circuitBuilder) setConsensus(consensus *directory.Consensus) {
	cb.consensusMu.Lock()
	defer cb.consensusMu.Unlock()
	cb.consensus = consensus
}

func (cb *circuitBuilder) BuildCircuit(target *descriptor.RelayInfo) (*onion.BuiltCircuit, error) {
	if validUntil := cb.currentConsensus().ValidUntil; time.Since(validUntil) > maxConsensusExpired {
		return nil, fmt.Errorf("not building circuits from a consensus that expired at %s", validUntil.Format(time.RFC3339))
	}
	for attempt := 0; attempt < 3; attempt++ {
		built, err := cb.tryBuildCircuit(target)
		if errors.Is(err, pathselect.ErrNoGuard) {
			return nil, err // Trying again at once cannot help
		}
		if err != nil {
			cb.logger.Warn("circuit build attempt failed", "attempt", attempt, "error", err)
			continue
		}
		return built, nil
	}
	return nil, fmt.Errorf("failed to build circuit after 3 attempts")
}

func (cb *circuitBuilder) tryBuildCircuit(target *descriptor.RelayInfo) (*onion.BuiltCircuit, error) {
	path, err := cb.selectPath(target)
	if err != nil {
		return nil, fmt.Errorf("select path: %w", err)
	}
	guard, middle := &path.Guard, &path.Middle

	// Connect to guard, and make sure that it is the guard.
	l, err := link.HandshakeWithPinning(fmt.Sprintf("%s:%d", guard.Address, guard.ORPort), guard.Ed25519ID[:], cb.logger)
	if err != nil {
		cb.guards.Failed(guard.Identity)
		return nil, fmt.Errorf("guard handshake: %w", err)
	}

	l.StartReadLoop()

	guardInfo := relayInfoFromConsensus(guard)
	c, err := circuit.Create(l, guardInfo, cb.logger)
	if err != nil {
		cb.guards.Failed(guard.Identity)
		_ = l.Close()
		return nil, fmt.Errorf("circuit create: %w", err)
	}
	// Only the first hop says anything about the guard. The other relays can fail too.
	if !cb.guards.Succeeded(guard.Identity) {
		_ = l.Close()
		return nil, errors.New("a guard that was used before may work again")
	}

	// Extend to middle.
	middleInfo := relayInfoFromConsensus(middle)
	if err := c.Extend(middleInfo, cb.logger); err != nil {
		_ = l.Close()
		return nil, fmt.Errorf("extend to middle: %w", err)
	}

	// Extend to last hop.
	var lastHopInfo *descriptor.RelayInfo
	if target != nil {
		lastHopInfo = target
	} else {
		lastHopInfo = relayInfoFromConsensus(&path.Exit)
	}
	if err := c.Extend(lastHopInfo, cb.logger); err != nil {
		_ = l.Close()
		return nil, fmt.Errorf("extend to last hop: %w", err)
	}

	cb.logger.Info("onion circuit built", "circID", fmt.Sprintf("0x%08x", c.ID))

	return &onion.BuiltCircuit{
		Circuit:    c,
		LinkCloser: l,
		LastHop:    lastHopInfo,
	}, nil
}

// selectPath selects a path that ends at the target, or at a random exit if the
// target is nil.
func (cb *circuitBuilder) selectPath(target *descriptor.RelayInfo) (*pathselect.Path, error) {
	consensus := cb.currentConsensus() // One snapshot, as it may be replaced at any time
	lastHop, err := selectLastHop(consensus, target)
	if err != nil {
		return nil, fmt.Errorf("select exit: %w", err)
	}
	guard, err := cb.guards.Select(consensus, lastHop)
	if err != nil {
		return nil, fmt.Errorf("select guard: %w", err)
	}
	middle, err := pathselect.SelectMiddle(consensus, guard, lastHop)
	if err != nil {
		return nil, fmt.Errorf("select middle: %w", err)
	}
	return &pathselect.Path{Guard: *guard, Middle: *middle, Exit: *lastHop}, nil
}

func selectLastHop(consensus *directory.Consensus, target *descriptor.RelayInfo) (*directory.Relay, error) {
	if target == nil {
		return pathselect.SelectExit(consensus)
	}
	for i := range consensus.Relays {
		if consensus.Relays[i].Identity == target.NodeID {
			return &consensus.Relays[i], nil
		}
	}
	// Introduction points come from the onion service, so the consensus may not
	// list the target. What the service says about it is all we have then.
	return &directory.Relay{Identity: target.NodeID, Address: target.Address}, nil
}

// multiHandler fans out slog records to multiple handlers.
type multiHandler struct {
	handlers []slog.Handler
}

func (m *multiHandler) Enabled(ctx context.Context, level slog.Level) bool {
	for _, h := range m.handlers {
		if h.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

func (m *multiHandler) Handle(ctx context.Context, r slog.Record) error {
	for _, h := range m.handlers {
		if h.Enabled(ctx, r.Level) {
			if err := h.Handle(ctx, r); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *multiHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	hs := make([]slog.Handler, len(m.handlers))
	for i, h := range m.handlers {
		hs[i] = h.WithAttrs(attrs)
	}
	return &multiHandler{handlers: hs}
}

func (m *multiHandler) WithGroup(name string) slog.Handler {
	hs := make([]slog.Handler, len(m.handlers))
	for i, h := range m.handlers {
		hs[i] = h.WithGroup(name)
	}
	return &multiHandler{handlers: hs}
}
