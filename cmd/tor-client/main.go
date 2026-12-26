package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/internal/warnlimit"
	"github.com/cvsouth/tor-go/link"
	"github.com/cvsouth/tor-go/onion"
	"github.com/cvsouth/tor-go/pathselect"
	"github.com/cvsouth/tor-go/socks"
)

func main() {
	if os.Getenv("TOR_PT_MANAGED_TRANSPORT_VER") != "" {
		// Another client was given this one with -transport. Do not start as an ordinary client.
		fmt.Println("ENV-ERROR this is a Tor client and not a program for pluggable transports")
		os.Exit(2)
	}
	socksAddr := flag.String("socks-addr", "127.0.0.1:9050", "accept connections from applications that use SOCKS or an HTTP proxy at this loopback `address`")
	dnsAddr := flag.String("dns-addr", "", "also answer DNS questions, by looking names up through Tor, at this loopback `address`, for example 127.0.0.1:9053")
	debugLog := flag.String("debug-log", "", "write a debug log to `file`. It names your guard and the other relays used, which can show which onion services you visited")
	onionAuthDir := flag.String("onion-auth-dir", "", "read your keys for onion services with client authorization from the files in `directory`, which have the format of C Tor's ClientOnionAuthDir")
	onionAuthKey := flag.String("onion-auth-key", "", "print your public key for the onion service with this `address`, which its owner needs to let you in, and exit. If there is no key in -onion-auth-dir, one is made")
	extendedErrors := flag.Bool("socks-extended-errors", false, "tell applications with the SOCKS5 replies 0xF4 and 0xF5 that a key for an onion service is missing or wrong")
	showVersion := flag.Bool("version", false, "print the version and exit")
	noBridges := flag.Bool("no-bridges", false, "connect to Tor directly from now on, although this client has used bridges")
	bridgeLines, transportPrograms := bridgeFlags(), transportFlag()
	flag.Parse()
	bridges, err := bridgeLines(os.Args[1:])
	programs, transportErr := transportPrograms(os.Args[1:])
	if err := errors.Join(err, transportErr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	bridgeNames.Store(hideBridges(bridges))
	if flag.NArg() > 0 { // Most likely a flag without its dash
		fmt.Fprintf(os.Stderr, "unexpected argument: %s\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	if *showVersion {
		fmt.Printf("Daphne Tor Client %s\n", currentVersion())
		return
	}
	if *onionAuthKey != "" {
		os.Exit(runOnionAuthKey(*onionAuthDir, *onionAuthKey, os.Stdout, os.Stderr))
	}

	// First of all, so that no other program can take the port while the client
	// starts, and with it what applications want to send through Tor.
	ln, err := listenLoopback(*socksAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot accept SOCKS5 connections: %v\n", err)
		os.Exit(1)
	}
	dns, err := listenDNS(*dnsAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot answer DNS questions: %v\n", err)
		os.Exit(1)
	}

	logger, logFile := setupLogging(*debugLog)
	defer func() { _ = logFile.Close() }()
	slog.SetDefault(logger) // Some messages go to the default logger
	keys, err := openOnionKeys(*onionAuthDir, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	fmt.Printf("=== Daphne Tor Client %s ===\n", currentVersion())
	fmt.Println()

	cache := &directory.Cache{Dir: cacheDir(logger)}
	cb := newCircuitBuilder(logger)
	cb.guards.Dir, cb.guards.Logger = cache.Dir, logger // before bootstrap, which may build circuits
	if err := cb.useBridges(bridges, programs, *noBridges); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	requests := newAppRequests()
	go func() {
		cb.network.waitAtStart()
		startUp(func() error { return cb.withAdvice(bootstrap(consensusFromCache(cache), cb, cache)) }, cb.network.look, requests, cb.startRetry)
		close(requests.started)
		sayReady(ln.Addr())
		refreshConsensus(context.Background(), cb, func() (*directory.Consensus, error) {
			return fetchConsensus(cb, cache)
		}, func(consensus *directory.Consensus) {
			askForMicrodescriptors(fetchMicrodescs, directoryCachesFor(cb, consensus, 1), consensus, nil, logger)
			saveMicrodescriptors(consensus, cache, logger)
		}, cb.network.look, requests)
	}()
	pool := circpool.NewPool(&poolBuilder{cb: cb, requests: requests}, circpool.PoolConfig{Size: 3, Logger: logger})
	assigner := circpool.NewAssigner(pool)

	// It runs from the beginning, as startUp has to know of requests. They wait.
	err = runSOCKSProxy(ln, dns, pool, assigner, cb, requests, keys, *extendedErrors, logger)
	_ = os.RemoveAll(cb.tempState)
	if err != nil {
		fmt.Fprintf(os.Stderr, "SOCKS5 server error: %v\n", err)
		_ = logFile.Close()
		os.Exit(1)
	}
}

// setupLogging logs to stdout and, if debugLog is not empty, in more detail to
// that file. The returned file is nil if there is none.
func setupLogging(debugLog string) (*slog.Logger, *os.File) {
	stdoutHandler := slog.NewTextHandler(os.Stdout, logOptions(slog.LevelInfo, hideRelays))
	if debugLog == "" {
		return slog.New(stdoutHandler), nil
	}
	logFile, err := os.OpenFile(debugLog, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create log file: %v\n", err)
		os.Exit(1)
	}
	fileHandler := slog.NewJSONHandler(logFile, logOptions(slog.LevelDebug, hideOwnAddress))
	logger := slog.New(&multiHandler{handlers: []slog.Handler{fileHandler, stdoutHandler}})
	keepPrivate(logFile, logger)
	return logger, logFile
}

// keepPrivate makes sure that other users cannot read the debug log. They cannot if the
// client has created the file, but one that was there before can have any mode. If the
// client cannot change that, it warns the user.
func keepPrivate(f *os.File, logger *slog.Logger) {
	var info os.FileInfo
	readable := func() bool {
		var err error
		info, err = f.Stat()
		return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0044 != 0
	}
	if runtime.GOOS == "windows" || !readable() { // The mode says nothing about others on Windows
		return
	}
	// A link such as /dev/stderr can lead to a file that others are meant to read.
	if named, err := os.Lstat(f.Name()); err == nil && os.SameFile(named, info) {
		_ = f.Chmod(info.Mode().Perm() & 0700)
	}
	if readable() {
		logger.Warn("other users can read the debug log, which names your guard and the other relays used")
		return
	}
	logger.Info("other users could read the debug log file, so its permissions were changed")
}

// bootstrapData holds all data fetched during bootstrap.
type bootstrapData struct {
	consensusText string
	keyCerts      []directory.KeyCert
}

// bootstrap gives the circuit builder a consensus with enough microdescriptors to
// build circuits. It is valid now, unless the directories have no such consensus,
// or the clock is wrong. bootstrap starts from the given one, which comes from the
// cache and may be nil or expired. What is missing is fetched: from
// directory caches if circuits to them can be built with what there is, and
// otherwise, as on the first start, from the directory authorities.
func bootstrap(consensus *directory.Consensus, cb *circuitBuilder, cache *directory.Cache) error {
	if consensus != nil {
		setFirstConsensus(cb, consensus)
	}

	var err error
	if consensus != nil && directory.ValidateFreshness(consensus) == nil {
		err = populateMicrodescriptors(consensus, cb, cache)
	} else {
		consensus, err = fetchConsensus(cb, cache)
	}
	if err != nil {
		return err
	}
	warnAboutClock(consensus, cb.logger)
	cb.setConsensus(consensus)
	return nil
}

// setFirstConsensus lets a circuit builder that has no consensus yet build
// circuits from this one, if it has enough microdescriptors for that. With them
// the client can reach directory caches while it is still starting.
func setFirstConsensus(cb *circuitBuilder, consensus *directory.Consensus) {
	if cb.currentConsensus() == nil && directory.PathFraction(consensus) >= consensus.MinPathFraction() {
		cb.setConsensus(consensus)
	}
}

// fetchConsensus fetches a consensus that is newer than the one the circuit
// builder has, if any, and those of its microdescriptors that are neither cached
// nor in that one. If there is no newer one, it returns the one that the circuit
// builder has.
func fetchConsensus(cb *circuitBuilder, cache *directory.Cache) (*directory.Consensus, error) {
	fetch := func(server dirServer, held *directory.Consensus) (*bootstrapData, error) {
		keyCerts, _ := cache.LoadKeyCerts() // new ones are fetched if there are none
		return fetchDocuments(server, held, keyCerts, validateSignatures)
	}
	current := cb.currentConsensus()
	consensus, err := fetchNewerConsensus(consensusServers(cb), fetch, verifyConsensus, current, cache, cb.logger)
	if err != nil || consensus == current {
		return consensus, err
	}
	loadMicrodescriptors(consensus, current, cache)
	if err := populateMicrodescriptors(consensus, cb, cache); err != nil {
		return nil, err
	}
	return consensus, nil
}

// consensusFromCache returns the cached consensus with its cached
// microdescriptors, or nil if there is none or it does not validate. It need not
// be valid now, as long as it is good enough to build circuits from.
func consensusFromCache(cache *directory.Cache) *directory.Consensus {
	data := loadFromCache(cache)
	if data == nil {
		return nil
	}
	consensus, err := verifyConsensus(data.consensusText, data.keyCerts)
	if err == nil && !consensus.ReasonablyLive() {
		err = directory.ValidateFreshness(consensus)
	}
	if err != nil {
		fmt.Printf("  Not using the cached consensus: %v\n", err)
		return nil
	}
	loadMicrodescriptors(consensus, nil, cache)
	return consensus
}

// loadFromCache attempts to load consensus and key certs from the local cache.
// Returns nil if either is missing.
func loadFromCache(cache *directory.Cache) *bootstrapData {
	consensusText, hasCons := cache.LoadRecentConsensus(directory.ReasonablyLiveTime)
	keyCerts, err := cache.LoadKeyCerts()
	if !hasCons || err != nil || len(keyCerts) == 0 {
		return nil
	}
	fmt.Println("Loaded consensus and key certs from cache")
	return &bootstrapData{consensusText: consensusText, keyCerts: keyCerts}
}

// fetchNewerConsensus asks each of the servers in turn, using fetch, until one
// supplies a consensus and key certs that pass verify. It must be newer than the
// current one, if any, so that a server that sends an old one has no effect.
//
// A consensus that has expired is only used if two servers sent one, or if nobody
// has a better one. Then either this computer's clock is fast, or the authorities
// have not made a new one, and asking the others would only repeat the download. If
// that consensus is no newer than the current one, the result is the current one. With
// bridges, all servers are asked before that; see maxExpired.
//
// Each server is told which consensus the client has, so that it only sends what is new.
// If it says that nothing is, that counts as sending the consensus again: it is a claim
// that nobody can check in either case. After a diff that does not fit, the others are
// asked for the whole consensus, so that bad diffs cannot keep the client on an old one.
func fetchNewerConsensus(
	servers []dirServer,
	fetch func(server dirServer, held *directory.Consensus) (*bootstrapData, error),
	verify func(string, []directory.KeyCert) (*directory.Consensus, error),
	current *directory.Consensus, cache *directory.Cache, logger *slog.Logger,
) (*directory.Consensus, error) {
	fmt.Println("Fetching consensus...")
	best, held, expired := current, current, 0
	var bestData *bootstrapData
	var errs []error // one for each server, nil if it sent something valid
	for server := range inTurn(servers) {
		data, consensus, err := fetchVerified(server, held, fetch, verify)
		if errors.Is(err, directory.ErrBadDiff) {
			held = nil
		}
		errs = append(errs, err)
		if err != nil {
			logger.Warn("consensus fetch failed", "directory", server.name, "error", err)
			continue
		}
		problem := checkClock(consensus)
		if best == nil || consensus.ValidAfter.After(best.ValidAfter) {
			best, held, bestData = consensus, consensus, data
			if problem == nil || problem.slow() {
				break // there is no newer one
			}
		}
		logger.Warn("the consensus has expired, or is not newer than the one in use", "directory", server.name, "valid_until", consensus.ValidUntil)
		if problem != nil {
			expired++
		}
		if expired == maxExpired(servers) {
			break
		}
	}

	switch {
	case best == nil, best == current && (expired == 0 || checkClock(current) == nil):
		return nil, notSupplied(errs)
	case !best.ReasonablyLive():
		return nil, checkClock(best)
	case best == current:
		return current, nil
	}
	return cacheConsensus(best, bestData, cache, logger), nil
}

// notSupplied returns the error for when no server supplied a valid new consensus, given
// what became of each. It wraps errNotConnected if none could be reached.
func notSupplied(errs []error) error {
	err := errors.New("no directory supplied a valid new consensus")
	if slices.ContainsFunc(errs, func(err error) bool { return !errors.Is(err, errNotConnected) }) {
		return err
	}
	return fmt.Errorf("%w: %w", err, errNotConnected)
}

// fetchVerified fetches a consensus from the server and verifies it.
func fetchVerified(
	server dirServer, held *directory.Consensus,
	fetch func(dirServer, *directory.Consensus) (*bootstrapData, error),
	verify func(string, []directory.KeyCert) (*directory.Consensus, error),
) (*bootstrapData, *directory.Consensus, error) {
	data, err := fetch(server, held)
	if errors.Is(err, directory.ErrNotModified) {
		return nil, held, nil
	}
	if err != nil {
		return nil, nil, err
	}
	consensus, err := verify(data.consensusText, data.keyCerts)
	return data, consensus, err
}

// shuffleAuthorities returns a shuffled copy of DirAuthorities to distribute
// load and reduce predictability for network observers.
func shuffleAuthorities() []directory.DirAuthority {
	auths := make([]directory.DirAuthority, len(directory.DirAuthorities))
	copy(auths, directory.DirAuthorities)
	rand.Shuffle(len(auths), func(i, j int) { auths[i], auths[j] = auths[j], auths[i] })
	return auths
}

// cacheConsensus saves a new consensus and its key certs to the local cache. It
// returns the consensus to use, which is the cached one if that is newer.
func cacheConsensus(consensus *directory.Consensus, data *bootstrapData, cache *directory.Cache, logger *slog.Logger) *directory.Consensus {
	cacheBootstrapData(data, cache, logger)
	newest, err := cache.SaveNewestConsensus(data.consensusText, consensus, data.keyCerts)
	if err != nil {
		logger.Warn("failed to cache consensus", "error", err)
	}
	return newest
}

// cacheBootstrapData saves fetched key certs to the local cache.
// The consensus is cached separately, by Cache.SaveNewestConsensus.
func cacheBootstrapData(data *bootstrapData, cache *directory.Cache, logger *slog.Logger) {
	if err := cache.SaveKeyCerts(data.keyCerts); err != nil {
		logger.Warn("failed to cache key certs", "error", err)
	}
}

var validateSignatures = directory.ValidateSignatures // Changed by tests

// verifyConsensus checks the signatures on a consensus and parses it. It does not
// check whether the consensus is live.
func verifyConsensus(text string, keyCerts []directory.KeyCert) (*directory.Consensus, error) {
	if err := validateSignatures(text, keyCerts); err != nil {
		return nil, fmt.Errorf("validate signatures: %w", err)
	}
	fmt.Println("  Consensus cryptographically verified (≥5 RSA signatures)")

	consensus, err := directory.ParseConsensus(text)
	if err != nil {
		return nil, fmt.Errorf("parse consensus: %w", err)
	}
	fmt.Printf("  Parsed: %d relays, valid until %s\n", len(consensus.Relays), consensus.ValidUntil.Format(time.RFC3339))
	return consensus, nil
}

// loadMicrodescriptors reduces the consensus to its useful relays and fills in
// their microdescriptors from the cache and from the current consensus, if any.
// Without the latter, a client that cannot write to its cache would download all of
// them again at each refresh.
func loadMicrodescriptors(consensus, current *directory.Consensus, cache *directory.Cache) {
	consensus.Relays = filterUsefulRelays(consensus.Relays)
	fmt.Printf("  %d relays with useful flags\n", len(consensus.Relays))

	cachedCount := cache.LoadMicrodescriptors(consensus.Relays)
	if cachedCount > 0 {
		fmt.Printf("  Loaded %d relays from microdescriptor cache\n", cachedCount)
	}
	if current != nil {
		directory.CopyMicrodescriptors(consensus.Relays, current.Relays)
	}
}

// populateMicrodescriptors fetches the microdescriptors that the consensus still
// lacks and caches them. It returns an error if too few are available to build
// circuits safely.
func populateMicrodescriptors(consensus *directory.Consensus, cb *circuitBuilder, cache *directory.Cache) error {
	caches := func() []dirServer {
		setFirstConsensus(cb, consensus)
		return directoryCachesFor(cb, consensus, maxDirCaches)
	}
	err := fetchMissingMicrodescriptors(fetchMicrodescs, caches, cb.directServers(), consensus, cb.logger)

	ntorCount := countNtorKeys(consensus.Relays)
	fmt.Printf("  %d relays with ntor keys\n", ntorCount)

	saveMicrodescriptors(consensus, cache, cb.logger)
	return err
}

func saveMicrodescriptors(consensus *directory.Consensus, cache *directory.Cache, logger *slog.Logger) {
	if err := cache.SaveMicrodescriptors(consensus.Relays); err != nil {
		logger.Warn("failed to cache microdescriptors", "error", err)
	}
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

// fetchMissingMicrodescriptors asks the directory caches, using fetch, for the
// microdescriptors the consensus still lacks. It asks the authorities only while
// the client is not able to build most paths. As that leaves room for one of them
// to hold back relays of its choice, it then asks the caches for the rest.
func fetchMissingMicrodescriptors(
	fetch func(dirServer, []directory.Relay) error,
	caches func() []dirServer, authorities []dirServer,
	consensus *directory.Consensus, logger *slog.Logger,
) error {
	if needFetch := countMissingNtorKeys(consensus.Relays); needFetch > 0 {
		fmt.Printf("  Fetching microdescriptors for %d relays...\n", needFetch)
	}
	enough := func() bool { return directory.PathFraction(consensus) >= consensus.MinPathFraction() }
	askForMicrodescriptors(fetch, caches(), consensus, nil, logger)
	if !enough() {
		askForMicrodescriptors(fetch, authorities, consensus, enough, logger)
		askForMicrodescriptors(fetch, caches(), consensus, nil, logger)
	}
	if !enough() {
		return fmt.Errorf("have the microdescriptors for %.0f%% of paths, need %.0f%%",
			directory.PathFraction(consensus)*100, consensus.MinPathFraction()*100)
	}
	return nil
}

// askForMicrodescriptors asks each of the servers in turn, using fetch, for the
// microdescriptors the consensus lacks, until it has them all or, if enough is not
// nil, until that returns true.
func askForMicrodescriptors(
	fetch func(dirServer, []directory.Relay) error, servers []dirServer,
	consensus *directory.Consensus, enough func() bool, logger *slog.Logger,
) {
	done := func() bool {
		return countMissingNtorKeys(consensus.Relays) == 0 || enough != nil && enough()
	}
	if done() {
		return
	}
	for server := range inTurn(servers) {
		if err := fetch(server, consensus.Relays); err != nil {
			level := slog.LevelWarn
			if directory.PathFraction(consensus) >= consensus.MinPathFraction() {
				level = slog.LevelInfo // The client can do without the rest, such as relays too new for this cache
			}
			logger.Log(context.Background(), level, "microdescriptor fetch failed", "directory", server.name, "error", err)
			continue
		}
		logger.Info("fetched microdescriptors", "directory", server.name, "still_missing", countMissingNtorKeys(consensus.Relays))
		if done() {
			return
		}
	}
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

func countNtorKeys(relays []directory.Relay) int {
	count := 0
	for _, r := range relays {
		if r.HasNtorKey {
			count++
		}
	}
	return count
}

// sayReady tells the user that the client has started, and how to use it.
func sayReady(proxy net.Addr) {
	fmt.Printf("Ready. Use: curl --socks5-hostname %s http://example.com\n", proxy)
}

// runSOCKSProxy serves the connections that arrive at ln until the client is told to
// stop, and then returns nil. It also answers the DNS questions that arrive at dns, if that
// is not nil.
func runSOCKSProxy(
	ln net.Listener, dns *net.UDPConn, pool *circpool.Pool, assigner *circpool.Assigner, cb *circuitBuilder,
	requests *appRequests, keys *onionKeys, extendedErrors bool, logger *slog.Logger,
) error {
	fmt.Printf("\nStarting SOCKS5 proxy on %s...\n", ln.Addr())

	onions := newOnionClient(cb, requests, logger)
	onions.ClientKey = keys.find
	srv := &socks.Server{
		Logger:   logger,
		Assigner: assigner,
		OnionDialContext: func(ctx context.Context, req circpool.Request) (io.ReadWriteCloser, error) {
			conn, err := onions.ConnectContext(ctx, req.Host, req.Port, req.Isolation)
			return conn, keys.explain(err)
		},
		ExtendedErrors:   extendedErrors,
		WaitReadyContext: requests.wait,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	go func() {
		<-sigCh
		fmt.Println("\nShutting down...")
		_ = srv.Close()
		onions.Close()
		pool.Close()
	}()

	if dns != nil {
		go func() { _ = srv.ServeDNS(dns) }() // until srv is closed
	}
	if err := srv.Serve(ln); !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func newOnionClient(cb *circuitBuilder, requests *appRequests, logger *slog.Logger) *onion.Client {
	onions := onion.NewClient(cb, func() *directory.Consensus { return requests.freshConsensus(cb, true) }, logger)
	onions.SecondLink = cb.links.MayBeSecond
	return onions
}

func relayInfoFromConsensus(relay *directory.Relay) *descriptor.RelayInfo {
	return &descriptor.RelayInfo{
		NodeID:       relay.Identity,
		NtorOnionKey: relay.NtorOnionKey,
		Address:      relay.Address,
		ORPort:       relay.ORPort,
		IPv6:         relay.IPv6AddrPort(),
		Ed25519ID:    relay.Ed25519ID,
	}
}

// poolBuilder wraps circuitBuilder to implement circpool.ExitBuilder.
// It builds circuits with a random exit that allows the port.
type poolBuilder struct {
	cb       *circuitBuilder
	requests *appRequests // if not nil, builds wait until the client has what it needs
}

func (pb *poolBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	circ, link, _, err := pb.BuildExit(0)
	return circ, link, err
}

func (pb *poolBuilder) BuildExit(port uint16) (*circuit.Circuit, io.Closer, func(uint16) bool, error) {
	if pb.requests != nil {
		<-pb.requests.started
		pb.requests.freshConsensus(pb.cb, false)
	}
	built, exit, err := pb.cb.buildOrdinaryCircuit(buildAttempts, func(consensus *directory.Consensus, guard *directory.Relay) (*directory.Relay, error) {
		return selectExit(consensus, port, guard)
	})
	if err != nil {
		return nil, nil, nil, err
	}
	built.Circuit.ExitAllowsIPv6 = exit.AllowsIPv6Port
	built.Circuit.StartReadLoop()
	allows := func(other uint16) bool {
		// If only unstable exits allow the port, one of them has to do for it.
		return port != 0 && other == port || pathselect.SuitsPort(exit, other)
	}
	return built.Circuit, built.LinkCloser, allows, nil
}

func (pb *poolBuilder) HasExit(port uint16) bool {
	_, err := selectExit(pb.cb.currentConsensus(), port)
	return err == nil
}

// selectExit selects an exit that allows the port, or the web ports if it is 0.
func selectExit(consensus *directory.Consensus, port uint16, avoid ...*directory.Relay) (*directory.Relay, error) {
	if port == 0 {
		return pathselect.SelectExit(consensus, avoid...)
	}
	return pathselect.SelectExitForPort(consensus, port, avoid...)
}

// circuitBuilder implements onion.CircuitBuilder. It leaves starting the read
// loop to the caller, as that interface requires.
type circuitBuilder struct {
	consensusMu sync.RWMutex
	consensus   *directory.Consensus // replaced by refreshConsensus, so read it with currentConsensus
	logger      *slog.Logger
	network     routeWatch
	guards      pathselect.Guards
	bridges     bridges // Used instead of the guards if there are any
	vanguards   pathselect.Vanguards
	links       link.Links // to the guards
	warnings    warnlimit.Limit
	tempState   string // Directory for the files of transports, to be removed at the end; may be empty

	slowAttempt time.Duration // defaultSlowAttempt if 0
}

func newCircuitBuilder(logger *slog.Logger) *circuitBuilder {
	cb := &circuitBuilder{logger: logger}
	cb.guards.OverIPv6 = cb.network.overIPv6
	cb.links.OnSilent = func(relay link.Relay, opened time.Time) { cb.guards.Silent(relay.Identity, relay.Addr, opened) }
	return cb
}

func (cb *circuitBuilder) currentConsensus() *directory.Consensus {
	cb.consensusMu.RLock()
	defer cb.consensusMu.RUnlock()
	return cb.consensus
}

func (cb *circuitBuilder) setConsensus(consensus *directory.Consensus) {
	cb.links.SetParams(consensus.Params)
	cb.consensusMu.Lock()
	defer cb.consensusMu.Unlock()
	cb.consensus = consensus
}

const (
	// buildAttempts is how many circuits the client has guards create at most to get
	// one. Behind some guards, more than half of them get no answer when they are
	// extended.
	buildAttempts = 5
	// buildFailures is how many failed attempts it gives up after.
	buildFailures = 3
	// targetAttempts is how many circuits are extended to a relay that an onion service
	// may have chosen: each shows that relay one more relay next to it. But one is not
	// enough, as often it is the relay before the target that does not answer.
	targetAttempts = 2
)

// defaultSlowAttempt is how long it can take to extend a circuit before the client
// makes another attempt next to it. Most take less than a second, but if a relay does
// not answer, it takes 30 seconds to fail. The slow one goes on, as the client's
// connection may be slow.
const defaultSlowAttempt = 3 * time.Second

// BuildCircuit implements onion.CircuitBuilder. The circuits have the paths that
// vanguards-lite has for clients: guard, second-layer relay, rendezvous point; or
// guard, second-layer relay, middle, target.
func (cb *circuitBuilder) BuildCircuit(target *descriptor.RelayInfo) (*onion.BuiltCircuit, error) {
	return cb.BuildCircuitContext(context.Background(), nil, target)
}

// ExtendCircuit implements onion.Extender.
func (cb *circuitBuilder) ExtendCircuit(built *onion.BuiltCircuit, target *descriptor.RelayInfo) (*onion.BuiltCircuit, error) {
	return cb.BuildCircuitContext(context.Background(), built, target)
}

// BuildCircuitContext implements onion.ContextBuilder. It makes the first attempt to reach
// target with ready, a circuit without a target, if that is not nil.
func (cb *circuitBuilder) BuildCircuitContext(ctx context.Context, ready *onion.BuiltCircuit, target *descriptor.RelayInfo) (*onion.BuiltCircuit, error) {
	begun := make(chan *onion.BuiltCircuit, 1)
	if ready != nil {
		begun <- ready
	}
	close(begun)
	defer func() {
		if unused, ok := <-begun; ok {
			_ = unused.LinkCloser.Close()
		}
	}()

	if c := cb.currentConsensus(); !c.ReasonablyLive() {
		return nil, fmt.Errorf("%w: %w", onion.ErrNoEntry, checkClock(c))
	}
	if target == nil {
		return cb.build(circuitAttempts{left: buildAttempts}.until(ctx), func() (*unfinishedCircuit, error) {
			return cb.beginOnionCircuit(nil)
		})
	}
	// The part that the target has no influence on is built first, with attempts of its
	// own.
	return cb.build(toTarget.until(ctx), func() (*unfinishedCircuit, error) {
		built, ok := <-begun
		if !ok {
			var err error
			built, err = cb.build(toMiddle.until(ctx), func() (*unfinishedCircuit, error) {
				return cb.beginOnionCircuit(&target.NodeID)
			})
			if err != nil {
				return nil, err
			}
		}
		return &unfinishedCircuit{BuiltCircuit: built, rest: []*descriptor.RelayInfo{target}}, nil
	})
}

// beginOnionCircuit has a guard create a circuit with a path from selectOnionPath.
func (cb *circuitBuilder) beginOnionCircuit(target *[20]byte) (*unfinishedCircuit, error) {
	c, err := cb.beginCircuit(cb.selectOnionPath(target))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", onion.ErrNoEntry, err)
	}
	return c, nil
}

// slowGuard is how long a guard can take to fail before toMiddle leaves it to
// onion.Client to try the next one. If a build takes long, onion.Client thinks that the
// target does not answer. Without a network, a connection can take 10 seconds to fail.
const slowGuard = 5 * time.Second

// toMiddle is for the attempts to build the part of a circuit before its target.
var toMiddle = circuitAttempts{left: buildAttempts, slowGuard: slowGuard}

// toTarget is for the attempts to extend a circuit to a target. If the part before the
// target cannot be built, there is no point in starting over.
var toTarget = circuitAttempts{left: targetAttempts, beginFailures: buildFailures - 1}

// buildOrdinaryCircuit builds a three-hop circuit that has nothing to do with onion
// services. chooseLastHop is called for each attempt. lastHop is what it returned for
// the one that succeeded.
func (cb *circuitBuilder) buildOrdinaryCircuit(circuits int, chooseLastHop lastHopChooser) (built *onion.BuiltCircuit, lastHop *directory.Relay, err error) {
	var lastHops sync.Map // An attempt may still add to it when build returns
	built, err = cb.build(circuitAttempts{left: circuits}, func() (*unfinishedCircuit, error) {
		guard, rest, err := cb.selectOrdinaryPath(chooseLastHop)
		c, err := cb.beginCircuit(guard, rest, err)
		if err == nil {
			lastHops.Store(c.BuiltCircuit, rest[len(rest)-1])
		}
		return c, err
	})
	if err != nil {
		return nil, nil, err
	}
	last, _ := lastHops.Load(built)
	return built, last.(*directory.Relay), nil
}

// unfinishedCircuit is a circuit that is still to be extended to the given relays.
type unfinishedCircuit struct {
	*onion.BuiltCircuit
	guard *pathselect.FirstHop // nil if the circuit goes on after that
	rest  []*descriptor.RelayInfo
}

// build returns the first circuit that an attempt completes. An attempt begins a
// circuit with begin and then extends it.
func (cb *circuitBuilder) build(attempts circuitAttempts, begin func() (*unfinishedCircuit, error)) (*onion.BuiltCircuit, error) {
	if c := cb.currentConsensus(); !c.ReasonablyLive() {
		return nil, fmt.Errorf("not building circuits: %w", checkClock(c))
	}

	created := make(chan struct{})
	results := make(chan attemptResult)
	done := make(chan struct{})
	defer close(done)

	slowAttempt := cmp.Or(cb.slowAttempt, defaultSlowAttempt)
	slow := time.NewTicker(slowAttempt)
	defer slow.Stop()
	attempts.next = true
	for {
		if attempts.start() {
			go cb.attempt(begin, created, results, done)
		}
		select {
		case <-attempts.stop:
			attempts.left, attempts.stop = 0, nil
		case <-slow.C:
			attempts.slow()
		case <-created:
			attempts.created()
			slow.Reset(slowAttempt)
		case r := <-results:
			if r.err == nil {
				return r.built, nil
			}
			if !errors.Is(r.err, pathselect.ErrNoGuard) {
				cb.warnAttemptFailed(r.err)
			}
			if attempts.failed(r) {
				return nil, fmt.Errorf("failed to build circuit: %w", r.err)
			}
		}
	}
}

// warnAttemptFailed logs why an attempt failed. Without a network connection there can
// be many of these, so after the first one a reason is only a warning once a minute.
func (cb *circuitBuilder) warnAttemptFailed(err error) {
	err = cb.withAdvice(err)
	level := slog.LevelDebug
	if cb.warnings.Allow(hideRelays(err.Error())) { // the same for all relays
		level = slog.LevelWarn
	}
	cb.logger.Log(context.Background(), level, "circuit build attempt failed", "error", err)
}

// attemptResult is the outcome of one attempt to build a circuit.
type attemptResult struct {
	built   *onion.BuiltCircuit
	err     error
	began   time.Time
	created bool // whether the circuit was begun
}

// attempt makes one attempt to build a circuit. It sends to created when the circuit
// was begun, and then its result, unless done is closed.
func (cb *circuitBuilder) attempt(begin func() (*unfinishedCircuit, error), created chan<- struct{}, results chan<- attemptResult, done <-chan struct{}) {
	r := attemptResult{began: time.Now()}
	c, err := begin()
	if r.err = err; err == nil {
		r.created = true
		select {
		case created <- struct{}{}:
		case <-done:
			_ = c.LinkCloser.Close()
			return
		}
		r.built, r.err = cb.extendCircuit(c)
	}
	select {
	case results <- r:
	case <-done: // another attempt was faster, or it is no use
		if r.err == nil {
			_ = r.built.LinkCloser.Close()
		}
	}
}

// circuitAttempts decides when build makes another attempt.
//
// Attempts share the link to the guard, so if that cannot be opened they fail together.
// Therefore only one at a time waits for a guard to create its circuit. If it fails
// there, the next one may get another guard.
type circuitAttempts struct {
	next    bool // another attempt is wanted
	waiting bool // one is waiting for its guard
	running int
	left    int // circuits that may still be begun; one more may come if it is 0

	stop          <-chan struct{} // no more may be begun after it is closed; nil if it never is
	slowGuard     time.Duration   // give up if a guard takes longer to fail; never if 0
	beginFailures int
	failures      int // of circuits that were begun
	lastFailure   time.Time
}

// until returns a with stop set, so that no attempts are begun when ctx is done.
func (a circuitAttempts) until(ctx context.Context) circuitAttempts {
	a.stop = ctx.Done()
	return a
}

// start reports whether to make another attempt now.
func (a *circuitAttempts) start() bool {
	if !a.next || a.waiting || a.left <= 0 {
		return false
	}
	a.next, a.waiting = false, true
	a.running++
	return true
}

// slow notes that the last circuit to be created is taking long.
func (a *circuitAttempts) slow() {
	if !a.waiting {
		a.next = true
	}
}

func (a *circuitAttempts) created() {
	a.waiting = false
	a.left--
}

// failed notes that an attempt has failed, and reports whether to give up.
func (a *circuitAttempts) failed(r attemptResult) bool {
	a.running--
	a.next = true
	switch {
	case !r.created:
		a.waiting = false
		if a.beginFailures++; a.slowGuard > 0 && time.Since(r.began) > a.slowGuard {
			a.beginFailures = buildFailures
		}
	case !r.began.Before(a.lastFailure): // otherwise they may have failed together
		a.failures++
		a.lastFailure = time.Now()
	}
	if errors.Is(r.err, pathselect.ErrNoGuard) || max(a.beginFailures, a.failures) == buildFailures {
		a.left = 0 // Trying again at once cannot help
	}
	return a.running == 0 && a.left <= 0
}

// beginCircuit has the guard create a circuit for a path that goes on with the rest. It
// takes the results of the function that selects the path. Only this step says anything
// about the guard: the other relays can fail too.
func (cb *circuitBuilder) beginCircuit(guard *pathselect.FirstHop, rest []*directory.Relay, err error) (*unfinishedCircuit, error) {
	if err != nil {
		return nil, fmt.Errorf("select path: %w", err)
	}
	c, err := cb.createFirstHop(guard)
	if err != nil {
		return nil, err
	}
	if !cb.guards.Succeeded(guard) {
		_ = c.Close()
		return nil, errors.New("a guard that was used before may work again")
	}
	c.ExtendByEd25519ID = cb.currentConsensus().ExtendByEd25519ID()
	if cb.bridges != nil {
		c.Superseded = func() bool { return cb.guards.Superseded(guard) }
	}
	begun := &unfinishedCircuit{BuiltCircuit: &onion.BuiltCircuit{Circuit: c.Circuit, LinkCloser: c}, guard: guard}
	for _, relay := range rest {
		begun.rest = append(begun.rest, relayInfoFromConsensus(relay))
	}
	return begun, nil
}

// extendCircuit completes a circuit. It closes the circuit if that fails.
func (cb *circuitBuilder) extendCircuit(c *unfinishedCircuit) (*onion.BuiltCircuit, error) {
	for _, relay := range c.rest {
		hop := len(c.Circuit.Hops) + 1
		if err := cb.extend(c, relay); err != nil {
			_ = c.LinkCloser.Close()
			return nil, fmt.Errorf("extend to hop %d: %w", hop, err)
		}
		c.LastHop = relay
		c.Path = append(c.Path, relay.NodeID)
	}

	cb.logger.Debug("circuit built", "circID", fmt.Sprintf("0x%08x", c.Circuit.ID), "hops", len(c.Circuit.Hops))

	return c.BuiltCircuit, nil
}

// extend extends a circuit to one more relay. Others are preferred to a second relay that
// is slow until it answers, and to one that has failed for some time.
//
// Somebody on the way to the guard can stop all circuits that do not go over a relay of
// theirs. If the others counted as failed then, the client would soon use only that one. So
// a relay that does not answer has only failed if it certainly had time to.
//
// Either relay can be the reason, so a bridge that does this with many others has failed too.
func (cb *circuitBuilder) extend(unfinished *unfinishedCircuit, relay *descriptor.RelayInfo) error {
	c, began := unfinished.Circuit, time.Now()
	if len(c.Hops) > 1 {
		return c.Extend(relay, cb.logger)
	}
	cb.guards.Extending(unfinished.guard)
	done := make(chan struct{})
	defer close(done)
	var hadTime atomic.Bool
	slow := time.AfterFunc(cmp.Or(cb.slowAttempt, defaultSlowAttempt), func() {
		cb.vanguards.Slow(relay.NodeID, 1)
		hadTime.Store(c.Link.HadTime(done))
	})
	err := c.Extend(relay, cb.logger)
	if err != nil && (!errors.Is(err, circuit.ErrNoAnswer) || hadTime.Load()) {
		cb.vanguards.Failed(relay.NodeID)
	}
	switch {
	case err == nil:
		cb.guards.Extended(unfinished.guard)
	case circuit.EndedByFirstRelay(err), errors.Is(err, circuit.ErrNoAnswer) && hadTime.Load():
		cb.guards.CannotExtend(unfinished.guard, relay.NodeID, began)
	}
	if !slow.Stop() {
		cb.vanguards.Slow(relay.NodeID, -1)
	}
	return err
}

// selectOnionPath selects the first three relays of a circuit for an onion service. It
// ends at a rendezvous point, or before target if that is not nil. The guard does not
// depend on the target. A service could otherwise find out which guard it is.
func (cb *circuitBuilder) selectOnionPath(target *[20]byte) (*pathselect.FirstHop, []*directory.Relay, error) {
	consensus := cb.currentConsensus() // One snapshot, as it may be replaced at any time
	guard, err := cb.selectFirstHop(consensus)
	if err != nil {
		return nil, nil, fmt.Errorf("select guard: %w", err)
	}
	second, third, err := cb.vanguards.Select(consensus, guard.Identity, target)
	if err != nil {
		return nil, nil, fmt.Errorf("select relays after the guard: %w", err)
	}
	return guard, []*directory.Relay{second, third}, nil
}

// lastHopChooser chooses a last hop that can be on a path with the guard.
type lastHopChooser func(consensus *directory.Consensus, guard *directory.Relay) (*directory.Relay, error)

// selectOrdinaryPath selects the guard before the last hop. Otherwise the client would
// use another guard for each last hop that is near the first one.
func (cb *circuitBuilder) selectOrdinaryPath(chooseLastHop lastHopChooser) (*pathselect.FirstHop, []*directory.Relay, error) {
	consensus := cb.currentConsensus() // One snapshot, as it may be replaced at any time
	guard, err := cb.selectFirstHop(consensus)
	if err != nil {
		return nil, nil, fmt.Errorf("select guard: %w", err)
	}
	lastHop, err := chooseLastHop(consensus, guard.Relay)
	if err != nil {
		return nil, nil, fmt.Errorf("select last hop: %w", err)
	}
	middle, err := pathselect.SelectMiddle(consensus, guard.Relay, lastHop)
	if err != nil {
		return nil, nil, fmt.Errorf("select middle: %w", err)
	}
	return guard, []*directory.Relay{middle, lastHop}, nil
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
