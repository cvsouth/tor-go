package pathselect

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/internal/atomicfile"
	"github.com/cvsouth/tor-go/internal/warnlimit"
)

// The values that guard-spec suggests, unless noted.
const (
	primaryGuards    = 3  // N_PRIMARY_GUARDS
	minSample        = 20 // MIN_FILTERED_SAMPLE
	maxSample        = 60 // MAX_SAMPLE_SIZE
	maxSamplePercent = 20 // MAX_SAMPLE_THRESHOLD, of all guards
	day              = 24 * time.Hour
	sampledLifetime  = 120 * day // GUARD_LIFETIME
	usedLifetime     = 60 * day  // GUARD_CONFIRMED_MIN_LIFETIME
	unlistedLimit    = 20 * day  // REMOVE_UNLISTED_GUARDS_AFTER

	// How often to retry the known guards while nothing shows that the network is
	// up. This is not in the spec. It lets the client recover soon after an outage.
	outageRetry = 10 * time.Second
	// How long the guards ahead must have been failing before the client contacts
	// a guard it has not used. Doubles for each such guard, and for each guard ahead
	// after the first three, used or not: otherwise letting every new guard work
	// for a moment would keep the delay short. The spec has no delay.
	newGuardDelay = 30 * time.Second
	// A guard has failed if a new link to it goes silent this soon after the last one
	// did, not counting the time that the client then stayed away from it. This is not
	// in the spec: there, a guard that creates circuits works.
	silentAgain = 2 * time.Minute
	// The longest wait before trying such a guard again. It is short, as a bad connection
	// of the client looks the same. C Tor starts with this for its primary guards.
	maxSilentDelay = 10 * time.Minute
)

// ErrNoGuard means that every guard that suits the circuit has failed recently, and
// that it is too early to try one of them again or to turn to a new one.
var ErrNoGuard = errors.New("no entry guard to try yet")

// Guards chooses the first hop of circuits. That relay sees the client's address,
// so a client that keeps drawing new ones soon connects to a hostile one. Guards
// keeps to the same few instead, in a fixed order and across restarts. It is a
// reduced version of https://spec.torproject.org/guard-spec/index.html.
//
// The client is meant to use the first guard that works. It knows the first three
// guards and those it has used before, and tries them freely. Only while all of them
// fail does it turn to new guards, ever more slowly. Otherwise anyone able to make
// connections fail could walk the client through guards until it reaches theirs.
//
// The zero value is ready for use and keeps its guards in memory only.
type Guards struct {
	Dir    string        // Directory for the state file; empty for none
	Logger *slog.Logger  // slog.Default() if nil
	Routes func() Routes // Returns the present ones; always IPv4 only if nil

	// Bridges has the addresses of the bridges to use instead of guards. The relay that
	// Select returns has nothing but that address then, and the consensus can be an empty one.
	Bridges []netip.AddrPort

	mu        sync.Mutex
	loaded    bool
	unsaved   bool
	warnings  warnlimit.Limit      // about saving
	sample    []*guard             // In order of preference: used guards first, then as sampled
	consensus *directory.Consensus // The latest one that Select was given
	routes    Routes               // The latest ones; see updateRoutes
	version   ipVersion            // Of the last connection that the client used
}

// guard is a sampled guard. The exported fields are kept in the state file. Their
// dates are moved back at random, so that nobody can tell when a guard will expire
// from seeing when the client started to use it.
type guard struct {
	Identity      relayID   `json:"identity"`
	SampledOn     time.Time `json:"sampled_on"`
	UsedOn        time.Time `json:"used_on,omitzero"`        // First used; zero if never
	UnlistedSince time.Time `json:"unlisted_since,omitzero"` // Zero if listed
	// For bridges only: its retryDelay if it is failing while another one works, or else 0
	LeaveAlone time.Duration `json:"leave_alone,omitzero"`
	DeadEnd    bool          `json:"dead_end,omitzero"` // For bridges only: CannotExtend has found this

	relay    *directory.Relay // In the current consensus; nil if not listed as a guard
	contacts [2]contact       // Over IPv4 and over IPv6

	deadEnd deadEnd // For bridges only
}

// contact is what happened when the client connected to a guard over one version of IP.
type contact struct {
	workedAt     time.Time     // Last success; zero if it failed since
	failingSince time.Time     // First failure since it last worked; zero if none
	failedAt     time.Time     // Last failure
	retryDelay   time.Duration // Wait after failedAt
	networkWasUp [2]bool       // At the last failure, over IPv4 and over IPv6; see latestSuccess
	silentAt     time.Time     // When a link to it last went silent, by the wall clock
	silentDelay  time.Duration // retryDelay if that was a failure; Succeeded does not reset it
}

// relayID is an RSA identity, written in hex.
type relayID [20]byte

func (id relayID) MarshalText() ([]byte, error) {
	return hex.AppendEncode(nil, id[:]), nil
}

func (id *relayID) UnmarshalText(text []byte) error {
	if len(text) != hex.EncodedLen(len(id)) {
		return fmt.Errorf("relay identity has %d digits", len(text))
	}
	_, err := hex.Decode(id[:], text)
	return err
}

// Select returns the guard for a new circuit that ends at lastHop. A client should
// pass nil and then select a last hop that suits the guard: otherwise it uses another
// guard whenever the last hop is near the first one. Report the outcome of connecting to the guard with Failed
// or Succeeded. The error is ErrNoGuard if there is no guard to try at this time.
func (s *Guards) Select(consensus *directory.Consensus, lastHop *directory.Relay) (*FirstHop, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	due, err := s.due(consensus, lastHop)
	if err != nil {
		return nil, err
	}
	if len(due) == 0 {
		return nil, ErrNoGuard
	}
	return due[0].firstHop(), nil
}

// due returns the guards that the client may connect to now for a circuit to lastHop, in
// the order in which to try them. Caller must hold s.mu.
func (s *Guards) due(consensus *directory.Consensus, lastHop *directory.Relay) ([]way, error) {
	now := time.Now()
	if err := s.update(consensus, now); err != nil {
		return nil, err
	}

	s.updateRoutes()
	candidates := s.candidates(lastHop, now)
	worked, failed := latestSuccess(candidates), latestFailure(candidates)
	candidates = slices.DeleteFunc(candidates, func(g way) bool { return !s.isDue(g, worked, failed, now) })
	if worked == ([2]time.Time{}) {
		// Take turns while nothing works, also between IPv4 and IPv6. Always starting with the
		// first guard would leave no time for the others if connecting to it takes long to fail.
		slices.SortStableFunc(candidates, func(a, b way) int {
			return cmp.Or(failed[a.version].Compare(failed[b.version]), a.failedAt.Compare(b.failedAt))
		})
	}
	return candidates, nil
}

// candidates returns the guards that suit a circuit to lastHop and that the client
// may contact now, in order of preference.
func (s *Guards) candidates(lastHop *directory.Relay, now time.Time) []way {
	var candidates []way
	var lastFailing time.Time // When the last of the guards ahead began to fail
	newGuards := true
	delay := newGuardDelay
	for _, sampled := range s.sample {
		g, ok := s.usual(sampled)
		if !ok {
			continue
		}
		known := s.known(sampled)
		if !g.relay.HasNtorKey {
			// Its microdescriptor is missing. If the client knows the guard, that is
			// no reason to turn to a new one.
			newGuards = newGuards && !known
			continue
		}
		if lastHop != nil && conflict(g.relay, lastHop) {
			continue
		}
		if !known {
			if !newGuards || now.Sub(lastFailing) < delay {
				break
			}
		}
		candidates = append(candidates, g)
		if !known || len(candidates) > primaryGuards {
			delay = min(2*delay, sampledLifetime) // The limit prevents an overflow
		}
		if g.failingSince.After(lastFailing) {
			lastFailing = g.failingSince
		}
	}
	return s.addOthers(candidates, now)
}

// Failed reports that a connection to the guard could not be made, or that it did
// not create a circuit. The attempt began at the given time: attempts at the same
// time fail for the same reason, so only the first of these failures counts.
func (s *Guards) Failed(hop *FirstHop, began time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.find(hop.Identity, hop.Addr)
	if !ok || !began.After(g.failedAt) { // They can be equal, as some clocks tick coarsely
		return
	}
	now := time.Now()
	waited := g.retryDelay
	if waited > 0 {
		// A client that makes few circuits has left the guard alone for longer than that.
		// If the wait did not grow from there, it would try a dead guard nearly every time.
		waited = max(waited, now.Sub(g.failedAt))
	}
	s.fail(g, now, waited)
}

// Silent reports that a link to the guard at addr, opened at the given time, has gone silent:
// the guard no longer answers, although the connection is open. Once, that says nothing
// about the guard, as the connection can have died while the computer was suspended. But
// it is a failure if the next link soon goes silent too, even if the guard created
// circuits on it. This is meant for link.Links.OnSilent.
func (s *Guards) Silent(identity [20]byte, addr string, opened time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	addrPort, err := netip.ParseAddrPort(addr)
	g, ok := s.find(identity, addrPort)
	if err != nil || !ok {
		return
	}
	now := time.Now()
	// The monotonic clock can stop while the computer is suspended. By that clock, links
	// that died in different suspends could all have gone silent soon after each other.
	wall := now.Round(0)
	again := !opened.Before(g.silentAt) && wall.Sub(g.silentAt) < g.silentDelay+silentAgain
	g.silentAt = wall
	if !again {
		g.silentDelay = 0
		return
	}
	g.retryDelay = max(g.retryDelay, g.silentDelay)
	s.fail(g, now, g.retryDelay)
	g.retryDelay = min(g.retryDelay, maxSilentDelay)
	g.silentDelay = g.retryDelay
	s.logger().Info("guard went silent again on a new link, trying others first", "retry_in", g.retryDelay.Round(time.Second))
}

// fail notes a failure of the guard, which the client had left alone for the given time
// because of earlier ones. Caller must hold s.mu.
func (s *Guards) fail(g way, now time.Time, waited time.Duration) {
	g.workedAt = time.Time{}
	g.failedAt = now
	if g.failingSince.IsZero() {
		g.failingSince = now
	}
	worked := latestSuccess(s.candidates(nil, now))
	g.networkWasUp = [2]bool{!worked[ipv4].IsZero(), !worked[ipv6].IsZero()}
	// During an outage, failures say nothing about the guard and must not add up.
	if g.networkWasUp != ([2]bool{}) || g.retryDelay == 0 {
		g.retryDelay = nextDelay(waited, s.known(g.guard))
	}
	if len(s.Bridges) > 0 && g.networkWasUp != ([2]bool{}) {
		g.LeaveAlone, s.unsaved = g.retryDelay, true
	}
}

// Succeeded reports that the guard created a circuit. If it returns false, close
// that circuit and select a guard again: a guard that the client would rather use
// may only have failed because the network was down.
func (s *Guards) Succeeded(hop *FirstHop) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.find(hop.Identity, hop.Addr)
	if !ok {
		return true
	}
	if g.DeadEnd {
		return true // This says nothing new. Extended tells when it is of use again
	}
	now := time.Now()
	g.workedAt = now
	g.forgetFailures()
	if g.LeaveAlone > 0 {
		g.LeaveAlone, s.unsaved = 0, true
	}

	i := slices.Index(s.sample, g.guard)
	known, retry := s.known(g.guard), false
	for _, ahead := range s.knownWays(s.sample[:i+1]) {
		if ahead != g && ahead.retryDelay > 0 && !ahead.networkWasUp[g.version] {
			// One that went silent creates circuits, so trying it at once would show
			// nothing. It can wait, unless the client would have to use a new guard.
			if !ahead.failedAt.Equal(ahead.silentAt) || !known {
				ahead.retryDelay = 0
			}
			retry = true
		}
	}
	if retry && !known {
		return false
	}
	if g.version != s.version {
		s.version = g.version
		s.logger().Info("entry guards are now reached over " + g.version.String())
	}

	if g.UsedOn.IsZero() {
		// Move it behind the guards that were used before it.
		unused := slices.IndexFunc(s.sample, func(other *guard) bool { return other.UsedOn.IsZero() })
		s.sample = slices.Insert(slices.Delete(s.sample, i, i+1), unused, g.guard)
		g.UsedOn = randomPast(now, sampledLifetime/10)
		s.unsaved = true
		s.save()
	}
	return true
}

func (c *contact) forgetFailures() {
	c.failingSince, c.failedAt, c.retryDelay = time.Time{}, time.Time{}, 0
}

// find returns the guard and the version of IP that addr belongs to.
func (s *Guards) find(identity [20]byte, addr netip.AddrPort) (w way, ok bool) {
	if len(s.Bridges) > 0 {
		identity = bridgeID(addr)
	}
	i := slices.IndexFunc(s.sample, func(g *guard) bool { return g.Identity == identity })
	if i < 0 {
		return way{}, false
	}
	if len(s.Bridges) > 0 {
		return s.usual(s.sample[i])
	}
	return s.sample[i].over(versionOf(addr)), true
}

// knownWays returns the ways to reach those of the guards that the client knows.
func (s *Guards) knownWays(guards []*guard) (ways []way) {
	for _, g := range guards {
		if usual, ok := s.usual(g); ok && s.known(g) {
			ways = append(ways, usual)
		}
	}
	return append(ways, s.others(ways)...)
}

// known reports whether the client may contact the guard at any time: it has used
// it before, or it is one of the first guards that are listed and can be reached, or it is
// a bridge.
func (s *Guards) known(g *guard) bool {
	if _, ok := s.usual(g); !ok {
		return false
	}
	if !g.UsedOn.IsZero() || len(s.Bridges) > 0 {
		return true
	}
	primary := 0
	for _, other := range s.sample {
		if _, ok := s.usual(other); !ok {
			continue
		}
		if primary++; primary > primaryGuards {
			return false
		}
		if other == g {
			return true
		}
	}
	return false
}

// latestSuccess returns when one of the candidates last worked and has not failed since,
// over IPv4 and over IPv6. If there is one, the network counts as up, and the failure of
// another guard as its own. Otherwise the network may be down. It does not matter how long
// ago the guard worked, as the client may make few circuits: if the network has gone down,
// the client turns to that guard next, and it fails too. This is why others than the
// candidates do not count.
func latestSuccess(candidates []way) (last [2]time.Time) {
	for _, g := range candidates {
		if g.workedAt.After(last[g.version]) {
			last[g.version] = g.workedAt
		}
	}
	return last
}

// latestFailure returns when one of the candidates last failed, over IPv4 and over IPv6.
func latestFailure(candidates []way) (last [2]time.Time) {
	for _, g := range candidates {
		if g.failedAt.After(last[g.version]) {
			last[g.version] = g.failedAt
		}
	}
	return last
}

// isDue reports whether it is time to try the guard. If the guard did not fail, it is.
func (s *Guards) isDue(g way, worked, failed [2]time.Time, now time.Time) bool {
	if g.failedAt.IsZero() {
		return true
	}
	delay, lastFailed := g.retryDelay, g.failedAt
	if worked == ([2]time.Time{}) {
		if s.known(g.guard) {
			delay = min(delay, outageRetry)
		}
		return now.Sub(g.failedAt) >= delay
	}
	if worked[g.version].IsZero() {
		lastFailed = failed[g.version] // It is the version of IP that fails, so try one guard at a time
	}
	// Failing can take longer than the delay. Use a guard that works before
	// trying this one again.
	return now.Sub(g.failedAt) >= delay && (!worked[ipv4].Before(lastFailed) || !worked[ipv6].Before(lastFailed))
}

// nextDelay returns how long to wait for the next retry, using the "decorrelated
// jitter" algorithm of dir-spec with the values of guard-spec.
func nextDelay(waited time.Duration, known bool) time.Duration {
	base, limit := 10*time.Minute, 36*time.Hour // GUARDS_RETRY_SCHED
	if known {
		base, limit = 30*time.Second, 6*time.Hour // PRIMARY_GUARDS_RETRY_SCHED
	}
	return min(base+randomDuration(3*waited-base), limit)
}

// update applies the consensus to the sample: it notes which guards are listed,
// drops those that are too old, and adds new ones if few are left.
func (s *Guards) update(consensus *directory.Consensus, now time.Time) error {
	s.load()

	// A circuit that was begun before the consensus was replaced must not bring the
	// old one back.
	if s.consensus != nil && consensus.ValidAfter.Before(s.consensus.ValidAfter) {
		consensus = s.consensus
	}
	s.consensus = consensus

	listed := make(map[relayID]*directory.Relay)
	for i := range consensus.Relays {
		if r := &consensus.Relays[i]; canBeGuard(r) {
			listed[r.Identity] = r
		}
	}
	if len(s.Bridges) > 0 {
		listed = s.listBridges()
	}
	for _, g := range s.sample {
		relay := listed[g.Identity]
		for _, version := range []ipVersion{ipv4, ipv6} {
			if relay != nil && (g.relay == nil || !sameContact(relay, g.relay, version)) {
				// It is back, or has another address or key, so it may well work now.
				g.contacts[version].forgetFailures()
			}
		}
		g.relay = relay
	}
	// An outdated consensus, or a wrong clock, must not make the client drop guards.
	if !now.Before(consensus.ValidAfter) && now.Before(consensus.ValidUntil) {
		s.dropOld(now)
	}
	if err := s.fill(consensus, listed, now); err != nil {
		return err
	}
	s.save()
	return nil
}

// sameContact reports whether connecting to the relay takes the same address and keys.
func sameContact(a, b *directory.Relay, version ipVersion) bool {
	return address(a, version) == address(b, version) && a.Ed25519ID == b.Ed25519ID && a.NtorOnionKey == b.NtorOnionKey
}

// canBeGuard reports whether the consensus lists the relay as a guard, and it is
// not known to lack the Ed25519 identity that authenticates the link to it.
func canBeGuard(r *directory.Relay) bool {
	return r.Flags.Guard && r.Flags.Fast && r.Flags.Running && r.Flags.Valid && (r.HasEd25519 || !r.HasNtorKey)
}

func (s *Guards) dropOld(now time.Time) {
	for _, g := range s.sample {
		// The clock may have been ahead when a date was set.
		for _, date := range []*time.Time{&g.SampledOn, &g.UsedOn, &g.UnlistedSince} {
			if date.After(now) {
				*date = now.UTC()
				s.unsaved = true
			}
		}
		if g.relay != nil && !g.UnlistedSince.IsZero() {
			g.UnlistedSince = time.Time{}
			s.unsaved = true
		}
		if g.relay == nil && g.UnlistedSince.IsZero() {
			g.UnlistedSince = randomPast(now, unlistedLimit/5)
			s.unsaved = true
		}
	}

	kept := slices.DeleteFunc(s.sample, func(g *guard) bool {
		if !g.UnlistedSince.IsZero() && now.Sub(g.UnlistedSince) > unlistedLimit {
			return true
		}
		if !g.UsedOn.IsZero() {
			return now.Sub(g.UsedOn) > usedLifetime
		}
		return now.Sub(g.SampledOn) > sampledLifetime
	})
	if len(kept) < len(s.sample) {
		s.unsaved = true
	}
	s.sample = kept
}

// fill adds guards to the sample until enough of its guards are listed. Unlike in
// the spec, guards that fail count as well, so failures never add new guards.
func (s *Guards) fill(consensus *directory.Consensus, listed map[relayID]*directory.Relay, now time.Time) error {
	if len(s.Bridges) > 0 {
		s.fillWithBridges(listed, now)
		return nil
	}
	missing := minSample
	for _, g := range s.sample {
		if g.relay != nil {
			missing--
		}
	}
	limit := max(minSample, min(maxSample, len(listed)*maxSamplePercent/100))
	missing = min(missing, limit-len(s.sample), len(listed))
	if missing <= 0 {
		return nil
	}

	var candidates []*directory.Relay
	var weights []int64
	for i := range consensus.Relays {
		r := &consensus.Relays[i]
		if canBeGuard(r) && !slices.ContainsFunc(s.sample, func(g *guard) bool { return g.Identity == r.Identity }) {
			candidates = append(candidates, r)
			weights = append(weights, guardWeight(consensus, r))
		}
	}
	for ; missing > 0 && len(candidates) > 0; missing-- {
		i, err := weightedRandom(weights)
		if err != nil {
			return err
		}
		s.sample = append(s.sample, &guard{
			Identity:  candidates[i].Identity,
			SampledOn: randomPast(now, sampledLifetime/10),
			relay:     candidates[i],
		})
		s.unsaved = true
		candidates = slices.Delete(candidates, i, i+1)
		weights = slices.Delete(weights, i, i+1)
	}
	return nil
}

// conflictAny reports whether a relay must not be on the same path as any of the others.
func conflictAny(r *directory.Relay, others []*directory.Relay) bool {
	return slices.ContainsFunc(others, func(other *directory.Relay) bool { return conflict(r, other) })
}

// conflict reports whether two relays must not be on the same path.
func conflict(a, b *directory.Relay) bool {
	return a.Identity == b.Identity || sameNetwork(a, b) || a.SameFamily(b)
}

// randomPast returns a random time up to limit before now.
func randomPast(now time.Time, limit time.Duration) time.Time {
	return now.Add(-randomDuration(limit)).UTC().Truncate(time.Second)
}

// randomDuration returns a random duration below limit, or 0 if limit is not positive.
func randomDuration(limit time.Duration) time.Duration {
	if limit <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(limit)))
	if err != nil {
		return 0 // crypto/rand does not fail on supported systems
	}
	return time.Duration(n.Int64())
}

// guardState is the format of the state file.
type guardState struct {
	Version int      `json:"version"`
	Guards  []*guard `json:"guards"`
}

const guardStateVersion = 1

func (s *Guards) path() string {
	if len(s.Bridges) > 0 {
		return s.bridgesPath()
	}
	return filepath.Join(s.Dir, "guards.json")
}

func (s *Guards) logger() *slog.Logger {
	if s.Logger == nil {
		return slog.Default()
	}
	return s.Logger
}

// load reads the state file, once.
func (s *Guards) load() {
	if s.loaded || s.Dir == "" {
		return
	}
	s.loaded = true
	data, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		// The guards in it may still be good, so do not replace it.
		s.logger().Warn("cannot read entry guards, using new ones until the next start", "error", err)
		s.Dir = ""
		return
	}
	limit := maxSample
	if len(s.Bridges) > 0 {
		limit = math.MaxInt // It has as many as the user has set in the last weeks
	}
	if s.sample, err = parseGuardState(data, limit); err != nil {
		s.logger().Warn("entry guard file is damaged, choosing new guards", "file", s.path(), "error", err)
	}
}

func parseGuardState(data []byte, limit int) ([]*guard, error) {
	var state guardState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	if state.Version != guardStateVersion {
		return nil, fmt.Errorf("unknown version %d", state.Version)
	}
	if len(state.Guards) > limit {
		return nil, fmt.Errorf("it lists %d guards", len(state.Guards))
	}
	seen := make(map[relayID]bool)
	for _, g := range state.Guards {
		if g == nil || seen[g.Identity] {
			return nil, errors.New("empty or repeated entry")
		}
		seen[g.Identity] = true
	}
	return state.Guards, nil
}

// save writes the state file if the sample has changed. If that fails, the next
// call tries again.
func (s *Guards) save() {
	if !s.unsaved || s.Dir == "" {
		return
	}
	err := s.write()
	if err == nil {
		s.unsaved = false
		return
	}
	// As each circuit tries again, a reason is only a warning once a minute.
	level := slog.LevelDebug
	if s.warnings.Allow(rootCause(err).Error()) { // without the name of the temporary file
		level = slog.LevelWarn
	}
	s.logger().Log(context.Background(), level, "cannot save entry guards", "error", err)
}

func rootCause(err error) error {
	for {
		cause := errors.Unwrap(err)
		if cause == nil {
			return err
		}
		err = cause
	}
}

// write replaces the state file in one step, so that a crash leaves the old or the
// new one.
func (s *Guards) write() error {
	data, err := json.MarshalIndent(guardState{Version: guardStateVersion, Guards: s.sample}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	return atomicfile.Write(s.path(), data)
}
