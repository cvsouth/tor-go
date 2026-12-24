package main

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
)

// TestLoadFromCacheMiss verifies that loadFromCache returns nil when
// no cached consensus exists. This confirms the cache-miss path triggers
// fetching (which uses a circuit), not an error.
func TestLoadFromCacheMiss(t *testing.T) {
	cache := &directory.Cache{Dir: t.TempDir()}
	data := loadFromCache(cache)
	if data != nil {
		t.Fatal("expected nil from empty cache")
	}
}

// TestLoadFromCacheNonexistentDir verifies that a cache pointed at a
// nonexistent directory returns nil gracefully (no panic).
func TestLoadFromCacheNonexistentDir(t *testing.T) {
	cache := &directory.Cache{Dir: "/nonexistent/dir/that/does/not/exist"}
	data := loadFromCache(cache)
	if data != nil {
		t.Fatal("expected nil from nonexistent dir cache")
	}
}

// TestLoadFromCacheHitNoCircuit verifies the cache-hit path works without
// creating any circuit. We store a valid consensus and key certs in cache,
// then verify loadFromCache returns them directly.
func TestLoadFromCacheHitNoCircuit(t *testing.T) {
	atKeyCertTime(t, testLoadFromCacheHitNoCircuit)
}

func testLoadFromCacheHitNoCircuit(t *testing.T) {
	cache := &directory.Cache{Dir: t.TempDir()}

	// Create a minimal consensus text and save it with future validity.
	consensusText := "network-status-version 3 microdesc\nvalid-after 2025-01-01 00:00:00\nfresh-until 2099-01-01 00:00:00\nvalid-until 2099-01-01 00:00:00\n"
	freshUntil := time.Now().Add(24 * time.Hour)
	validUntil := time.Now().Add(48 * time.Hour)

	if err := cache.SaveConsensus(consensusText, freshUntil, validUntil); err != nil {
		t.Fatalf("SaveConsensus: %v", err)
	}

	keyCerts := realKeyCerts(t)
	if err := cache.SaveKeyCerts(keyCerts); err != nil {
		t.Fatalf("SaveKeyCerts: %v", err)
	}

	// Load from cache — no circuit should be needed.
	data := loadFromCache(cache)
	if data == nil {
		t.Fatal("expected a cache hit")
		return // unreachable; helps staticcheck SA5011
	}
	if data.consensusText != consensusText {
		t.Fatalf("consensus text mismatch: got %d bytes, want %d bytes", len(data.consensusText), len(consensusText))
	}
	if len(data.keyCerts) != 1 {
		t.Fatalf("expected 1 key cert, got %d", len(data.keyCerts))
	}
}

// TestLoadFromCacheConsensusWithoutKeyCerts verifies that having a valid
// consensus but no key certs results in a cache miss.
func TestLoadFromCacheConsensusWithoutKeyCerts(t *testing.T) {
	cache := &directory.Cache{Dir: t.TempDir()}

	consensusText := "network-status-version 3 microdesc\n"
	freshUntil := time.Now().Add(24 * time.Hour)
	validUntil := time.Now().Add(48 * time.Hour)

	if err := cache.SaveConsensus(consensusText, freshUntil, validUntil); err != nil {
		t.Fatalf("SaveConsensus: %v", err)
	}
	// Deliberately do NOT save key certs.

	data := loadFromCache(cache)
	if data != nil {
		t.Fatal("expected nil when consensus exists but key certs are missing")
	}
}

// TestLoadFromCacheEmptyDir verifies that an empty cache dir string
// results in a cache miss.
func TestLoadFromCacheEmptyDir(t *testing.T) {
	cache := &directory.Cache{Dir: ""}
	data := loadFromCache(cache)
	if data != nil {
		t.Fatal("expected nil from empty dir cache")
	}
}

// TestLoadFromCacheExpiredConsensus verifies that an expired consensus
// in cache results in a cache miss (nil return).
func TestLoadFromCacheExpiredConsensus(t *testing.T) {
	cache := &directory.Cache{Dir: t.TempDir()}

	consensusText := "network-status-version 3 microdesc\n"
	// Expired validity.
	freshUntil := time.Now().Add(-48 * time.Hour)
	validUntil := time.Now().Add(-24 * time.Hour)

	if err := cache.SaveConsensus(consensusText, freshUntil, validUntil); err != nil {
		t.Fatalf("SaveConsensus: %v", err)
	}

	data := loadFromCache(cache)
	if data != nil {
		t.Fatal("expected nil for expired consensus")
	}
}

// TestCacheBootstrapDataSavesKeyCerts verifies that cacheBootstrapData
// persists key certificates to disk.
// Note: consensus caching is tested in the directory package; this test
// focuses on key cert persistence.
func TestCacheBootstrapDataSavesKeyCerts(t *testing.T) {
	atKeyCertTime(t, func(t *testing.T) {
		cache := &directory.Cache{Dir: t.TempDir()}
		keyCerts := realKeyCerts(t)
		cacheBootstrapData(&bootstrapData{consensusText: "test consensus", keyCerts: keyCerts}, cache, testLogger())

		// Verify key certs are now loadable from cache.
		loaded, err := cache.LoadKeyCerts()
		if err != nil {
			t.Fatalf("LoadKeyCerts after save: %v", err)
		}
		if len(loaded) != 1 {
			t.Fatalf("expected 1 key cert, got %d", len(loaded))
		}
		if !loaded[0].SigningKey.Equal(keyCerts[0].SigningKey) {
			t.Fatal("signing key does not match after cache round-trip")
		}
	})
}

// atKeyCertTime runs f with a fake clock set to a time at which the
// certificate returned by realKeyCerts is valid.
func atKeyCertTime(t *testing.T, f func(t *testing.T)) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)))
		f(t)
	})
}

// realKeyCerts returns a certificate published by a real directory authority.
// The cache only accepts certificates signed by one of those.
func realKeyCerts(t *testing.T) []directory.KeyCert {
	t.Helper()
	text, err := os.ReadFile("../../directory/testdata/keycert.txt")
	if err != nil {
		t.Fatal(err)
	}
	certs, err := directory.ParseKeyCerts(string(text))
	if err != nil || len(certs) != 1 {
		t.Fatalf("ParseKeyCerts: %d certs, err %v", len(certs), err)
	}
	return certs
}

// TestFetchFromAuthoritiesBadDocuments verifies that documents that do not
// validate neither end the client nor stop it from asking the next authority,
// and that they are not cached.
func TestFetchFromAuthoritiesBadDocuments(t *testing.T) {
	cache := &directory.Cache{Dir: t.TempDir()}
	asked := make(map[string]int)
	fetch := func(server dirServer, _ *directory.Consensus) (*bootstrapData, error) {
		asked[server.name]++
		if len(asked) == 1 {
			return nil, errors.New("unreachable")
		}
		return &bootstrapData{
			consensusText: "network-status-version 3 microdesc\nvalid-until 2099-01-01 00:00:00\ndirectory-signature A B\n",
			keyCerts:      []directory.KeyCert{{IdentityFingerprint: "A", SigningKeyDigest: "B"}},
		}, nil
	}
	servers := unconnectedAuthorities()
	if consensus, err := fetchNewerConsensus(servers, fetch, verifyConsensus, nil, cache, testLogger()); err == nil {
		t.Fatalf("accepted an unsigned consensus: %+v", consensus)
	}
	for _, auth := range directory.DirAuthorities {
		if n := asked["authority "+auth.Nickname]; n != 1 {
			t.Errorf("%s was asked %d times, want once", auth.Nickname, n)
		}
	}
	if files, err := os.ReadDir(cache.Dir); err != nil || len(files) != 0 {
		t.Errorf("cached unvalidated documents: %v (err %v)", files, err)
	}
}

// TestBootstrapBadCache verifies that a cached consensus that does not validate
// is fetched again instead of ending the client.
func TestBootstrapBadCache(t *testing.T) {
	saved := directory.DirAuthorities
	defer func() { directory.DirAuthorities = saved }()
	directory.DirAuthorities = nil // so that fetching fails at once, without the network

	atKeyCertTime(t, func(t *testing.T) {
		// The consensus is in date but not signed.
		cache := &directory.Cache{Dir: t.TempDir()}
		if err := cache.SaveConsensus("network-status-version 3 microdesc\n", time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := cache.SaveKeyCerts(realKeyCerts(t)); err != nil {
			t.Fatal(err)
		}
		if loadFromCache(cache) == nil {
			t.Fatal("expected a cache hit")
		}

		cb := &circuitBuilder{logger: testLogger()}
		err := bootstrap(consensusFromCache(cache), cb, cache)
		if err == nil || cb.consensus != nil {
			t.Fatalf("accepted an unsigned consensus: %+v", cb.consensus)
		}
		if !strings.Contains(err.Error(), "no directory supplied") {
			t.Fatalf("did not go on to ask the authorities: %v", err)
		}
	})
}

// microdescTestConsensus returns a consensus whose relays all lack
// microdescriptors. Each group of three is a guard, a middle and an exit.
func microdescTestConsensus(relays int) *directory.Consensus {
	consensus := &directory.Consensus{}
	for i := range relays {
		flags := directory.RelayFlags{Running: true, Valid: true, Fast: true, Guard: i%3 == 0, Exit: i%3 == 2}
		consensus.Relays = append(consensus.Relays, directory.Relay{Flags: flags, Bandwidth: 1000})
	}
	return consensus
}

func noServers() []dirServer { return nil }

// unconnectedAuthorities returns the directory authorities for use with a function
// that only pretends to fetch from them. They are not contacted.
func unconnectedAuthorities() []dirServer {
	servers := directoryAuthorities(false, testLogger())
	for i := range servers {
		servers[i].connect = func() (*circuit.Circuit, io.Closer, error) { return nil, nil, errors.New("not connected in tests") }
	}
	return servers
}

// TestFetchMissingMicrodescriptorsAsksUntilEnough verifies that an authority
// that supplies only the relays of its choice does not decide the client's paths.
func TestFetchMissingMicrodescriptorsAsksUntilEnough(t *testing.T) {
	consensus := microdescTestConsensus(300)
	calls := 0
	fetch := func(_ dirServer, relays []directory.Relay) error {
		calls++
		supply := 3 // a complete path, and nothing else
		switch calls {
		case 2:
			return errors.New("unreachable")
		case 3:
			supply = 297
		}
		for i := range relays[:supply] {
			relays[i].HasNtorKey, relays[i].HasEd25519 = true, true
		}
		return nil
	}
	if err := fetchMissingMicrodescriptors(fetch, noServers, unconnectedAuthorities(), consensus, testLogger()); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("asked %d authorities, want 3", calls)
	}
}

// TestMissingMicrodescriptorsWarn verifies that a server without the microdescriptors
// is only worth a warning if the client cannot do without them.
func TestMissingMicrodescriptorsWarn(t *testing.T) {
	for _, known := range []int{0, 297} {
		consensus := microdescTestConsensus(300)
		for i := range known {
			consensus.Relays[i].HasNtorKey, consensus.Relays[i].HasEd25519 = true, true
		}
		var log bytes.Buffer
		askForMicrodescriptors(func(dirServer, []directory.Relay) error {
			return errors.New("not found")
		}, testServers("cache"), consensus, nil, slog.New(slog.NewTextHandler(&log, nil)))
		if warned := strings.Contains(log.String(), "level=WARN"); warned != (known == 0) || !strings.Contains(log.String(), "not found") {
			t.Errorf("with %d of 300 relays: %s", known, &log)
		}
	}
}

// TestFetchMissingMicrodescriptorsTooFew verifies that the client does not go on
// to build circuits when the authorities together supply too few relays.
func TestFetchMissingMicrodescriptorsTooFew(t *testing.T) {
	for _, supply := range []int{0, 3, 150} {
		consensus := microdescTestConsensus(300)
		calls := 0
		fetch := func(_ dirServer, relays []directory.Relay) error {
			calls++
			if supply == 0 {
				return errors.New("unreachable")
			}
			for i := range relays[:supply] {
				relays[i].HasNtorKey, relays[i].HasEd25519 = true, true
			}
			return nil
		}
		if err := fetchMissingMicrodescriptors(fetch, noServers, unconnectedAuthorities(), consensus, testLogger()); err == nil {
			t.Errorf("%d of 300 relays: expected an error", supply)
		}
		if calls != len(directory.DirAuthorities) {
			t.Errorf("%d of 300 relays: asked %d authorities, want all %d", supply, calls, len(directory.DirAuthorities))
		}
	}
}

// TestFetchMissingMicrodescriptorsAuthoritiesDown verifies that a client whose
// cache already covers enough paths can start without the authorities.
func TestFetchMissingMicrodescriptorsAuthoritiesDown(t *testing.T) {
	consensus := microdescTestConsensus(300)
	for i := range consensus.Relays[:290] {
		consensus.Relays[i].HasNtorKey, consensus.Relays[i].HasEd25519 = true, true
	}
	fetch := func(dirServer, []directory.Relay) error {
		return errors.New("unreachable")
	}
	if err := fetchMissingMicrodescriptors(fetch, noServers, unconnectedAuthorities(), consensus, testLogger()); err != nil {
		t.Fatal(err)
	}
}

// TestSetupLoggingDebugLogIsOptIn verifies that nothing is written to disk
// unless a debug log is asked for.
func TestSetupLoggingDebugLogIsOptIn(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	logger, logFile := setupLogging("")
	logger.Debug("connecting", "addr", "192.0.2.1:443")
	if logFile != nil {
		t.Fatalf("opened %s", logFile.Name())
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("wrote files: %v (err %v)", files, err)
	}

	path := filepath.Join(dir, "my.log")
	logger, logFile = setupLogging(path)
	logger.Debug("connecting", "addr", "192.0.2.1:443")
	if err := logFile.Close(); err != nil {
		t.Fatal(err)
	}
	if text, err := os.ReadFile(path); err != nil || !strings.Contains(string(text), "192.0.2.1:443") {
		t.Fatalf("debug log is %q (err %v)", text, err)
	}
}

// TestDebugLogIsPrivate verifies that other users cannot read the debug log if the file
// was there before, or that the user is told that they can.
func TestDebugLogIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("files have no mode that says who can read them")
	}
	for _, tc := range []struct {
		name       string
		mode, want os.FileMode
		link       bool
		says       string
	}{
		{"private", 0600, 0600, false, ""},
		{"readable", 0644, 0600, false, "permissions were changed"},
		{"readable by the group", 0640, 0600, false, "permissions were changed"},
		{"link", 0644, 0644, true, "other users can read the debug log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "file")
			if err := os.WriteFile(file, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(file, tc.mode); err != nil { // whatever the umask is
				t.Fatal(err)
			}
			path := file
			if tc.link {
				path = filepath.Join(dir, "link")
				if err := os.Symlink(file, path); err != nil {
					t.Fatal(err)
				}
			}
			output := stdoutOf(t, func() {
				_, logFile := setupLogging(path)
				_ = logFile.Close()
			})
			if info, err := os.Stat(file); err != nil || info.Mode().Perm() != tc.want {
				t.Errorf("mode %v (%v), want %v", info.Mode(), err, tc.want)
			}
			if tc.says == "" && output != "" || !strings.Contains(output, tc.says) {
				t.Errorf("printed %q, want %q", output, tc.says)
			}
		})
	}
}

// TestDebugLogToDevice verifies that the client does not change the mode of something
// that is not an ordinary file.
func TestDebugLogToDevice(t *testing.T) {
	before, err := os.Stat(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	output := stdoutOf(t, func() {
		_, logFile := setupLogging(os.DevNull)
		_ = logFile.Close()
	})
	if after, err := os.Stat(os.DevNull); err != nil || after.Mode() != before.Mode() || output != "" {
		t.Errorf("%s: mode %v (%v), was %v; printed %q", os.DevNull, after.Mode(), err, before.Mode(), output)
	}
}

// stdoutOf returns what f prints.
func stdoutOf(t *testing.T, f func()) string {
	t.Helper()
	out, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = out.Close() }()
	saved := os.Stdout
	os.Stdout = out
	defer func() { os.Stdout = saved }()
	f()
	text, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// TestCountNtorKeys verifies the countNtorKeys helper.
func TestCountNtorKeys(t *testing.T) {
	relays := []directory.Relay{
		{Nickname: "relay1", HasNtorKey: true},
		{Nickname: "relay2", HasNtorKey: false},
		{Nickname: "relay3", HasNtorKey: true},
		{Nickname: "relay4", HasNtorKey: true},
		{Nickname: "relay5", HasNtorKey: false},
	}
	got := countNtorKeys(relays)
	if got != 3 {
		t.Fatalf("countNtorKeys = %d, want 3", got)
	}
}

// TestCountNtorKeysEmpty verifies countNtorKeys with an empty slice.
func TestCountNtorKeysEmpty(t *testing.T) {
	got := countNtorKeys(nil)
	if got != 0 {
		t.Fatalf("countNtorKeys(nil) = %d, want 0", got)
	}
}

// TestRelayInfoFromConsensus verifies that relayInfoFromConsensus correctly
// maps Relay fields to RelayInfo fields.
func TestRelayInfoFromConsensus(t *testing.T) {
	relay := &directory.Relay{
		Address:    "1.2.3.4",
		ORPort:     9001,
		IPv6:       netip.MustParseAddr("2001:db8::1"),
		IPv6ORPort: 9002,
	}
	relay.Identity = [20]byte{1, 2, 3}
	relay.NtorOnionKey = [32]byte{4, 5, 6}

	info := relayInfoFromConsensus(relay)
	if info.Address != "1.2.3.4" {
		t.Fatalf("Address = %s, want 1.2.3.4", info.Address)
	}
	if info.ORPort != 9001 {
		t.Fatalf("ORPort = %d, want 9001", info.ORPort)
	}
	if want := netip.MustParseAddrPort("[2001:db8::1]:9002"); info.IPv6 != want {
		t.Fatalf("IPv6 = %s, want %s", info.IPv6, want)
	}
	if info.NodeID != relay.Identity {
		t.Fatal("NodeID mismatch")
	}
	if info.NtorOnionKey != relay.NtorOnionKey {
		t.Fatal("NtorOnionKey mismatch")
	}
}

// TestShuffleAuthoritiesLength verifies that shuffleAuthorities returns
// all authorities (same count as DirAuthorities).
func TestShuffleAuthoritiesLength(t *testing.T) {
	auths := shuffleAuthorities()
	if len(auths) != len(directory.DirAuthorities) {
		t.Fatalf("shuffleAuthorities returned %d, want %d", len(auths), len(directory.DirAuthorities))
	}
}

// TestShuffleAuthoritiesPreservesAllAuthorities verifies that shuffleAuthorities
// returns all authorities (same nicknames, possibly reordered).
func TestShuffleAuthoritiesPreservesAllAuthorities(t *testing.T) {
	auths := shuffleAuthorities()
	nicknames := make(map[string]bool)
	for _, a := range auths {
		nicknames[a.Nickname] = true
	}
	for _, a := range directory.DirAuthorities {
		if !nicknames[a.Nickname] {
			t.Fatalf("shuffleAuthorities missing authority %q", a.Nickname)
		}
	}
}

// TestShuffleAuthoritiesDoesNotMutateOriginal verifies that shuffleAuthorities
// does not modify the global DirAuthorities slice.
func TestShuffleAuthoritiesDoesNotMutateOriginal(t *testing.T) {
	// Record original order.
	original := make([]string, len(directory.DirAuthorities))
	for i, a := range directory.DirAuthorities {
		original[i] = a.Nickname
	}

	// Shuffle many times.
	for i := 0; i < 10; i++ {
		_ = shuffleAuthorities()
	}

	// Verify original is unchanged.
	for i, a := range directory.DirAuthorities {
		if a.Nickname != original[i] {
			t.Fatalf("DirAuthorities[%d] changed from %q to %q", i, original[i], a.Nickname)
		}
	}
}

// TestCountMissingNtorKeys verifies the countMissingNtorKeys helper.
func TestCountMissingNtorKeys(t *testing.T) {
	relays := []directory.Relay{
		{Nickname: "r1", HasNtorKey: true},
		{Nickname: "r2", HasNtorKey: false},
		{Nickname: "r3", HasNtorKey: false},
		{Nickname: "r4", HasNtorKey: true},
	}
	got := countMissingNtorKeys(relays)
	if got != 2 {
		t.Fatalf("countMissingNtorKeys = %d, want 2", got)
	}
}

// TestCountMissingNtorKeysAllPresent verifies zero when all have keys.
func TestCountMissingNtorKeysAllPresent(t *testing.T) {
	relays := []directory.Relay{
		{HasNtorKey: true},
		{HasNtorKey: true},
	}
	if got := countMissingNtorKeys(relays); got != 0 {
		t.Fatalf("countMissingNtorKeys = %d, want 0", got)
	}
}

// TestCountMissingNtorKeysNil verifies empty input.
func TestCountMissingNtorKeysNil(t *testing.T) {
	if got := countMissingNtorKeys(nil); got != 0 {
		t.Fatalf("countMissingNtorKeys(nil) = %d, want 0", got)
	}
}

// TestFilterUsefulRelays verifies that only relays with Running+Valid
// and at least one useful flag (Guard, Exit, Fast, HSDir) are returned.
func TestFilterUsefulRelays(t *testing.T) {
	relays := []directory.Relay{
		{Nickname: "guard", Flags: directory.RelayFlags{Running: true, Valid: true, Guard: true}},
		{Nickname: "exit", Flags: directory.RelayFlags{Running: true, Valid: true, Exit: true}},
		{Nickname: "fast", Flags: directory.RelayFlags{Running: true, Valid: true, Fast: true}},
		{Nickname: "hsdir", Flags: directory.RelayFlags{Running: true, Valid: true, HSDir: true}},
		{Nickname: "not-running", Flags: directory.RelayFlags{Running: false, Valid: true, Guard: true}},
		{Nickname: "not-valid", Flags: directory.RelayFlags{Running: true, Valid: false, Guard: true}},
		{Nickname: "no-flags", Flags: directory.RelayFlags{Running: true, Valid: true}},
		{Nickname: "stable-only", Flags: directory.RelayFlags{Running: true, Valid: true, Stable: true}},
	}
	useful := filterUsefulRelays(relays)
	if len(useful) != 4 {
		t.Fatalf("filterUsefulRelays returned %d, want 4", len(useful))
	}
	names := map[string]bool{}
	for _, r := range useful {
		names[r.Nickname] = true
	}
	for _, want := range []string{"guard", "exit", "fast", "hsdir"} {
		if !names[want] {
			t.Fatalf("expected %q in filtered relays", want)
		}
	}
}

// TestFilterUsefulRelaysEmpty verifies empty input.
func TestFilterUsefulRelaysEmpty(t *testing.T) {
	useful := filterUsefulRelays(nil)
	if len(useful) != 0 {
		t.Fatalf("filterUsefulRelays(nil) returned %d, want 0", len(useful))
	}
}

// TestE2EBootstrapSequence is an end-to-end test that verifies the complete
// bootstrap sequence: FetchAuthorityDescriptor (plaintext) -> BootstrapCircuit ->
// FetchConsensus (BEGIN_DIR) -> FetchKeyCerts (BEGIN_DIR) -> validate -> parse.
// This confirms that:
// 1. Only one plaintext fetch (FetchAuthorityDescriptor) is used
// 2. All other fetches go through BEGIN_DIR
// 3. Authority iteration with fallback works
// 4. Bootstrap circuit and link are properly closed (defer in testBootstrapFromAuthority)
func TestE2EBootstrapSequence(t *testing.T) {
	skipIfShort(t)

	// Try each authority with fallback, mirroring fetchNewerConsensus.
	var data *bootstrapData
	var succeededAuth string
	for i := range directory.DirAuthorities {
		auth := &directory.DirAuthorities[i]
		d, err := testBootstrapFromAuthority(t, auth)
		if err != nil {
			t.Logf("authority %s failed: %v", auth.Nickname, err)
			continue
		}
		data = d
		succeededAuth = auth.Nickname
		break
	}
	if data == nil {
		t.Fatal("failed to bootstrap from any authority")
		return // unreachable; helps staticcheck SA5011
	}
	t.Logf("bootstrapped from authority %s", succeededAuth)

	// Verify consensus text is substantial.
	if len(data.consensusText) < 1000 {
		t.Fatalf("consensus too small: %d bytes", len(data.consensusText))
	}

	// Verify we got key certs (fetched via BEGIN_DIR).
	if len(data.keyCerts) < 5 {
		t.Fatalf("expected >=5 key certs, got %d", len(data.keyCerts))
	}

	// Validate signatures (proves the consensus was fetched correctly).
	if err := directory.ValidateSignatures(data.consensusText, data.keyCerts); err != nil {
		t.Fatalf("ValidateSignatures: %v", err)
	}

	// Parse and validate freshness.
	consensus, err := directory.ParseConsensus(data.consensusText)
	if err != nil {
		t.Fatalf("ParseConsensus: %v", err)
	}
	if err := directory.ValidateFreshness(consensus); err != nil {
		t.Fatalf("ValidateFreshness: %v", err)
	}

	// Verify the cache round-trip works (cache-hit path without circuit).
	cache := &directory.Cache{Dir: t.TempDir()}
	if err := cache.SaveConsensus(data.consensusText, consensus.FreshUntil, consensus.ValidUntil); err != nil {
		t.Fatalf("SaveConsensus: %v", err)
	}
	if err := cache.SaveKeyCerts(data.keyCerts); err != nil {
		t.Fatalf("SaveKeyCerts: %v", err)
	}

	// Reload from cache — no circuit needed.
	cachedData := loadFromCache(cache)
	if cachedData == nil {
		t.Fatal("loadFromCache returned nil after saving")
		return // unreachable; helps staticcheck SA5011
	}
	if cachedData.consensusText != data.consensusText {
		t.Fatal("cached consensus text differs from original")
	}
	if len(cachedData.keyCerts) < 5 {
		t.Fatalf("cached key certs: got %d, expected >=5", len(cachedData.keyCerts))
	}

	t.Logf("bootstrap sequence verified: %d relays, %d key certs, cache round-trip OK",
		len(consensus.Relays), len(data.keyCerts))
}
