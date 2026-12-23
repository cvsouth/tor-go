package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// TestLoadFromCacheMiss verifies that loadFromCache returns nil when
// no cached consensus exists. This confirms the cache-miss path triggers
// fetchFromAuthorities (which uses a circuit), not an error.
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
	cache := &directory.Cache{Dir: t.TempDir()}

	// Create a minimal consensus text and save it with future validity.
	consensusText := "network-status-version 3 microdesc\nvalid-after 2025-01-01 00:00:00\nfresh-until 2099-01-01 00:00:00\nvalid-until 2099-01-01 00:00:00\n"
	freshUntil := time.Now().Add(24 * time.Hour)
	validUntil := time.Now().Add(48 * time.Hour)

	if err := cache.SaveConsensus(consensusText, freshUntil, validUntil); err != nil {
		t.Fatalf("SaveConsensus: %v", err)
	}

	// Generate a test RSA key for key certs.
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	derBytes := x509.MarshalPKCS1PublicKey(&privKey.PublicKey)
	digest := sha1.Sum(derBytes)
	signingKeyDigest := strings.ToUpper(hex.EncodeToString(digest[:]))

	// Cache.LoadKeyCerts does not filter by authority fingerprint — it only
	// filters by expiry. Any fingerprint works here; we use a synthetic one.
	keyCerts := []directory.KeyCert{
		{
			IdentityFingerprint: "AABBCCDD00112233445566778899AABBCCDDEEFF",
			SigningKeyDigest:    signingKeyDigest,
			SigningKey:          &privKey.PublicKey,
			Expires:             time.Now().Add(365 * 24 * time.Hour),
		},
	}
	if err := cache.SaveKeyCerts(keyCerts); err != nil {
		t.Fatalf("SaveKeyCerts: %v", err)
	}

	// Load from cache — no circuit should be needed.
	data := loadFromCache(cache)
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
// Note: consensus caching is tested in validateAndParseConsensus and the
// cache_test.go round-trip tests; this test focuses on key cert persistence.
func TestCacheBootstrapDataSavesKeyCerts(t *testing.T) {
	cache := &directory.Cache{Dir: t.TempDir()}
	logger := testLogger()

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Cache.LoadKeyCerts does not filter by authority fingerprint — it only
	// filters by expiry. Any fingerprint works here; we use a synthetic one.
	keyCerts := []directory.KeyCert{
		{
			IdentityFingerprint: "AABBCCDD00112233445566778899AABBCCDDEEFF",
			SigningKeyDigest:    "1234567890ABCDEF1234567890ABCDEF12345678",
			SigningKey:          &privKey.PublicKey,
			Expires:             time.Now().Add(365 * 24 * time.Hour),
		},
	}

	data := &bootstrapData{
		consensusText: "test consensus",
		keyCerts:      keyCerts,
	}

	cacheBootstrapData(data, cache, logger)

	// Verify key certs are now loadable from cache.
	loaded, err := cache.LoadKeyCerts()
	if err != nil {
		t.Fatalf("LoadKeyCerts after save: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("expected 1 key cert, got %d", len(loaded))
	}

	// Verify the loaded cert has the same PEM-encoded key.
	originalDER := x509.MarshalPKCS1PublicKey(&privKey.PublicKey)
	originalPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: originalDER})
	loadedDER := x509.MarshalPKCS1PublicKey(loaded[0].SigningKey)
	loadedPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: loadedDER})
	if string(originalPEM) != string(loadedPEM) {
		t.Fatal("signing key does not match after cache round-trip")
	}
}

// TestFetchFromAuthoritiesBadDocuments verifies that documents that do not
// validate neither end the client nor stop it from asking the next authority,
// and that they are not cached.
func TestFetchFromAuthoritiesBadDocuments(t *testing.T) {
	cache := &directory.Cache{Dir: t.TempDir()}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	asked := make(map[string]int)
	fetch := func(auth *directory.DirAuthority, _ *slog.Logger) (*bootstrapData, error) {
		asked[auth.Nickname]++
		if len(asked) == 1 {
			return nil, errors.New("unreachable")
		}
		return &bootstrapData{
			consensusText: "network-status-version 3 microdesc\nvalid-until 2099-01-01 00:00:00\ndirectory-signature A B\n",
			keyCerts:      []directory.KeyCert{{IdentityFingerprint: "A", SigningKeyDigest: "B", SigningKey: &key.PublicKey, Expires: time.Now().Add(time.Hour)}},
		}, nil
	}
	if consensus, err := fetchFromAuthorities(fetch, cache, testLogger()); err == nil {
		t.Fatalf("accepted an unsigned consensus: %+v", consensus)
	}
	for _, auth := range directory.DirAuthorities {
		if asked[auth.Nickname] != 1 {
			t.Errorf("%s was asked %d times, want once", auth.Nickname, asked[auth.Nickname])
		}
	}
	if files, err := os.ReadDir(cache.Dir); err != nil || len(files) != 0 {
		t.Errorf("cached unvalidated documents: %v (err %v)", files, err)
	}
}

// TestBootstrapBadCache verifies that a cached consensus that does not validate
// is fetched again instead of ending the client.
func TestBootstrapBadCache(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	addr, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(addr.Port(), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	saved := directory.DirAuthorities
	defer func() { directory.DirAuthorities = saved }()
	directory.DirAuthorities = []directory.DirAuthority{{Nickname: "local", Address: addr.Hostname(), DirPort: uint16(port)}}

	// The consensus is in date but not signed.
	cache := &directory.Cache{Dir: t.TempDir()}
	if err := cache.SaveConsensus("network-status-version 3 microdesc\n", time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.SaveKeyCerts([]directory.KeyCert{{SigningKey: &key.PublicKey, Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}

	if consensus, err := bootstrap(cache, testLogger()); err == nil {
		t.Fatalf("accepted an unsigned consensus: %+v", consensus)
	}
	if requests != 1 {
		t.Fatalf("the authority got %d requests, want 1", requests)
	}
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

// TestFetchMissingMicrodescriptorsAsksUntilEnough verifies that an authority
// that supplies only the relays of its choice does not decide the client's paths.
func TestFetchMissingMicrodescriptorsAsksUntilEnough(t *testing.T) {
	consensus := microdescTestConsensus(300)
	calls := 0
	fetch := func(_ *directory.DirAuthority, relays []directory.Relay, _ *slog.Logger) error {
		calls++
		supply := 3 // a complete path, and nothing else
		switch calls {
		case 2:
			return errors.New("unreachable")
		case 3:
			supply = 297
		}
		for i := range relays[:supply] {
			relays[i].HasNtorKey = true
		}
		return nil
	}
	if err := fetchMissingMicrodescriptors(fetch, consensus, testLogger()); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("asked %d authorities, want 3", calls)
	}
}

// TestFetchMissingMicrodescriptorsTooFew verifies that the client does not go on
// to build circuits when the authorities together supply too few relays.
func TestFetchMissingMicrodescriptorsTooFew(t *testing.T) {
	for _, supply := range []int{0, 3, 150} {
		consensus := microdescTestConsensus(300)
		calls := 0
		fetch := func(_ *directory.DirAuthority, relays []directory.Relay, _ *slog.Logger) error {
			calls++
			if supply == 0 {
				return errors.New("unreachable")
			}
			for i := range relays[:supply] {
				relays[i].HasNtorKey = true
			}
			return nil
		}
		if err := fetchMissingMicrodescriptors(fetch, consensus, testLogger()); err == nil {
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
		consensus.Relays[i].HasNtorKey = true
	}
	fetch := func(*directory.DirAuthority, []directory.Relay, *slog.Logger) error {
		return errors.New("unreachable")
	}
	if err := fetchMissingMicrodescriptors(fetch, consensus, testLogger()); err != nil {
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
		Address: "1.2.3.4",
		ORPort:  9001,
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

	// Try each authority with fallback, mirroring fetchFromAuthorities.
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
