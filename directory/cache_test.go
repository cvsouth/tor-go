package directory

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCacheSaveAndLoadConsensus(t *testing.T) {
	dir := t.TempDir()
	cache := &Cache{Dir: dir}

	text := "network-status-version 3 microdesc\nvalid-after 2025-01-01 00:00:00\n"
	freshUntil := time.Now().Add(1 * time.Hour)
	validUntil := time.Now().Add(3 * time.Hour)

	if err := cache.SaveConsensus(text, freshUntil, validUntil); err != nil {
		t.Fatalf("SaveConsensus: %v", err)
	}

	// File should exist
	if _, err := os.Stat(filepath.Join(dir, "consensus.json")); err != nil {
		t.Fatalf("cache file not found: %v", err)
	}

	loaded, ok := cache.LoadConsensus()
	if !ok {
		t.Fatal("LoadConsensus returned false for valid cache")
	}
	if loaded != text {
		t.Fatalf("loaded text mismatch: got %q", loaded)
	}
}

func TestCacheLoadConsensusExpired(t *testing.T) {
	dir := t.TempDir()
	cache := &Cache{Dir: dir}

	text := "test consensus"
	freshUntil := time.Now().Add(-2 * time.Hour)
	validUntil := time.Now().Add(-1 * time.Hour)

	if err := cache.SaveConsensus(text, freshUntil, validUntil); err != nil {
		t.Fatalf("SaveConsensus: %v", err)
	}

	_, ok := cache.LoadConsensus()
	if ok {
		t.Fatal("LoadConsensus returned true for expired cache")
	}
}

func TestCacheLoadRecentConsensus(t *testing.T) {
	cache := &Cache{Dir: t.TempDir()}
	if err := cache.SaveConsensus("test", time.Now().Add(-3*time.Hour), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if text, ok := cache.LoadRecentConsensus(2 * time.Hour); !ok || text != "test" {
		t.Errorf("expired 1 hour ago, 2 allowed: got %q, %v", text, ok)
	}
	if _, ok := cache.LoadRecentConsensus(30 * time.Minute); ok {
		t.Error("expired 1 hour ago, 30 minutes allowed: got it")
	}
}

// TestCacheSaveNewestConsensus verifies that an older consensus does not replace
// a newer one, unless that one is not valid.
func TestCacheSaveNewestConsensus(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	preamble := func(validAfter time.Time) string {
		const layout = "2006-01-02 15:04:05"
		return fmt.Sprintf("network-status-version 3 microdesc\nvalid-after %s\nfresh-until %s\nvalid-until %s\n",
			validAfter.Format(layout), validAfter.Add(time.Hour).Format(layout), validAfter.Add(3*time.Hour).Format(layout))
	}
	older, olderCerts := signConsensus(t, preamble(now.Add(-2*time.Hour)), 5)
	newer, newerCerts := signConsensus(t, preamble(now.Add(-time.Hour)), 5)
	forged := strings.Replace(newer, "network-status-version 3 microdesc\n", "network-status-version 3 microdesc\nforged\n", 1)
	certs := append(olderCerts, newerCerts...)
	// These have expired, as they seem to have if the clock is fast.
	expiredOlder, certs1 := signConsensus(t, preamble(now.Add(-12*time.Hour)), 5)
	expiredNewer, certs2 := signConsensus(t, preamble(now.Add(-11*time.Hour)), 5)

	for _, tc := range []struct {
		name, cached, sent, want string
		certs                    []KeyCert
	}{
		{"empty cache", "", older, older, certs},
		{"older one cached", older, newer, newer, certs},
		{"newer one cached", newer, older, newer, certs},
		{"newer one cached, both expired", expiredNewer, expiredOlder, expiredNewer, append(certs1, certs2...)},
		{"newer one cached that is not signed", forged, older, older, certs},
		{"newer one cached that the certs do not verify", newer, older, older, olderCerts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := &Cache{Dir: t.TempDir()}
			if tc.cached != "" {
				cached, err := ParseConsensus(tc.cached)
				if err != nil {
					t.Fatal(err)
				}
				if err := cache.SaveConsensus(tc.cached, cached.FreshUntil, cached.ValidUntil); err != nil {
					t.Fatal(err)
				}
			}
			sent, err := ParseConsensus(tc.sent)
			if err != nil {
				t.Fatal(err)
			}
			got, err := cache.SaveNewestConsensus(tc.sent, sent, tc.certs)
			if err != nil {
				t.Fatal(err)
			}
			want, err := ParseConsensus(tc.want)
			if err != nil {
				t.Fatal(err)
			}
			if !got.ValidAfter.Equal(want.ValidAfter) {
				t.Errorf("returned the consensus of %s, want that of %s", got.ValidAfter, want.ValidAfter)
			}
			if text, ok := cache.LoadRecentConsensus(ReasonablyLiveTime); !ok || text != tc.want {
				t.Errorf("the cache has the wrong consensus (found %v)", ok)
			}
		})
	}
}

func TestCacheLoadConsensusMissing(t *testing.T) {
	cache := &Cache{Dir: t.TempDir()}

	_, ok := cache.LoadConsensus()
	if ok {
		t.Fatal("LoadConsensus returned true for missing cache")
	}
}

func TestCacheNeedsRefresh(t *testing.T) {
	dir := t.TempDir()
	cache := &Cache{Dir: dir}

	// Fresh consensus
	if err := cache.SaveConsensus("test", time.Now().Add(1*time.Hour), time.Now().Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if cache.NeedsRefresh() {
		t.Fatal("NeedsRefresh returned true for fresh consensus")
	}

	// Stale consensus (past fresh-until but before valid-until)
	if err := cache.SaveConsensus("test", time.Now().Add(-1*time.Hour), time.Now().Add(1*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !cache.NeedsRefresh() {
		t.Fatal("NeedsRefresh returned false for stale consensus")
	}
}

func TestCacheSaveAndLoadMicrodescriptors(t *testing.T) {
	dir := t.TempDir()
	cache := &Cache{Dir: dir}

	relays := []Relay{
		{
			MicrodescDigest: "abc123",
			NtorOnionKey:    [32]byte{1, 2, 3},
			HasNtorKey:      true,
			Ed25519ID:       [32]byte{4, 5, 6},
			HasEd25519:      true,
		},
		{
			MicrodescDigest: "def456",
			NtorOnionKey:    [32]byte{7, 8, 9},
			HasNtorKey:      true,
		},
		{
			MicrodescDigest: "no-key",
			HasNtorKey:      false, // Should not be cached
		},
	}

	if err := cache.SaveMicrodescriptors(relays); err != nil {
		t.Fatalf("SaveMicrodescriptors: %v", err)
	}

	// Load into fresh relays with matching digests
	freshRelays := []Relay{
		{MicrodescDigest: "abc123"},
		{MicrodescDigest: "def456"},
		{MicrodescDigest: "unknown"},
	}

	count := cache.LoadMicrodescriptors(freshRelays)
	if count != 2 {
		t.Fatalf("expected 2 relays updated, got %d", count)
	}

	if freshRelays[0].NtorOnionKey != [32]byte{1, 2, 3} {
		t.Fatal("relay 0 ntor key mismatch")
	}
	if !freshRelays[0].HasEd25519 || freshRelays[0].Ed25519ID != [32]byte{4, 5, 6} {
		t.Fatal("relay 0 ed25519 mismatch")
	}
	if freshRelays[1].NtorOnionKey != [32]byte{7, 8, 9} {
		t.Fatal("relay 1 ntor key mismatch")
	}
	if freshRelays[2].HasNtorKey {
		t.Fatal("relay 2 should not have been updated")
	}
}

func TestCacheMicrodescriptorPathData(t *testing.T) {
	cache := &Cache{Dir: t.TempDir()}
	relay := Relay{
		MicrodescDigest: "abc", HasNtorKey: true, HasEd25519: true, Ed25519ID: [32]byte{1},
		Family: []string{"$AA"}, FamilyIDs: []string{"ed25519:x"}, ExitPolicy: "accept 80,443",
		IPv6Policy: "accept 443",
	}
	if err := cache.SaveMicrodescriptors([]Relay{relay}); err != nil {
		t.Fatalf("SaveMicrodescriptors: %v", err)
	}

	loaded := []Relay{{MicrodescDigest: "abc"}}
	if n := cache.LoadMicrodescriptors(loaded); n != 1 || !reflect.DeepEqual(loaded[0], relay) {
		t.Errorf("loaded %d relays: %+v\nwant %+v", n, loaded[0], relay)
	}
	copied := []Relay{{MicrodescDigest: "abc"}}
	if n := CopyMicrodescriptors(copied, []Relay{{MicrodescDigest: "def"}, relay}); n != 1 || !reflect.DeepEqual(copied[0], relay) {
		t.Errorf("copied %d relays: %+v\nwant %+v", n, copied[0], relay)
	}
}

// TestCacheIgnoresOldMicrodescriptorFormat uses files as written before families and
// exit policies were cached, and before those for IPv6 were. Using one would leave them
// unknown until the relays publish new microdescriptors.
func TestCacheIgnoresOldMicrodescriptorFormat(t *testing.T) {
	key := strings.Repeat("1,", 31) + "1"
	relays := `"relays":{"abc":{"ntor_onion_key":[` + key + `],"ed25519_id":[` + key + `],"has_ntor_key":true,"has_ed25519":true}}}`
	testCacheIgnores(t, `{`+relays)
	testCacheIgnores(t, `{"version":2,`+relays)
}

func testCacheIgnores(t *testing.T, old string) {
	t.Helper()
	cache := &Cache{Dir: t.TempDir()}
	if err := os.WriteFile(filepath.Join(cache.Dir, "microdescriptors.json"), []byte(old), 0600); err != nil {
		t.Fatal(err)
	}

	relays := []Relay{{MicrodescDigest: "abc"}}
	if n := cache.LoadMicrodescriptors(relays); n != 0 || relays[0].HasNtorKey {
		t.Fatalf("loaded %d relays from the old format, want them fetched again", n)
	}
	relays[0].HasNtorKey = true
	if err := cache.SaveMicrodescriptors(relays); err != nil {
		t.Fatalf("SaveMicrodescriptors over the old format: %v", err)
	}
	if n := cache.LoadMicrodescriptors([]Relay{{MicrodescDigest: "abc"}}); n != 1 {
		t.Fatalf("loaded %d relays after replacing the old format, want 1", n)
	}
}

// TestCacheNoEdConsensus checks that the NoEdConsensus flag is applied from the
// consensus at hand, not from the one that was current when the cache was written.
func TestCacheNoEdConsensus(t *testing.T) {
	cache := &Cache{Dir: t.TempDir()}
	noEd := RelayFlags{NoEdConsensus: true}
	err := cache.SaveMicrodescriptors([]Relay{
		{MicrodescDigest: "known", HasNtorKey: true, HasEd25519: true},
		{MicrodescDigest: "dropped", HasNtorKey: true, Flags: noEd},
	})
	if err != nil {
		t.Fatalf("SaveMicrodescriptors: %v", err)
	}
	relays := []Relay{{MicrodescDigest: "known", Flags: noEd}, {MicrodescDigest: "dropped"}}
	cache.LoadMicrodescriptors(relays)
	if !relays[0].HasNtorKey || relays[0].HasEd25519 {
		t.Error("the identity of a relay that now has the NoEdConsensus flag should be ignored")
	}
	if relays[1].HasNtorKey {
		t.Error("a relay cached without its identity should be fetched again")
	}
}

func TestCacheLoadMicrodescriptorsMissing(t *testing.T) {
	cache := &Cache{Dir: t.TempDir()}
	relays := []Relay{{MicrodescDigest: "abc"}}
	count := cache.LoadMicrodescriptors(relays)
	if count != 0 {
		t.Fatalf("expected 0, got %d", count)
	}
}

func TestCacheEmptyDir(t *testing.T) {
	cache := &Cache{Dir: ""}

	_, ok := cache.LoadConsensus()
	if ok {
		t.Fatal("should return false with empty dir")
	}
	if !cache.NeedsRefresh() {
		t.Fatal("should need refresh with empty dir")
	}
	if err := cache.SaveConsensus("test", time.Now(), time.Now()); err == nil {
		t.Fatal("should error with empty dir")
	}
	if cache.LoadMicrodescriptors(nil) != 0 {
		t.Fatal("should return 0 with empty dir")
	}
	if err := cache.SaveMicrodescriptors(nil); err == nil {
		t.Fatal("should error with empty dir")
	}
}

func TestCacheCreatesDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "cache")
	cache := &Cache{Dir: dir}

	if err := cache.SaveConsensus("test", time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)); err != nil {
		t.Fatalf("SaveConsensus failed to create nested dir: %v", err)
	}

	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("directory not created: %v", err)
	}
}

func TestCacheCorruptedJSON(t *testing.T) {
	dir := t.TempDir()
	cache := &Cache{Dir: dir}

	// Write corrupted data
	_ = os.WriteFile(filepath.Join(dir, "consensus.json"), []byte("{invalid json"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "microdescriptors.json"), []byte("{invalid json"), 0600)

	if _, ok := cache.LoadConsensus(); ok {
		t.Fatal("should return false for corrupted consensus")
	}
	if !cache.NeedsRefresh() {
		t.Fatal("should need refresh for corrupted consensus")
	}
	relays := []Relay{{MicrodescDigest: "abc"}}
	if cache.LoadMicrodescriptors(relays) != 0 {
		t.Fatal("should return 0 for corrupted microdescriptors")
	}
}

func TestCacheSaveAndLoadKeyCerts(t *testing.T) {
	cache := &Cache{Dir: t.TempDir()}
	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(t, fp)

	certs, err := ParseKeyCerts(buildTestKeyCert(t, fp, time.Now().Add(365*24*time.Hour), signingKey, identityKey))
	if err != nil || len(certs) != 1 {
		t.Fatalf("ParseKeyCerts: %d certs, err %v", len(certs), err)
	}
	if err := cache.SaveKeyCerts(certs); err != nil {
		t.Fatalf("SaveKeyCerts: %v", err)
	}

	loaded, err := cache.LoadKeyCerts()
	if err != nil {
		t.Fatalf("LoadKeyCerts: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(loaded))
	}
	if loaded[0].IdentityFingerprint != certs[0].IdentityFingerprint {
		t.Fatal("fingerprint mismatch")
	}
	if loaded[0].SigningKeyDigest != certs[0].SigningKeyDigest {
		t.Fatal("signing key digest mismatch")
	}
	if !loaded[0].SigningKey.Equal(&signingKey.PublicKey) {
		t.Fatal("signing key mismatch")
	}
	if !loaded[0].Expires.Equal(certs[0].Expires) {
		t.Fatal("expiry mismatch")
	}
}

// TestCacheLoadKeyCertsRejected checks that the cache is not trusted: what it
// holds must pass the same checks as a certificate from the network.
func TestCacheLoadKeyCertsRejected(t *testing.T) {
	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	attackerKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(t, fp)
	valid := buildTestKeyCert(t, fp, time.Now().Add(time.Hour), signingKey, identityKey)
	expired := buildTestKeyCert(t, fp, time.Now().Add(-24*time.Hour), signingKey, identityKey)
	forged := strings.Replace(valid, rsaPublicKeyPEM(&signingKey.PublicKey), rsaPublicKeyPEM(&attackerKey.PublicKey), 1)
	// Written by versions that did not verify certificates before caching them.
	oldFormat, _ := json.Marshal([]map[string]any{{
		"identity_fingerprint": fp,
		"signing_key_digest":   fingerprintFromKey(&attackerKey.PublicKey),
		"signing_key_pem":      rsaPublicKeyPEM(&attackerKey.PublicKey),
		"expires":              time.Now().Add(time.Hour),
	}})
	entry := func(text string) []byte {
		data, _ := json.Marshal([]cachedKeyCert{{Document: []byte(text)}})
		return data
	}

	for name, data := range map[string][]byte{
		"expired":    entry(expired),
		"forged":     entry(forged),
		"old format": oldFormat,
	} {
		t.Run(name, func(t *testing.T) {
			cache := &Cache{Dir: t.TempDir()}
			if err := os.WriteFile(filepath.Join(cache.Dir, "keycerts.json"), data, 0600); err != nil {
				t.Fatal(err)
			}
			if certs, err := cache.LoadKeyCerts(); err == nil {
				t.Fatalf("expected an error, loaded %d certs", len(certs))
			}
		})
	}
}

// TestCacheNotUTF8 checks that documents come back byte for byte. JSON strings
// replace bytes that are not valid UTF-8, which breaks the documents' signatures.
func TestCacheNotUTF8(t *testing.T) {
	cache := &Cache{Dir: t.TempDir()}

	consensus := "network-status-version 3 microdesc\ncontact Andr\xe9\n"
	if err := cache.SaveConsensus(consensus, time.Now().Add(time.Hour), time.Now().Add(3*time.Hour)); err != nil {
		t.Fatalf("SaveConsensus: %v", err)
	}
	if loaded, ok := cache.LoadConsensus(); !ok || loaded != consensus {
		t.Errorf("LoadConsensus: got %q, %v; want %q", loaded, ok, consensus)
	}

	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(t, fp)
	header := "dir-key-certificate-version 3\ncontact Andr\xe9\nfingerprint " + fp + "\ndir-key-expires " +
		time.Now().Add(time.Hour).UTC().Format("2006-01-02 15:04:05") + "\n"
	certs, err := ParseKeyCerts(signTestKeyCert(t, header, signingKey, identityKey))
	if err != nil || len(certs) != 1 {
		t.Fatalf("ParseKeyCerts: %d certs, err %v", len(certs), err)
	}
	if err := cache.SaveKeyCerts(certs); err != nil {
		t.Fatalf("SaveKeyCerts: %v", err)
	}
	loaded, err := cache.LoadKeyCerts()
	if err != nil {
		t.Fatalf("LoadKeyCerts: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Text != certs[0].Text {
		t.Error("key certificate changed in the cache")
	}
}

// TestCacheIgnoresTextFormat checks that files from versions that stored the
// documents as JSON strings count as missing.
func TestCacheIgnoresTextFormat(t *testing.T) {
	cache := &Cache{Dir: t.TempDir()}
	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(t, fp)
	keyCert := buildTestKeyCert(t, fp, time.Now().Add(time.Hour), signingKey, identityKey)
	for file, content := range map[string]any{
		"consensus.json": map[string]any{
			"text":        "network-status-version 3 microdesc\n",
			"valid_until": time.Now().Add(3 * time.Hour),
			"fresh_until": time.Now().Add(time.Hour),
		},
		"keycerts.json": []map[string]any{{"text": keyCert}},
	} {
		data, err := json.Marshal(content)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cache.Dir, file), data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	if text, ok := cache.LoadConsensus(); ok {
		t.Errorf("LoadConsensus returned %q", text)
	}
	if !cache.NeedsRefresh() {
		t.Error("NeedsRefresh returned false")
	}
	if certs, err := cache.LoadKeyCerts(); err == nil {
		t.Errorf("LoadKeyCerts returned %d certificates", len(certs))
	}
}

// TestCacheReplacesFiles verifies that each file is replaced in one step. If it was
// written to in place, a full disk or a crash would leave a part of it, and the
// client would have to download everything again. A second name for the old file
// shows whether that changed.
func TestCacheReplacesFiles(t *testing.T) {
	cache := &Cache{Dir: t.TempDir()}
	for name, save := range map[string]func(content string) error{
		"consensus.json": func(content string) error { return cache.SaveConsensus(content, time.Now(), time.Now()) },
		"microdescriptors.json": func(content string) error {
			return cache.SaveMicrodescriptors([]Relay{{MicrodescDigest: content, HasNtorKey: true}})
		},
		"keycerts.json": func(content string) error { return cache.SaveKeyCerts([]KeyCert{{Text: content}}) },
	} {
		if err := save("old"); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(cache.Dir, name)
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Link(path, path+".old"); err != nil {
			t.Skipf("no hard links here: %v", err)
		}
		if err := save("new"); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path + ".old"); err != nil || string(got) != string(want) {
			t.Errorf("%s was written to in place: %s, %v", name, got, err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) == string(want) {
			t.Errorf("%s was not replaced: %v", name, err)
		}
	}
}

func TestCacheFilePermissions(t *testing.T) {
	dir := t.TempDir()
	cache := &Cache{Dir: dir}

	if err := cache.SaveConsensus("test", time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(filepath.Join(dir, "consensus.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no such permissions: a file is protected like its directory.
	if perm := info.Mode().Perm(); perm != 0600 && runtime.GOOS != "windows" {
		t.Fatalf("expected 0600 permissions, got %o", perm)
	}
}

// TestDefaultCacheDirWithoutHome checks that a client that starts without HOME, as
// some services do, uses the same directory as otherwise.
func TestDefaultCacheDirWithoutHome(t *testing.T) {
	u, err := user.Current()
	if err != nil || u.HomeDir == "" {
		t.Skipf("no home directory in the user database (%v)", err)
	}
	for _, name := range []string{"HOME", "USERPROFILE", "home"} {
		t.Setenv(name, "")
	}
	if got, want := DefaultCacheDir(), filepath.Join(u.HomeDir, ".daphne", "tor-cache"); got != want {
		t.Errorf("DefaultCacheDir() = %q, want %q", got, want)
	}
}
