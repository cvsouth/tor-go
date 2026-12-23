package directory

import (
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"time"

	"github.com/cvsouth/tor-go/internal/atomicfile"
)

// DefaultCacheDir returns the default cache directory (~/.daphne/tor-cache/), or ""
// if the user has no home directory.
func DefaultCacheDir() string {
	home, err := os.UserHomeDir()
	if err != nil { // HOME is not set, as in some services
		u, err := user.Current()
		if err != nil || u.HomeDir == "" {
			return ""
		}
		home = u.HomeDir
	}
	return filepath.Join(home, ".daphne", "tor-cache")
}

// Cache handles caching of consensus and microdescriptor data to disk.
type Cache struct {
	Dir string
}

// cachedConsensus is the on-disk format for a cached consensus. The document is
// stored as bytes, which JSON encodes as base64: a JSON string cannot hold text
// that is not valid UTF-8, and changing any byte breaks the signatures. Files
// from before that have no document and count as missing.
type cachedConsensus struct {
	Document   []byte    `json:"document"`
	ValidUntil time.Time `json:"valid_until"`
	FreshUntil time.Time `json:"fresh_until"`
}

// microdescriptorCacheVersion must change when cachedRelay gains a field that
// has to be read from the microdescriptor again. Version 2 added the families
// and the exit policy, version 3 the policy for IPv6; the first format had no version.
const microdescriptorCacheVersion = 3

// cachedMicrodescriptors is the on-disk format for cached microdescriptor data.
type cachedMicrodescriptors struct {
	Version int `json:"version"`
	// Relays stores the microdescriptor-derived fields keyed by MicrodescDigest.
	Relays map[string]cachedRelay `json:"relays"`
}

type cachedRelay struct {
	NtorOnionKey [32]byte `json:"ntor_onion_key"`
	Ed25519ID    [32]byte `json:"ed25519_id"`
	HasNtorKey   bool     `json:"has_ntor_key"`
	HasEd25519   bool     `json:"has_ed25519"`
	Family       []string `json:"family,omitempty"`
	FamilyIDs    []string `json:"family_ids,omitempty"`
	ExitPolicy   string   `json:"exit_policy"`
	IPv6Policy   string   `json:"ipv6_policy,omitempty"`
}

// LoadConsensus attempts to load a cached consensus. Returns the consensus text
// and true if the cache is valid (valid-until has not passed), or empty string
// and false if no valid cache exists. It does not check the signatures.
func (c *Cache) LoadConsensus() (string, bool) {
	return c.LoadRecentConsensus(0)
}

// LoadRecentConsensus is LoadConsensus, but also returns a consensus that
// expired no more than maxExpired ago.
func (c *Cache) LoadRecentConsensus(maxExpired time.Duration) (string, bool) {
	if c.Dir == "" {
		return "", false
	}
	data, err := os.ReadFile(filepath.Join(c.Dir, "consensus.json"))
	if err != nil {
		return "", false
	}
	var cached cachedConsensus
	if err := json.Unmarshal(data, &cached); err != nil {
		return "", false
	}
	if len(cached.Document) == 0 || time.Now().After(cached.ValidUntil.Add(maxExpired)) {
		return "", false
	}
	return string(cached.Document), true
}

// NeedsRefresh returns true if the cached consensus is past its fresh-until time.
func (c *Cache) NeedsRefresh() bool {
	if c.Dir == "" {
		return true
	}
	data, err := os.ReadFile(filepath.Join(c.Dir, "consensus.json"))
	if err != nil {
		return true
	}
	var cached cachedConsensus
	if err := json.Unmarshal(data, &cached); err != nil {
		return true
	}
	return len(cached.Document) == 0 || time.Now().After(cached.FreshUntil)
}

// SaveConsensus saves a consensus to the cache directory.
func (c *Cache) SaveConsensus(text string, freshUntil, validUntil time.Time) error {
	if c.Dir == "" {
		return fmt.Errorf("cache directory not set")
	}
	if err := os.MkdirAll(c.Dir, 0700); err != nil {
		return fmt.Errorf("create cache dir: %w", err)
	}
	cached := cachedConsensus{
		Document:   []byte(text),
		ValidUntil: validUntil,
		FreshUntil: freshUntil,
	}
	data, err := json.Marshal(cached)
	if err != nil {
		return fmt.Errorf("marshal consensus cache: %w", err)
	}
	return atomicfile.Write(filepath.Join(c.Dir, "consensus.json"), data)
}

// SaveNewestConsensus saves a consensus that has been verified, given as its text
// and parsed. If the cache already holds a newer one that is valid with the same
// certs, it leaves that in place and returns it instead, so that a directory that
// sends an old consensus cannot roll the client back.
func (c *Cache) SaveNewestConsensus(text string, consensus *Consensus, certs []KeyCert) (*Consensus, error) {
	if cachedText, ok := c.LoadRecentConsensus(ReasonablyLiveTime); ok && ValidateSignatures(cachedText, certs) == nil {
		cached, err := ParseConsensus(cachedText)
		if err == nil && cached.ValidAfter.After(consensus.ValidAfter) && cached.ReasonablyLive() {
			return cached, nil
		}
	}
	return consensus, c.SaveConsensus(text, consensus.FreshUntil, consensus.ValidUntil)
}

// LoadMicrodescriptors loads cached microdescriptor data and applies it to the
// given relay slice. Returns the number of relays updated, which is 0 if another
// version wrote the cache.
func (c *Cache) LoadMicrodescriptors(relays []Relay) int {
	if c.Dir == "" {
		return 0
	}
	data, err := os.ReadFile(filepath.Join(c.Dir, "microdescriptors.json"))
	if err != nil {
		return 0
	}
	var cached cachedMicrodescriptors
	if err := json.Unmarshal(data, &cached); err != nil {
		return 0
	}
	if cached.Version != microdescriptorCacheVersion {
		return 0
	}
	return applyCached(relays, cached.Relays)
}

// CopyMicrodescriptors is LoadMicrodescriptors, but takes the data from relays of
// another consensus instead of from the cache.
func CopyMicrodescriptors(relays, from []Relay) int {
	return applyCached(relays, relaysToCache(from))
}

// applyCached sets the microdescriptor-derived fields of the relays that are in
// cached, which is keyed by MicrodescDigest. It returns how many those are.
func applyCached(relays []Relay, cached map[string]cachedRelay) int {
	count := 0
	for i := range relays {
		cr, ok := cached[relays[i].MicrodescDigest]
		if !ok || !cr.HasNtorKey {
			continue
		}
		relays[i].NtorOnionKey = cr.NtorOnionKey
		relays[i].HasNtorKey = cr.HasNtorKey
		if cr.HasEd25519 && !relays[i].Flags.NoEdConsensus {
			relays[i].Ed25519ID = cr.Ed25519ID
			relays[i].HasEd25519 = true
		}
		relays[i].Family = cr.Family
		relays[i].FamilyIDs = cr.FamilyIDs
		relays[i].ExitPolicy = cr.ExitPolicy
		relays[i].IPv6Policy = cr.IPv6Policy
		count++
	}
	return count
}

// SaveMicrodescriptors saves microdescriptor data from the given relays to cache.
func (c *Cache) SaveMicrodescriptors(relays []Relay) error {
	if c.Dir == "" {
		return fmt.Errorf("cache directory not set")
	}
	if err := os.MkdirAll(c.Dir, 0700); err != nil {
		return fmt.Errorf("create cache dir: %w", err)
	}
	cached := cachedMicrodescriptors{
		Version: microdescriptorCacheVersion,
		Relays:  relaysToCache(relays),
	}
	data, err := json.Marshal(cached)
	if err != nil {
		return fmt.Errorf("marshal microdescriptors cache: %w", err)
	}
	return atomicfile.Write(filepath.Join(c.Dir, "microdescriptors.json"), data)
}

// relaysToCache returns the microdescriptor-derived fields of the relays that have
// them, keyed by MicrodescDigest.
func relaysToCache(relays []Relay) map[string]cachedRelay {
	cached := make(map[string]cachedRelay)
	for _, r := range relays {
		// With NoEdConsensus the identity in the microdescriptor was not kept.
		if !r.HasNtorKey || r.MicrodescDigest == "" || r.Flags.NoEdConsensus {
			continue
		}
		cached[r.MicrodescDigest] = cachedRelay{
			NtorOnionKey: r.NtorOnionKey,
			Ed25519ID:    r.Ed25519ID,
			HasNtorKey:   r.HasNtorKey,
			HasEd25519:   r.HasEd25519,
			Family:       r.Family,
			FamilyIDs:    r.FamilyIDs,
			ExitPolicy:   r.ExitPolicy,
			IPv6Policy:   r.IPv6Policy,
		}
	}
	return cached
}

// cachedKeyCert is the on-disk format for a cached authority key certificate.
// Only the certificate itself is stored, so that loading it verifies its
// signatures again instead of trusting the contents of the cache. Like the
// consensus, it is stored as bytes.
type cachedKeyCert struct {
	Document []byte `json:"document"`
}

// LoadKeyCerts loads cached authority key certificates, applying the same
// checks as ParseKeyCerts does to certificates from the network.
func (c *Cache) LoadKeyCerts() ([]KeyCert, error) {
	if c.Dir == "" {
		return nil, fmt.Errorf("cache directory not set")
	}
	data, err := os.ReadFile(filepath.Join(c.Dir, "keycerts.json"))
	if err != nil {
		return nil, err
	}
	var cached []cachedKeyCert
	if err := json.Unmarshal(data, &cached); err != nil {
		return nil, err
	}

	var certs []KeyCert
	for _, cc := range cached {
		parsed, err := ParseKeyCerts(string(cc.Document))
		if err != nil {
			continue
		}
		certs = append(certs, parsed...)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no valid cached key certs")
	}
	return certs, nil
}

// SaveKeyCerts saves authority key certificates to cache.
func (c *Cache) SaveKeyCerts(certs []KeyCert) error {
	if c.Dir == "" {
		return fmt.Errorf("cache directory not set")
	}
	if err := os.MkdirAll(c.Dir, 0700); err != nil {
		return fmt.Errorf("create cache dir: %w", err)
	}

	var cached []cachedKeyCert
	for _, kc := range certs {
		cached = append(cached, cachedKeyCert{Document: []byte(kc.Text)})
	}

	data, err := json.Marshal(cached)
	if err != nil {
		return fmt.Errorf("marshal key certs: %w", err)
	}
	return atomicfile.Write(filepath.Join(c.Dir, "keycerts.json"), data)
}
