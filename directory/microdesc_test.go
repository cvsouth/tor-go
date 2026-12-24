package directory

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestParseMicrodescriptor(t *testing.T) {
	// Create a test ntor key (32 bytes)
	ntorKeyBytes := make([]byte, 32)
	for i := range ntorKeyBytes {
		ntorKeyBytes[i] = byte(i)
	}
	ntorKeyB64 := base64.RawStdEncoding.EncodeToString(ntorKeyBytes)

	// Create a test ed25519 key
	edKeyBytes := make([]byte, 32)
	for i := range edKeyBytes {
		edKeyBytes[i] = byte(i + 100)
	}
	edKeyB64 := base64.RawStdEncoding.EncodeToString(edKeyBytes)

	text := "onion-key\n-----BEGIN RSA PUBLIC KEY-----\nMIGJAoGBALRFSomething\n-----END RSA PUBLIC KEY-----\nntor-onion-key " + ntorKeyB64 + "\nid ed25519 " + edKeyB64 + "\n"

	ntorKey, ed25519Key, hasNtor, hasEd := ParseMicrodescriptor(text)

	if !hasNtor {
		t.Fatal("expected ntor key")
	}
	if !hasEd {
		t.Fatal("expected ed25519 key")
	}

	for i := 0; i < 32; i++ {
		if ntorKey[i] != byte(i) {
			t.Fatalf("ntor key byte %d: got %d, want %d", i, ntorKey[i], i)
		}
	}

	for i := 0; i < 32; i++ {
		if ed25519Key[i] != byte(i+100) {
			t.Fatalf("ed25519 key byte %d: got %d, want %d", i, ed25519Key[i], i+100)
		}
	}
}

func TestParseMicrodescriptorNoKeys(t *testing.T) {
	text := "onion-key\n-----BEGIN RSA PUBLIC KEY-----\nstuff\n-----END RSA PUBLIC KEY-----\n"
	_, _, hasNtor, hasEd := ParseMicrodescriptor(text)
	if hasNtor {
		t.Fatal("should not have ntor key")
	}
	if hasEd {
		t.Fatal("should not have ed25519 key")
	}
}

func TestApplyMicrodescriptor(t *testing.T) {
	const (
		key  = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		text = "onion-key\n" +
			"ntor-onion-key " + key + "\n" +
			"family $AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA $bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=name nickname $CC\n" +
			"family-ids ed25519:first other:second\n" +
			"p accept 80,443\n" +
			"p6 accept 22\n" +
			"id ed25519 " + key + "\n"
	)

	var relay Relay
	if !relay.applyMicrodescriptor(text) {
		t.Fatal("microdescriptor was not applied")
	}
	want := Relay{
		NtorOnionKey: [32]byte{1}, HasNtorKey: true, Ed25519ID: [32]byte{1}, HasEd25519: true,
		Family:     []string{"$" + strings.Repeat("A", 40), "$" + strings.Repeat("B", 40)},
		FamilyIDs:  []string{"ed25519:first", "other:second"},
		ExitPolicy: "accept 80,443",
		IPv6Policy: "accept 22",
	}
	if !reflect.DeepEqual(relay, want) {
		t.Errorf("got  %+v\nwant %+v", relay, want)
	}
	if relay.AllowsIPv6Port(80) || !relay.AllowsIPv6Port(22) || relay.AllowsPort(22) {
		t.Error("the policies for IPv4 and IPv6 were mixed up")
	}

	// A relay that allows no ports has no "p" line.
	relay = Relay{Flags: RelayFlags{Exit: true}}
	if !relay.applyMicrodescriptor("onion-key\nntor-onion-key " + key + "\n") {
		t.Fatal("microdescriptor without optional lines was not applied")
	}
	if relay.AllowsPort(80) {
		t.Error("a relay without an exit policy summary should allow no ports")
	}

	// dir-spec: the identity must be ignored if the authorities do not agree on it.
	relay = Relay{}
	parseFlags(&relay, "s Fast NoEdConsensus Running")
	if !relay.applyMicrodescriptor(text) || relay.HasEd25519 {
		t.Error("the Ed25519 identity of a relay with the NoEdConsensus flag should be ignored")
	}

	if relay = (Relay{}); relay.applyMicrodescriptor("onion-key\np accept 80\n") || relay.HasNtorKey {
		t.Error("a microdescriptor without an ntor key should not be applied")
	}
}

func TestDigestMatchingPipeline(t *testing.T) {
	// Simulate: consensus has m line "sha256=<digest>", after parsing the prefix
	// is stripped, and the digest should match SHA-256 of the raw microdescriptor.
	microdesc := "onion-key\n-----BEGIN RSA PUBLIC KEY-----\nMIGJAoGBATest\n-----END RSA PUBLIC KEY-----\nntor-onion-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"

	// Compute what the consensus would store (after stripping sha256= prefix)
	hash := sha256.Sum256([]byte(microdesc))
	digestB64 := base64.RawStdEncoding.EncodeToString(hash[:])

	// Simulate parsing consensus m line with sha256= prefix
	mLineDigest := "sha256=" + digestB64
	parsed := mLineDigest
	// This is what consensus.go now does: strip the prefix
	if len(parsed) > 7 && parsed[:7] == "sha256=" {
		parsed = parsed[7:]
	}

	// Now verify the split+hash matches
	entries := splitMicrodescriptors(microdesc)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	entryHash := sha256.Sum256([]byte(entries[0]))
	entryDigest := base64.RawStdEncoding.EncodeToString(entryHash[:])

	if entryDigest != parsed {
		t.Fatalf("digest mismatch: split entry %q != consensus %q", entryDigest, parsed)
	}
}

func TestSplitMicrodescriptors(t *testing.T) {
	body := "onion-key\nfirst entry\nntor-onion-key AAA\nonion-key\nsecond entry\nntor-onion-key BBB\n"
	entries := splitMicrodescriptors(body)
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
}

func TestSplitMicrodescriptorsEmpty(t *testing.T) {
	entries := splitMicrodescriptors("")
	if len(entries) != 0 {
		t.Fatalf("got %d entries from empty body, want 0", len(entries))
	}
}

func TestSplitMicrodescriptorsSingle(t *testing.T) {
	body := "onion-key\nonly entry\nntor-onion-key AAA\n"
	entries := splitMicrodescriptors(body)
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
}

func TestUpdateRelaysWithMicrodescriptorsNilCircuitTwoBatches(t *testing.T) {
	// Use one relay more than fits in a batch, ensuring two batches are
	// attempted and both fail with nil circuit.
	relays := make([]Relay, MicrodescsPerRequest+1)
	for i := range relays {
		relays[i] = Relay{MicrodescDigest: fmt.Sprintf("digest-%d", i)}
	}
	err := UpdateRelaysWithMicrodescriptors(nil, relays)
	if err == nil {
		t.Fatal("expected error for nil circuit with 2 batches of relays")
	}
	if !strings.Contains(err.Error(), "all microdescriptor batches failed") {
		t.Fatalf("expected all-batches-failed error, got: %v", err)
	}
}

func TestUpdateRelaysWithMicrodescriptorsNoDigests(t *testing.T) {
	relays := []Relay{{Nickname: "abc"}, {Nickname: "def"}}
	err := UpdateRelaysWithMicrodescriptors(nil, relays)
	if err != nil {
		t.Fatalf("expected nil error for relays without digests, got: %v", err)
	}
}

func TestUpdateRelaysWithMicrodescriptorsEmptyRelays(t *testing.T) {
	err := UpdateRelaysWithMicrodescriptors(nil, nil)
	if err != nil {
		t.Fatalf("expected nil error for empty relays, got: %v", err)
	}
}

func TestUpdateRelaysWithMicrodescriptorsErrorOnAllBatchesFailed(t *testing.T) {
	// Create relays with digests that won't match anything
	// The function should return an error since FetchViaBeginDir will fail with nil circuit
	relays := []Relay{
		{MicrodescDigest: "digest1"},
		{MicrodescDigest: "digest2"},
	}
	err := UpdateRelaysWithMicrodescriptors(nil, relays)
	if err == nil {
		t.Fatal("expected error when all batches fail")
	}
	if !strings.Contains(err.Error(), "all microdescriptor batches failed") {
		t.Fatalf("expected all-batches-failed error, got: %v", err)
	}
	if errors.Unwrap(err) == nil {
		t.Errorf("error does not say why: %v", err)
	}
}

func TestParseMicrodescriptorInvalidBase64(t *testing.T) {
	text := "ntor-onion-key !!!invalid!!!\nid ed25519 !!!invalid!!!\n"
	_, _, hasNtor, hasEd := ParseMicrodescriptor(text)
	if hasNtor {
		t.Fatal("should not parse invalid ntor key")
	}
	if hasEd {
		t.Fatal("should not parse invalid ed25519 key")
	}
}

func TestParseMicrodescriptorWrongLength(t *testing.T) {
	// 16 bytes instead of 32
	shortKey := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	text := "ntor-onion-key " + shortKey + "\nid ed25519 " + shortKey + "\n"
	_, _, hasNtor, hasEd := ParseMicrodescriptor(text)
	if hasNtor {
		t.Fatal("should not accept 16-byte ntor key")
	}
	if hasEd {
		t.Fatal("should not accept 16-byte ed25519 key")
	}
}

func TestParseMicrodescriptorNtorOnly(t *testing.T) {
	ntorKeyBytes := make([]byte, 32)
	ntorKeyB64 := base64.RawStdEncoding.EncodeToString(ntorKeyBytes)
	text := "ntor-onion-key " + ntorKeyB64 + "\n"
	_, _, hasNtor, hasEd := ParseMicrodescriptor(text)
	if !hasNtor {
		t.Fatal("expected ntor key")
	}
	if hasEd {
		t.Fatal("should not have ed25519 key")
	}
}

func TestParseMicrodescriptorEd25519Only(t *testing.T) {
	edKeyBytes := make([]byte, 32)
	for i := range edKeyBytes {
		edKeyBytes[i] = byte(i + 50)
	}
	edKeyB64 := base64.RawStdEncoding.EncodeToString(edKeyBytes)
	text := "onion-key\n-----BEGIN RSA PUBLIC KEY-----\nstuff\n-----END RSA PUBLIC KEY-----\nid ed25519 " + edKeyB64 + "\n"

	_, ed25519Key, hasNtor, hasEd := ParseMicrodescriptor(text)
	if hasNtor {
		t.Fatal("should not have ntor key")
	}
	if !hasEd {
		t.Fatal("expected ed25519 key")
	}
	if !bytes.Equal(ed25519Key[:], edKeyBytes) {
		t.Fatalf("ed25519 key mismatch: got %v, want %v", ed25519Key[:], edKeyBytes)
	}
}

func TestParseMicrodescriptorBothKeys(t *testing.T) {
	ntorKeyBytes := make([]byte, 32)
	for i := range ntorKeyBytes {
		ntorKeyBytes[i] = byte(i * 3)
	}
	edKeyBytes := make([]byte, 32)
	for i := range edKeyBytes {
		edKeyBytes[i] = byte(i * 7)
	}
	ntorKeyB64 := base64.RawStdEncoding.EncodeToString(ntorKeyBytes)
	edKeyB64 := base64.RawStdEncoding.EncodeToString(edKeyBytes)

	text := "onion-key\n-----BEGIN RSA PUBLIC KEY-----\nstuff\n-----END RSA PUBLIC KEY-----\nntor-onion-key " + ntorKeyB64 + "\nid ed25519 " + edKeyB64 + "\n"

	ntorKey, ed25519Key, hasNtor, hasEd := ParseMicrodescriptor(text)
	if !hasNtor {
		t.Fatal("expected ntor key")
	}
	if !hasEd {
		t.Fatal("expected ed25519 key")
	}
	if !bytes.Equal(ntorKey[:], ntorKeyBytes) {
		t.Fatalf("ntor key bytes mismatch: got %v, want %v", ntorKey[:], ntorKeyBytes)
	}
	if !bytes.Equal(ed25519Key[:], edKeyBytes) {
		t.Fatalf("ed25519 key bytes mismatch: got %v, want %v", ed25519Key[:], edKeyBytes)
	}
}

func TestSplitMicrodescriptorsMarkerOnly(t *testing.T) {
	entries := splitMicrodescriptors("onion-key\n")
	// "onion-key\n" is the marker itself with no additional content;
	// splitMicrodescriptors produces "onion-key\n" which TrimSpace is "onion-key" (non-empty),
	// so it should yield one entry.
	if len(entries) != 1 {
		t.Fatalf("got %d entries for marker-only input, want 1", len(entries))
	}
	if entries[0] != "onion-key\n" {
		t.Fatalf("unexpected entry content: %q", entries[0])
	}
}

// testMicrodescRelays returns n relays and their microdescriptors, keyed by digest.
func testMicrodescRelays(n int) ([]Relay, map[string]string) {
	relays := make([]Relay, n)
	microdescs := make(map[string]string, n)
	for i := range relays {
		key := sha256.Sum256(fmt.Appendf(nil, "key %d", i))
		text := "onion-key\nntor-onion-key " + base64.RawStdEncoding.EncodeToString(key[:]) + "\n"
		hash := sha256.Sum256([]byte(text))
		relays[i].MicrodescDigest = base64.RawStdEncoding.EncodeToString(hash[:])
		microdescs[relays[i].MicrodescDigest] = text
	}
	return relays, microdescs
}

// serveMicrodescs answers a request for the given microdescriptors.
func serveMicrodescs(microdescs map[string]string) func(path string, w io.Writer) {
	return func(path string, w io.Writer) {
		_, _ = io.WriteString(w, "HTTP/1.0 200 OK\r\n\r\n")
		for _, digest := range strings.Split(strings.TrimPrefix(path, "/tor/micro/d/"), "-") {
			_, _ = io.WriteString(w, microdescs[digest])
		}
	}
}

// A directory must not make the client use a lot of memory with a small compressed answer.
func TestMicrodescriptorsTooLong(t *testing.T) {
	relays, microdescs := testMicrodescRelays(MicrodescsPerRequest)
	for _, extra := range []int{0, 1} {
		circ, _ := newFakeDirectory(t, func(path string, w io.Writer) {
			var body bytes.Buffer
			serveMicrodescs(microdescs)(path, &body)
			_, text, _ := strings.Cut(body.String(), "\r\n\r\n")
			_, _ = io.WriteString(w, "HTTP/1.0 200 OK\r\nContent-Encoding: gzip\r\n\r\n")
			z := gzip.NewWriter(w)
			_, _ = io.WriteString(z, text+strings.Repeat("\n", 10*1024*1024+extra-len(text)))
			_ = z.Close()
		})
		err := UpdateRelaysWithMicrodescriptors(circ, slices.Clone(relays))
		if (err != nil) != (extra > 0) {
			t.Errorf("%d bytes too long: %v", extra, err)
		}
		if err != nil && (!strings.Contains(err.Error(), "limit") || len(err.Error()) > 300) {
			t.Errorf("got an error of %d bytes: %.300s", len(err.Error()), err)
		}
	}
}

// A second directory is asked only for what the first one left out.
func TestUpdateRelaysWithMicrodescriptorsAsksOnlyForMissing(t *testing.T) {
	relays, microdescs := testMicrodescRelays(200)
	missing := []string{relays[7].MicrodescDigest, relays[150].MicrodescDigest}

	partial := make(map[string]string)
	for digest, text := range microdescs {
		if !slices.Contains(missing, digest) {
			partial[digest] = text
		}
	}
	first, _ := newFakeDirectory(t, serveMicrodescs(partial))
	if err := UpdateRelaysWithMicrodescriptors(first, relays); err != nil {
		t.Fatal(err)
	}
	for i := range relays {
		if want := i != 7 && i != 150; relays[i].HasNtorKey != want {
			t.Fatalf("relay %d: HasNtorKey = %v, want %v", i, relays[i].HasNtorKey, want)
		}
	}

	second, dir := newFakeDirectory(t, serveMicrodescs(microdescs))
	if err := UpdateRelaysWithMicrodescriptors(second, relays); err != nil {
		t.Fatal(err)
	}
	if !relays[7].HasNtorKey || !relays[150].HasNtorKey {
		t.Fatal("missing microdescriptors were not filled in")
	}
	if got, want := dir.requested(), []string{"/tor/micro/d/" + strings.Join(missing, "-")}; !slices.Equal(got, want) {
		t.Fatalf("second directory was asked for %d resources, want only the 2 missing microdescriptors", len(got))
	}
}

// The time limits hold for a whole set of microdescriptors, not for each batch.
func TestUpdateRelaysWithMicrodescriptorsTimeLimits(t *testing.T) {
	tests := []struct {
		name  string
		delay time.Duration // for each response, which comes in three parts
		want  time.Duration
		known int
	}{
		{"silent", time.Hour, fetchIdleTimeout, 0},
		{"slow", 45 * time.Second, fetchTimeout, 13 * MicrodescsPerRequest}, // 13 batches fit in 10 minutes
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				relays, microdescs := testMicrodescRelays(15 * MicrodescsPerRequest)
				serve := serveMicrodescs(microdescs)
				circ, _ := newFakeDirectory(t, func(path string, w io.Writer) {
					var response bytes.Buffer
					serve(path, &response)
					for part := range slices.Chunk(response.Bytes(), response.Len()/3+1) {
						time.Sleep(tt.delay / 3)
						_, _ = w.Write(part)
					}
				})
				start := time.Now()
				err := UpdateRelaysWithMicrodescriptors(circ, relays)
				if (err == nil) != (tt.known > 0) {
					t.Fatalf("error = %v", err)
				}
				if took := time.Since(start); took != tt.want {
					t.Fatalf("took %v, want %v", took, tt.want)
				}
				known := 0
				for _, r := range relays {
					if r.HasNtorKey {
						known++
					}
				}
				if known != tt.known {
					t.Fatalf("got %d microdescriptors, want %d", known, tt.known)
				}
			})
		})
	}
}

func TestMinPathFraction(t *testing.T) {
	if got := (&Consensus{}).MinPathFraction(); got != 0.6 {
		t.Errorf("without the parameter: %v, want 0.6", got)
	}
	for percent, want := range map[int64]float64{80: 0.8, 25: 0.25, 95: 0.95, 24: 0.25, -1: 0.25, 0: 0.25, 100: 0.95} {
		c := &Consensus{Params: map[string]int64{"min_paths_for_circs_pct": percent}}
		if got := c.MinPathFraction(); got != want {
			t.Errorf("%d%%: %v, want %v", percent, got, want)
		}
	}
}

func TestExtendByEd25519ID(t *testing.T) {
	// C Tor takes values outside the range from 0 to 1 for the nearest one in it.
	for line, want := range map[string]bool{
		"": false, "params x=1\n": false, "params ExtendByEd25519ID=0 x=1\n": false,
		"params ExtendByEd25519ID=1\n": true, "params ExtendByEd25519ID=2\n": true, "params ExtendByEd25519ID=-1\n": false,
	} {
		c, err := ParseConsensus(line)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.ExtendByEd25519ID(); got != want {
			t.Errorf("%q: %v, want %v", line, got, want)
		}
	}
}

func TestPathFraction(t *testing.T) {
	guard := RelayFlags{Running: true, Valid: true, Fast: true, Guard: true}
	middle := RelayFlags{Running: true, Valid: true, Fast: true}
	exit := RelayFlags{Running: true, Valid: true, Fast: true, Exit: true}
	guardExit, badExit, stopped := guard, exit, guard
	guardExit.Exit, badExit.BadExit, stopped.Running = true, true, false

	relay := func(flags RelayFlags, bandwidth int64, known bool) Relay {
		return Relay{Flags: flags, Bandwidth: bandwidth, HasNtorKey: known, HasEd25519: known}
	}
	noIdentity := Relay{Flags: guardExit, Bandwidth: 5, HasNtorKey: true}
	noWeb := relay(exit, 5, true)
	noWeb.ExitPolicy = "accept 443"
	noEdConsensus := relay(guard, 5, false)
	noEdConsensus.Flags.NoEdConsensus = true
	tests := []struct {
		name    string
		weights map[string]int64
		relays  []Relay
		want    float64
	}{
		{"no relays", nil, nil, 0},
		{"nothing known", nil, []Relay{relay(guard, 5, false), relay(middle, 5, false), relay(exit, 5, false)}, 0},
		{"everything known", nil, []Relay{relay(guard, 5, true), relay(middle, 5, true), relay(exit, 5, true)}, 1},
		{"no exits", nil, []Relay{relay(guard, 5, true), relay(middle, 5, true)}, 0},
		{"bandwidth counts, not the number of relays", nil,
			[]Relay{relay(guard, 1, true), relay(guard, 1, true), relay(guard, 98, false), relay(exit, 100, true)},
			0.02 * 102 / 200},
		{"product of the three positions", bandwidthWeights(map[string]int64{"Wmg": 0, "Wme": 0}),
			[]Relay{relay(guard, 1, true), relay(guard, 1, false), relay(middle, 1, true), relay(middle, 1, false), relay(exit, 1, true), relay(exit, 1, false)},
			0.125},
		{"weights apply to each position", bandwidthWeights(map[string]int64{"Wgd": 0, "Wmd": 0, "Wed": 5000, "Wmg": 0, "Wme": 0}),
			[]Relay{relay(guard, 10, true), relay(middle, 10, true), relay(exit, 10, true), relay(guardExit, 20, false)},
			0.5},
		{"no bandwidth listed: relays count equally", nil,
			[]Relay{relay(guardExit, 0, true), relay(guardExit, 0, false)}, 0.125},
		{"unusable relays do not count", bandwidthWeights(map[string]int64{"Wmm": 0}),
			[]Relay{relay(guardExit, 5, true), relay(badExit, 5, false), relay(stopped, 5, false)}, 1},
		{"a bad exit is a middle relay", bandwidthWeights(map[string]int64{"Wme": 0}),
			[]Relay{relay(guardExit, 5, true), relay(badExit, 5, false)}, 0.5},
		{"relays known not to qualify do not count", bandwidthWeights(map[string]int64{"Wmg": 0}),
			[]Relay{relay(guard, 5, true), relay(exit, 5, true), noIdentity, noWeb, noEdConsensus}, 1},
		{"no guard has an identity", nil, []Relay{noIdentity, relay(exit, 5, true)}, 0},
		{"no exit allows the web ports", nil, []Relay{relay(guard, 5, true), noWeb}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := PathFraction(&Consensus{BandwidthWeights: tt.weights, Relays: tt.relays})
			if math.Abs(got-tt.want) > 1e-9 {
				t.Fatalf("PathFraction = %v, want %v", got, tt.want)
			}
		})
	}
}
