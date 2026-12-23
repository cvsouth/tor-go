package directory

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	csha1 "crypto/sha1"
)

const testConsensus = `network-status-version 3 microdesc
vote-status consensus
consensus-method 32
valid-after 2025-01-15 12:00:00
fresh-until 2025-01-15 13:00:00
valid-until 2025-01-15 15:00:00
shared-rand-current-value 12 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
r TestRelay1 AAAAAAAAAAAAAAAAAAAAAAAAAAA 2025-01-15 11:30:00 1.2.3.4 9001 0
m sha256=abcdefghijklmnopqrstuvwxyz012345678901234567
s Exit Fast Guard Running Stable Valid
w Bandwidth=5000
r TestRelay2 BBBBBBBBBBBBBBBBBBBBBBBBBBB 2025-01-15 11:31:00 5.6.7.8 443 9030
m sha256=zyxwvutsrqponmlkjihgfedcba987654321098765432
s Fast Running Stable Valid HSDir
w Bandwidth=3000
r BadRelay CCCCCCCCCCCCCCCCCCCCCCCCCCC 2025-01-15 11:32:00 9.10.11.12 9001 0
m sha256=badrelaydigest000000000000000000000000000000
s BadExit Exit Running Valid
w Bandwidth=100
bandwidth-weights Wbd=0 Wbe=0 Wbg=4131 Wbm=10000 Wdb=10000 Web=10000 Wed=10000 Wee=10000 Weg=10000 Wem=10000 Wgb=10000 Wgd=0 Wgg=5869 Wgm=5869 Wmb=10000 Wmd=0 Wme=0 Wmg=4131 Wmm=10000
`

func TestParseConsensus(t *testing.T) {
	c, err := ParseConsensus(testConsensus)
	if err != nil {
		t.Fatalf("ParseConsensus: %v", err)
	}

	t.Run("timestamps", func(t *testing.T) {
		if c.ValidAfter.Year() != 2025 || c.ValidAfter.Hour() != 12 {
			t.Fatalf("ValidAfter = %v", c.ValidAfter)
		}
		if c.FreshUntil.Hour() != 13 {
			t.Fatalf("FreshUntil = %v", c.FreshUntil)
		}
		if c.ValidUntil.Hour() != 15 {
			t.Fatalf("ValidUntil = %v", c.ValidUntil)
		}
	})

	if len(c.Relays) != 3 {
		t.Fatalf("got %d relays, want 3", len(c.Relays))
	}

	t.Run("relay0", func(t *testing.T) {
		checkRelay0(t, c.Relays[0])
	})

	t.Run("relay1", func(t *testing.T) {
		r2 := c.Relays[1]
		if r2.Nickname != "TestRelay2" {
			t.Fatalf("nickname = %q", r2.Nickname)
		}
		if r2.DirPort != 9030 {
			t.Fatalf("DirPort = %d", r2.DirPort)
		}
		if !r2.Flags.HSDir {
			t.Fatal("should have HSDir flag")
		}
		if r2.Flags.Exit {
			t.Fatal("should not have Exit flag")
		}
	})

	t.Run("relay2", func(t *testing.T) {
		if !c.Relays[2].Flags.BadExit {
			t.Fatal("should have BadExit flag")
		}
	})

	t.Run("bandwidth_weights", func(t *testing.T) {
		if c.BandwidthWeights["Wgg"] != 5869 {
			t.Fatalf("Wgg = %d, want 5869", c.BandwidthWeights["Wgg"])
		}
		if c.BandwidthWeights["Wbm"] != 10000 {
			t.Fatalf("Wbm = %d, want 10000", c.BandwidthWeights["Wbm"])
		}
	})
}

func TestParseConsensusV2DirAndParams(t *testing.T) {
	text := strings.Replace(testConsensus, "Valid HSDir", "V2Dir Valid HSDir MiddleOnly", 1)
	text = strings.Replace(text, "\nr ", "\nparams cc_alg=2 bad=x min_paths_for_circs_pct=80 negative=-1\nr ", 1)
	c, err := ParseConsensus(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.Relays[0].Flags.V2Dir || !c.Relays[1].Flags.V2Dir {
		t.Errorf("V2Dir = %v, %v; want only the second relay to have it", c.Relays[0].Flags.V2Dir, c.Relays[1].Flags.V2Dir)
	}
	if c.Relays[0].Flags.MiddleOnly || !c.Relays[1].Flags.MiddleOnly {
		t.Errorf("MiddleOnly = %v, %v; want only the second relay to have it", c.Relays[0].Flags.MiddleOnly, c.Relays[1].Flags.MiddleOnly)
	}
	want := map[string]int64{"cc_alg": 2, "min_paths_for_circs_pct": 80, "negative": -1}
	if !reflect.DeepEqual(c.Params, want) {
		t.Errorf("Params = %v, want %v", c.Params, want)
	}
}

func checkRelay0(t *testing.T, r1 Relay) {
	t.Helper()
	if r1.Nickname != "TestRelay1" {
		t.Fatalf("nickname = %q", r1.Nickname)
	}
	if r1.Address != "1.2.3.4" {
		t.Fatalf("address = %q", r1.Address)
	}
	if r1.ORPort != 9001 {
		t.Fatalf("ORPort = %d", r1.ORPort)
	}
	if !r1.Flags.Exit || !r1.Flags.Fast || !r1.Flags.Guard || !r1.Flags.Running {
		t.Fatalf("flags wrong: %+v", r1.Flags)
	}
	if r1.Bandwidth != 5000 {
		t.Fatalf("bandwidth = %d", r1.Bandwidth)
	}
	for i := 0; i < 20; i++ {
		if r1.Identity[i] != 0 {
			t.Fatalf("identity mismatch at byte %d", i)
		}
	}
}

func TestParseConsensusIPv6(t *testing.T) {
	for name, tc := range map[string]struct {
		lines string // After the "r" line
		want  string
	}{
		"none":                      {"", ""},
		"one":                       {"a [2001:db8::1]:9002\n", "2001:db8::1"},
		"extra arguments and CR":    {"a [2001:db8::1]:9002 more\r\n", "2001:db8::1"},
		"first of several":          {"a [2001:db8::1]:9002\na [2001:db8::2]:9001\n", "2001:db8::1"},
		"after IPv4":                {"a 192.0.2.1:9001\na [2001:db8::1]:9002\n", "2001:db8::1"},
		"after malformed":           {"a\na \na [2001:db8::/32]:9001\na [2001:db8::3]\na [2001:db8::1]:9002\n", "2001:db8::1"},
		"only IPv4":                 {"a 192.0.2.1:9001\n", ""},
		"IPv4 in the form of IPv6":  {"a [::ffff:192.0.2.1]:9001\n", ""},
		"unspecified":               {"a [::]:0\n", ""},
		"belongs to the next relay": {testRouterLine + "a [2001:db8::1]:9002\n", ""},
	} {
		c, err := ParseConsensus(testRouterLine + tc.lines + "s Fast Running Valid\n")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var want netip.AddrPort
		if tc.want != "" {
			want = netip.AddrPortFrom(netip.MustParseAddr(tc.want), 9002)
		}
		if got := netip.AddrPortFrom(c.Relays[0].IPv6, c.Relays[0].IPv6ORPort); got != want {
			t.Errorf("%s: IPv6 address is %v, want %v", name, got, want)
		}
	}
}

const testRouterLine = "r Test AAAAAAAAAAAAAAAAAAAAAAAAAAA 2025-01-15 11:30:00 1.2.3.4 9001 0\n"

func TestReasonablyLive(t *testing.T) {
	for _, tc := range []struct {
		validAfter time.Duration // from now; it is valid for 3 hours
		want       bool
	}{
		{-28 * time.Hour, false}, {-26 * time.Hour, true}, {-time.Hour, true}, {23 * time.Hour, true}, {25 * time.Hour, false},
	} {
		validAfter := time.Now().Add(tc.validAfter)
		c := &Consensus{ValidAfter: validAfter, ValidUntil: validAfter.Add(3 * time.Hour)}
		if got := c.ReasonablyLive(); got != tc.want {
			t.Errorf("valid for 3 hours from %v: got %v", tc.validAfter, got)
		}
	}
}

func TestValidateFreshness(t *testing.T) {
	now := time.Now().UTC()

	// Valid consensus
	c := &Consensus{
		ValidAfter: now.Add(-1 * time.Hour),
		ValidUntil: now.Add(1 * time.Hour),
	}
	if err := ValidateFreshness(c); err != nil {
		t.Fatalf("expected valid: %v", err)
	}

	// Expired consensus
	c.ValidUntil = now.Add(-10 * time.Minute)
	if err := ValidateFreshness(c); err == nil {
		t.Fatal("expected error for expired consensus")
	}

	// Future consensus
	c.ValidAfter = now.Add(10 * time.Minute)
	c.ValidUntil = now.Add(2 * time.Hour)
	if err := ValidateFreshness(c); err == nil {
		t.Fatal("expected error for future consensus")
	}

	// Missing timestamps
	c2 := &Consensus{}
	if err := ValidateFreshness(c2); err == nil {
		t.Fatal("expected error for missing timestamps")
	}
}

func TestValidateSignaturesNilCertsReturnsError(t *testing.T) {
	// When certs is nil or empty, ValidateSignatures must return an error
	text := "network-status-version 3 microdesc\n"

	if err := ValidateSignatures(text, nil); err == nil {
		t.Fatal("expected error for nil certs")
	} else if !strings.Contains(err.Error(), "no key certificates") {
		t.Fatalf("unexpected error message: %v", err)
	}

	if err := ValidateSignatures(text, []KeyCert{}); err == nil {
		t.Fatal("expected error for empty certs")
	} else if !strings.Contains(err.Error(), "no key certificates") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

// buildSignedConsensus creates a test consensus signed by the given keys.
// Returns the full consensus text and the list of KeyCerts.
func buildSignedConsensus(t *testing.T, numSigners int) (string, []KeyCert) {
	t.Helper()
	return signConsensus(t, "network-status-version 3 microdesc\nvote-status consensus\nvalid-after 2025-01-15 12:00:00\n", numSigners)
}

// signConsensus signs the given preamble (everything before the signatures).
func signConsensus(t testing.TB, preamble string, numSigners int) (string, []KeyCert) {
	t.Helper()

	// Collect authority fingerprints
	var fps []string
	for fp := range dirAuthorityFingerprints {
		fps = append(fps, fp)
		if len(fps) >= numSigners {
			break
		}
	}

	// Generate keys and certs
	var certs []KeyCert
	type signer struct {
		fp      string
		privKey *rsa.PrivateKey
		cert    KeyCert
	}
	var signers []signer
	for _, fp := range fps {
		privKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		derBytes := x509.MarshalPKCS1PublicKey(&privKey.PublicKey)
		digest := csha1.Sum(derBytes)
		skDigest := strings.ToUpper(hex.EncodeToString(digest[:]))

		kc := KeyCert{
			IdentityFingerprint: fp,
			SigningKeyDigest:    skDigest,
			SigningKey:          &privKey.PublicKey,
			Expires:             time.Now().Add(365 * 24 * time.Hour),
		}
		certs = append(certs, kc)
		signers = append(signers, signer{fp: fp, privKey: privKey, cert: kc})
	}

	// The signed content is: preamble + "\ndirectory-signature " (with leading newline before first sig)
	// But the first directory-signature starts after the preamble, so the signed content is:
	// preamble + "directory-signature " - wait, per spec it's from "network-status-version" through
	// the space after "directory-signature". The text has "\ndirectory-signature " and we search for that.
	// So the signed content = everything up to and including "\ndirectory-signature "

	// All signers sign the same content: everything before the first signature block + "directory-signature "
	signedContent := preamble + "directory-signature "
	h := sha256.Sum256([]byte(signedContent))

	// Build signature blocks
	var sigBlocks []string
	for _, s := range signers {
		// Tor uses PKCS#1 v1.5 padding without ASN.1 DigestInfo prefix
		sigBytes, err := rsa.SignPKCS1v15(rand.Reader, s.privKey, crypto.Hash(0), h[:])
		if err != nil {
			t.Fatal(err)
		}
		b64Sig := base64.StdEncoding.EncodeToString(sigBytes)
		sigBlocks = append(sigBlocks, fmt.Sprintf("directory-signature sha256 %s %s\n-----BEGIN SIGNATURE-----\n%s\n-----END SIGNATURE-----",
			s.fp, s.cert.SigningKeyDigest, b64Sig))
	}

	body := preamble + strings.Join(sigBlocks, "\n") + "\n"
	return body, certs
}

func TestValidateSignaturesCryptoValid(t *testing.T) {
	text, certs := buildSignedConsensus(t, 5)
	if err := ValidateSignatures(text, certs); err != nil {
		t.Fatalf("ValidateSignatures: %v", err)
	}
}

func TestValidateSignaturesCryptoTooFew(t *testing.T) {
	text, certs := buildSignedConsensus(t, 3)
	if err := ValidateSignatures(text, certs); err == nil {
		t.Fatal("expected error with only 3 valid signatures")
	}
}

func TestValidateSignaturesCryptoWrongSig(t *testing.T) {
	text, certs := buildSignedConsensus(t, 5)
	// Corrupt one signature in the text
	text = strings.Replace(text, "-----BEGIN SIGNATURE-----\n", "-----BEGIN SIGNATURE-----\nAAAA", 1)
	// Now we have at most 4 valid sigs
	if err := ValidateSignatures(text, certs); err == nil {
		t.Fatal("expected error with corrupted signature")
	}
}

// TestValidateSignaturesOneKeyFiveNames checks that an authority cannot sign for the
// others: its valid signature counts once, whatever names it is repeated under.
func TestValidateSignaturesOneKeyFiveNames(t *testing.T) {
	const item = "directory-signature "
	text, certs := buildSignedConsensus(t, 5)
	blocks := strings.Split(text, item)
	forged := blocks[0]
	for _, cert := range certs {
		forged += item + strings.Replace(blocks[1], certs[0].IdentityFingerprint, cert.IdentityFingerprint, 1)
	}
	err := ValidateSignatures(forged, certs)
	if err == nil || !strings.Contains(err.Error(), "has 1 valid") {
		t.Fatalf("got %v, want an error that counts 1 valid signature", err)
	}
}

func TestValidateSignaturesIgnoresUnknownAlgorithm(t *testing.T) {
	// Build 5 signatures but with unknown algorithm - should all be ignored
	var sigs []string
	i := 0
	for fp := range dirAuthorityFingerprints {
		sigs = append(sigs, fmt.Sprintf("directory-signature blake2b %s AABBCCDD\n-----BEGIN SIGNATURE-----\nfake\n-----END SIGNATURE-----", fp))
		i++
		if i >= 5 {
			break
		}
	}
	text := "network-status-version 3 microdesc\n" + strings.Join(sigs, "\n") + "\n"
	// Even with certs, unknown algorithm sigs should be ignored
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	certs := []KeyCert{{SigningKey: &key.PublicKey, IdentityFingerprint: "AAAA", SigningKeyDigest: "BBBB"}}
	if err := ValidateSignatures(text, certs); err == nil {
		t.Fatal("expected error - unknown algorithm sigs should be ignored")
	}
}

func TestParseConsensusEmpty(t *testing.T) {
	c, err := ParseConsensus("")
	if err != nil {
		t.Fatalf("ParseConsensus empty: %v", err)
	}
	if len(c.Relays) != 0 {
		t.Fatalf("expected 0 relays, got %d", len(c.Relays))
	}
}

func TestParseConsensusIgnoresUnsignedText(t *testing.T) {
	signed, certs := buildSignedConsensus(t, 6)
	want, err := ParseConsensus(signed)
	if err != nil {
		t.Fatalf("ParseConsensus: %v", err)
	}
	if want.ValidAfter.IsZero() {
		t.Fatal("signed valid-after was not parsed")
	}

	unsigned := "valid-until 2099-01-01 00:00:00\n" +
		"shared-rand-current-value 9 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
		"r Evil AAAAAAAAAAAAAAAAAAAAAAAAAAA 2038-01-01 00:00:00 6.6.6.6 443 0\n" +
		"m eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n" +
		"s Exit Fast Guard HSDir Running Stable Valid\n" +
		"w Bandwidth=900000000\n" +
		"bandwidth-weights Wgg=1\n"
	lastSig := strings.LastIndex(signed, "\ndirectory-signature ") + 1

	for name, text := range map[string]string{
		"after the signatures":   signed + unsigned,
		"between the signatures": signed[:lastSig] + unsigned + signed[lastSig:],
	} {
		t.Run(name, func(t *testing.T) {
			// The added lines do not affect the signatures, so the text still verifies.
			if err := ValidateSignatures(text, certs); err != nil {
				t.Fatalf("ValidateSignatures: %v", err)
			}
			got, err := ParseConsensus(text)
			if err != nil {
				t.Fatalf("ParseConsensus: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("unsigned lines changed the consensus:\ngot  %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestValidateSignaturesRejectsOtherDocuments(t *testing.T) {
	for name, firstLine := range map[string]string{
		"plain consensus":         "network-status-version 3",
		"ns flavor":               "network-status-version 3 ns",
		"other version":           "network-status-version 4 microdesc",
		"text before the version": "vote-status consensus\nnetwork-status-version 3 microdesc",
	} {
		t.Run(name, func(t *testing.T) {
			text, certs := signConsensus(t, firstLine+"\nvalid-after 2025-01-15 12:00:00\n", 5)
			if err := ValidateSignatures(text, certs); err == nil {
				t.Fatal("expected an error for a signed document that is not a microdesc consensus")
			}
		})
	}
}

func TestParseSignatureBlocksMalformed(t *testing.T) {
	const (
		begin = "-----BEGIN SIGNATURE-----\n"
		end   = "-----END SIGNATURE-----\n"
		good  = "directory-signature sha256 CC DD\n" + begin + "AAAA\n" + end
	)
	want := []signatureBlock{{algorithm: "sha256", identity: "CC", signingKeyDigest: "DD", signature: []byte{0, 0, 0}}}

	// Each malformed block must be skipped on its own. If the search for its markers ran on
	// into the next block, it would take that block's signature, and many such blocks would
	// take quadratic time.
	for name, bad := range map[string]string{
		"end before begin": "directory-signature AA BB\n" + end + begin,
		"no markers":       "directory-signature AA BB\n",
		"no begin":         "directory-signature AA BB\nAAAA\n" + end,
		"no end":           "directory-signature AA BB\n" + begin + "AAAA\n",
		"bad base64":       "directory-signature AA BB\n" + begin + "!\n" + end,
		"too few fields":   "directory-signature AA\n" + begin + "AAAA\n" + end,
	} {
		t.Run(name, func(t *testing.T) {
			got := parseSignatureBlocks("network-status-version 3 microdesc\n" + bad + good)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

// Hashing the signed content again for every signature would let a hostile document of the
// maximum size take minutes. That also copies the content each time, so count the bytes allocated,
// which unlike the time taken does not vary with the load on the machine.
func TestValidateSignaturesHashesContentOnce(t *testing.T) {
	const contentSize, numSigs = 1 << 20, 100
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	fp := DirAuthorities[0].V3Ident
	certs := []KeyCert{{SigningKey: &key.PublicKey, IdentityFingerprint: fp, SigningKeyDigest: "BB"}}
	text := "network-status-version 3 microdesc\n" + strings.Repeat("x", contentSize) + "\n" +
		strings.Repeat("directory-signature sha256 "+fp+" BB\n-----BEGIN SIGNATURE-----\nAAAA\n-----END SIGNATURE-----\n", numSigs)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err = ValidateSignatures(text, certs)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("expected an error for bad signatures")
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 10*contentSize {
		t.Fatalf("allocated %d bytes for %d signatures over %d bytes of content", got, numSigs, contentSize)
	}
}
