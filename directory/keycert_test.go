package directory

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// registerTestFingerprint adds a fingerprint to dirAuthorityFingerprints for
// testing and returns a cleanup function that removes it.
func registerTestFingerprint(t *testing.T, fp string) {
	t.Helper()
	dirAuthorityFingerprints[fp] = true
	t.Cleanup(func() {
		delete(dirAuthorityFingerprints, fp)
	})
}

// fingerprintFromKey computes the SHA-1 fingerprint of an RSA public key's
// PKCS#1 DER encoding, returned as uppercase hex.
func fingerprintFromKey(pub *rsa.PublicKey) string {
	der := x509.MarshalPKCS1PublicKey(pub)
	digest := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(digest[:]))
}

// buildTestKeyCert generates a correctly signed key certificate. The DER SHA-1
// of identityKey must equal fingerprint for the cert to be valid.
func buildTestKeyCert(t *testing.T, fingerprint string, expires time.Time, signingKey, identityKey *rsa.PrivateKey) string {
	t.Helper()
	header := fmt.Sprintf("dir-key-certificate-version 3\nfingerprint %s\ndir-key-published 2025-01-01 00:00:00\ndir-key-expires %s\n",
		fingerprint, expires.UTC().Format("2006-01-02 15:04:05"))
	return signTestKeyCert(t, header, signingKey, identityKey)
}

// signTestKeyCert completes a certificate that starts with the given header
// lines: it adds both keys and both signatures.
func signTestKeyCert(t *testing.T, header string, signingKey, identityKey *rsa.PrivateKey) string {
	t.Helper()
	idDER := x509.MarshalPKCS1PublicKey(&identityKey.PublicKey)
	body := header +
		"dir-identity-key\n" + rsaPublicKeyPEM(&identityKey.PublicKey) +
		"dir-signing-key\n" + rsaPublicKeyPEM(&signingKey.PublicKey) +
		"dir-key-crosscert\n" + rsaSignaturePEM(t, "ID SIGNATURE", signingKey, idDER) +
		"dir-key-certification\n"
	return body + rsaSignaturePEM(t, "SIGNATURE", identityKey, []byte(body))
}

func rsaPublicKeyPEM(key *rsa.PublicKey) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(key)}))
}

// rsaSignaturePEM signs the SHA-1 digest of content the way Tor does, with no
// ASN.1 DigestInfo prefix.
func rsaSignaturePEM(t *testing.T, pemType string, key *rsa.PrivateKey, content []byte) string {
	t.Helper()
	digest := sha1.Sum(content)
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.Hash(0), digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: sig}))
}

func TestParseKeyCertsValid(t *testing.T) {
	signingKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	identityKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(t, fp)

	expires := time.Now().Add(365 * 24 * time.Hour)
	certText := buildTestKeyCert(t, fp, expires, signingKey, identityKey)

	certs, err := ParseKeyCerts(certText)
	if err != nil {
		t.Fatalf("ParseKeyCerts: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(certs))
	}
	if certs[0].IdentityFingerprint != fp {
		t.Fatalf("fingerprint = %q, want %q", certs[0].IdentityFingerprint, fp)
	}
	if certs[0].SigningKey == nil {
		t.Fatal("signing key is nil")
	}
	if certs[0].SigningKeyDigest == "" {
		t.Fatal("signing key digest is empty")
	}

	// Verify signing key digest is correct
	derBytes := x509.MarshalPKCS1PublicKey(&signingKey.PublicKey)
	expectedDigest := sha1.Sum(derBytes)
	expectedHex := strings.ToUpper(hex.EncodeToString(expectedDigest[:]))
	if certs[0].SigningKeyDigest != expectedHex {
		t.Fatalf("signing key digest = %q, want %q", certs[0].SigningKeyDigest, expectedHex)
	}
}

func TestParseKeyCertsExpiredFiltered(t *testing.T) {
	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(t, fp)

	expires := time.Now().Add(-24 * time.Hour) // expired yesterday
	certText := buildTestKeyCert(t, fp, expires, signingKey, identityKey)

	certs, err := ParseKeyCerts(certText)
	if err != nil {
		t.Fatalf("ParseKeyCerts: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected 0 certs (expired), got %d", len(certs))
	}
}

func TestParseKeyCertsUnknownAuthorityFiltered(t *testing.T) {
	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	// Don't register the fingerprint — it should be rejected as unknown
	fp := fingerprintFromKey(&identityKey.PublicKey)

	expires := time.Now().Add(365 * 24 * time.Hour)
	certText := buildTestKeyCert(t, fp, expires, signingKey, identityKey)

	certs, err := ParseKeyCerts(certText)
	if err != nil {
		t.Fatalf("ParseKeyCerts: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected 0 certs (unknown authority), got %d", len(certs))
	}
}

func TestParseKeyCertsMultiple(t *testing.T) {
	signingKey1, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey1, _ := rsa.GenerateKey(rand.Reader, 2048)
	signingKey2, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey2, _ := rsa.GenerateKey(rand.Reader, 2048)

	fp1 := fingerprintFromKey(&identityKey1.PublicKey)
	fp2 := fingerprintFromKey(&identityKey2.PublicKey)
	registerTestFingerprint(t, fp1)
	registerTestFingerprint(t, fp2)

	expires := time.Now().Add(365 * 24 * time.Hour)
	text := buildTestKeyCert(t, fp1, expires, signingKey1, identityKey1) + "\n" +
		buildTestKeyCert(t, fp2, expires, signingKey2, identityKey2)

	certs, err := ParseKeyCerts(text)
	if err != nil {
		t.Fatalf("ParseKeyCerts: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("expected 2 certs, got %d", len(certs))
	}

	fps := map[string]bool{certs[0].IdentityFingerprint: true, certs[1].IdentityFingerprint: true}
	if !fps[fp1] || !fps[fp2] {
		t.Fatalf("unexpected fingerprints: %v", fps)
	}
}

func TestParseKeyCertsIdentityFingerprintMismatch(t *testing.T) {
	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	// Use a known authority fingerprint that does NOT match identityKey
	fp := "F533C81CEF0BC0267857C99B2F471ADF249FA232" // moria1
	expires := time.Now().Add(365 * 24 * time.Hour)

	certText := buildTestKeyCert(t, fp, expires, signingKey, identityKey)

	certs, err := ParseKeyCerts(certText)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatal("expected 0 certs - identity key fingerprint should not match claimed fingerprint")
	}
}

func TestParseKeyCertsMissingIdentityKey(t *testing.T) {
	// A cert with a valid signing key but NO dir-identity-key section.
	// This is the bypass scenario: without an identity key, the fingerprint
	// cross-check cannot be performed. Must be rejected.
	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	fp := "F533C81CEF0BC0267857C99B2F471ADF249FA232" // moria1

	sigDER := x509.MarshalPKCS1PublicKey(&signingKey.PublicKey)
	sigPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: sigDER})

	certText := fmt.Sprintf(`dir-key-certificate-version 3
fingerprint %s
dir-key-published 2025-01-01 00:00:00
dir-key-expires 2030-01-01 00:00:00
dir-signing-key
%sdir-key-certification
-----BEGIN SIGNATURE-----
fake
-----END SIGNATURE-----
`, fp, string(sigPEM))

	certs, err := ParseKeyCerts(certText)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatal("expected 0 certs - missing identity key should be rejected")
	}
}

func TestParseKeyCertsMissingExpiry(t *testing.T) {
	// A cert with no dir-key-expires line should be rejected.
	// Without expiry, the cert would never expire — treat as error.
	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(t, fp)

	header := "dir-key-certificate-version 3\nfingerprint " + fp + "\ndir-key-published 2025-01-01 00:00:00\n"
	certText := signTestKeyCert(t, header, signingKey, identityKey)

	certs, err := ParseKeyCerts(certText)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatal("expected 0 certs - missing dir-key-expires should be rejected")
	}
}

func TestParseKeyCertsUnparseableExpiry(t *testing.T) {
	// A cert with a malformed dir-key-expires should be rejected.
	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(t, fp)

	header := "dir-key-certificate-version 3\nfingerprint " + fp + "\ndir-key-published 2025-01-01 00:00:00\ndir-key-expires not-a-date\n"
	certText := signTestKeyCert(t, header, signingKey, identityKey)

	certs, err := ParseKeyCerts(certText)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatal("expected 0 certs - unparseable dir-key-expires should be rejected")
	}
}

func TestParseKeyCertsEmptyInput(t *testing.T) {
	certs, err := ParseKeyCerts("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected 0 certs, got %d", len(certs))
	}
}

func TestParseKeyCertsMalformedSkipped(t *testing.T) {
	// Malformed cert (no signing key, no identity key) should be skipped
	text := `dir-key-certificate-version 3
fingerprint F533C81CEF0BC0267857C99B2F471ADF249FA232
dir-key-expires 2030-01-01 00:00:00
`
	certs, err := ParseKeyCerts(text)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected 0 certs (malformed), got %d", len(certs))
	}
}

func TestParseKeyCertsMissingFingerprint(t *testing.T) {
	// Cert without fingerprint line should be skipped
	text := `dir-key-certificate-version 3
dir-key-expires 2030-01-01 00:00:00
dir-signing-key
-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEA...
-----END RSA PUBLIC KEY-----
`
	certs, err := ParseKeyCerts(text)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected 0 certs (missing fingerprint), got %d", len(certs))
	}
}

func TestParseKeyCertsBadSigningKeyPEM(t *testing.T) {
	// Cert with invalid PEM for signing key should be skipped
	fp := "F533C81CEF0BC0267857C99B2F471ADF249FA232"
	text := fmt.Sprintf(`dir-key-certificate-version 3
fingerprint %s
dir-key-expires 2030-01-01 00:00:00
dir-signing-key
-----BEGIN RSA PUBLIC KEY-----
not-valid-base64!!!
-----END RSA PUBLIC KEY-----
`, fp)
	certs, err := ParseKeyCerts(text)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected 0 certs (bad signing key PEM), got %d", len(certs))
	}
}

func TestParseKeyCertsBadIdentityKeyPEM(t *testing.T) {
	// Cert with corrupted identity key PEM (valid PEM structure but bad content)
	// should be rejected: identity key fingerprint won't match claimed fingerprint
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	fp := "F533C81CEF0BC0267857C99B2F471ADF249FA232"
	expires := time.Now().Add(365 * 24 * time.Hour)

	sigDER := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	sigPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: sigDER})

	badIDPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: []byte("garbage-der-content"),
	})

	text := fmt.Sprintf(`dir-key-certificate-version 3
fingerprint %s
dir-key-expires %s
dir-identity-key
%sdir-signing-key
%sdir-key-certification
-----BEGIN SIGNATURE-----
fake
-----END SIGNATURE-----
`, fp, expires.UTC().Format("2006-01-02 15:04:05"), string(badIDPEM), string(sigPEM))

	certs, err := ParseKeyCerts(text)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected 0 certs (identity fingerprint mismatch), got %d", len(certs))
	}
}

func TestParseKeyCertsInvalidSigningKeyDER(t *testing.T) {
	// Valid PEM but invalid DER content for signing key
	fp := "F533C81CEF0BC0267857C99B2F471ADF249FA232"
	badPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: []byte("not-valid-der-content"),
	})
	text := fmt.Sprintf(`dir-key-certificate-version 3
fingerprint %s
dir-key-expires 2030-01-01 00:00:00
dir-signing-key
%sdir-key-certification
-----BEGIN SIGNATURE-----
fake
-----END SIGNATURE-----
`, fp, string(badPEM))

	certs, err := ParseKeyCerts(text)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected 0 certs (invalid DER), got %d", len(certs))
	}
}

func TestSplitCertBlocksSingle(t *testing.T) {
	text := "dir-key-certificate-version 3\nfingerprint ABC\n"
	blocks := splitCertBlocks(text)
	if len(blocks) != 1 {
		t.Fatalf("expected 1 block, got %d", len(blocks))
	}
}

func TestSplitCertBlocksEmpty(t *testing.T) {
	blocks := splitCertBlocks("")
	if len(blocks) != 0 {
		t.Fatalf("expected 0 blocks, got %d", len(blocks))
	}
}

func TestSplitCertBlocksNoMarker(t *testing.T) {
	blocks := splitCertBlocks("some random text without markers")
	if len(blocks) != 0 {
		t.Fatalf("expected 0 blocks, got %d", len(blocks))
	}
}

func TestExtractPEMBlock(t *testing.T) {
	lines := []string{
		"-----BEGIN RSA PUBLIC KEY-----",
		"MIIB...",
		"-----END RSA PUBLIC KEY-----",
		"extra line",
	}
	result := extractPEMBlock(lines)
	if !strings.Contains(result, "-----BEGIN RSA PUBLIC KEY-----") {
		t.Fatal("missing BEGIN marker")
	}
	if !strings.Contains(result, "-----END RSA PUBLIC KEY-----") {
		t.Fatal("missing END marker")
	}
	if strings.Contains(result, "extra line") {
		t.Fatal("should not include lines after END marker")
	}
}

func TestExtractKeyCertFieldsCarriageReturn(t *testing.T) {
	// Test that \r in lines is handled
	block := "fingerprint ABCD\r\ndir-key-expires 2030-01-01 00:00:00\r\n"
	fields, err := extractKeyCertFields(block)
	if err != nil {
		t.Fatalf("extractKeyCertFields: %v", err)
	}
	if fields.fingerprint != "ABCD" {
		t.Fatalf("fingerprint = %q, want %q", fields.fingerprint, "ABCD")
	}
	if fields.expires.IsZero() {
		t.Fatal("expires should not be zero")
	}
}

func TestFetchKeyCertsNilCircuit(t *testing.T) {
	_, err := FetchKeyCerts(nil)
	if err == nil {
		t.Fatal("expected error for nil circuit")
	}
}

// TestParseKeyCertsForged covers certificates that pair a trusted authority's
// identity key, which is public, with a signing key the authority never
// certified. Accepting any of them lets an attacker forge a consensus.
func TestParseKeyCertsForged(t *testing.T) {
	newKey := func() *rsa.PrivateKey {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	identityKey, signingKey, attackerKey := newKey(), newKey(), newKey()
	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(t, fp)
	expires := time.Now().Add(365 * 24 * time.Hour)
	valid := buildTestKeyCert(t, fp, expires, signingKey, identityKey)
	signingPEM, attackerPEM := rsaPublicKeyPEM(&signingKey.PublicKey), rsaPublicKeyPEM(&attackerKey.PublicKey)
	idDER := x509.MarshalPKCS1PublicKey(&identityKey.PublicKey)
	crossCert := rsaSignaturePEM(t, "ID SIGNATURE", signingKey, idDER)
	attackerCrossCert := rsaSignaturePEM(t, "ID SIGNATURE", attackerKey, idDER)

	swapped := strings.Replace(valid, signingPEM, attackerPEM, 1)
	swapped = strings.Replace(swapped, crossCert, attackerCrossCert, 1)
	body := swapped[:strings.Index(swapped, "dir-key-certification\n")+len("dir-key-certification\n")]
	validBody := valid[:strings.Index(valid, "dir-key-certification\n")+len("dir-key-certification\n")]
	noCrossCert := strings.Replace(validBody, "dir-key-crosscert\n"+crossCert, "", 1)
	badCrossCert := strings.Replace(validBody, crossCert, attackerCrossCert, 1)

	tests := map[string]string{
		"signing key swapped":           swapped,
		"certified by the wrong key":    body + rsaSignaturePEM(t, "SIGNATURE", attackerKey, []byte(body)),
		"certification signature empty": body,
		"no certification":              strings.TrimSuffix(body, "dir-key-certification\n"),
		"expiry extended":               strings.Replace(valid, expires.UTC().Format("2006"), "2999", 1),
		"crosscert missing":             noCrossCert + rsaSignaturePEM(t, "SIGNATURE", identityKey, []byte(noCrossCert)),
		"crosscert by the wrong key":    badCrossCert + rsaSignaturePEM(t, "SIGNATURE", identityKey, []byte(badCrossCert)),
	}
	for name, text := range tests {
		t.Run(name, func(t *testing.T) {
			certs, err := ParseKeyCerts(text)
			if err != nil {
				t.Fatalf("ParseKeyCerts: %v", err)
			}
			if len(certs) != 0 {
				t.Fatal("forged certificate was accepted")
			}
		})
	}

	// Text after the signature is unauthenticated and must not override the
	// signing key inside it.
	certs, err := ParseKeyCerts(valid + "dir-signing-key\n" + attackerPEM)
	if err != nil {
		t.Fatalf("ParseKeyCerts: %v", err)
	}
	if len(certs) != 1 || !certs[0].SigningKey.Equal(&signingKey.PublicKey) {
		t.Fatalf("signing key taken from outside the signed text: %+v", certs)
	}
}

// TestParseKeyCertsRepeatedField checks certificates that are correctly signed but
// have a field twice.
func TestParseKeyCertsRepeatedField(t *testing.T) {
	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(t, fp)
	idDER := x509.MarshalPKCS1PublicKey(&identityKey.PublicKey)

	fingerprint := "fingerprint " + fp + "\n"
	expires := "dir-key-expires " + time.Now().Add(time.Hour).UTC().Format("2006-01-02 15:04:05") + "\n"
	header := "dir-key-certificate-version 3\n" + fingerprint + expires

	tests := []struct {
		name, extra string
		want        int
	}{
		{"nothing repeated", "", 1},
		{"unknown field repeated", "dir-new a\ndir-new b\n", 1},
		{"fingerprint", fingerprint, 0},
		{"dir-key-expires", expires, 0},
		{"dir-identity-key", "dir-identity-key\n" + rsaPublicKeyPEM(&identityKey.PublicKey), 0},
		{"dir-signing-key", "dir-signing-key\n" + rsaPublicKeyPEM(&signingKey.PublicKey), 0},
		{"dir-key-crosscert", "dir-key-crosscert\n" + rsaSignaturePEM(t, "ID SIGNATURE", signingKey, idDER), 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certs, err := ParseKeyCerts(signTestKeyCert(t, header+tc.extra, signingKey, identityKey))
			if err != nil {
				t.Fatalf("ParseKeyCerts: %v", err)
			}
			if len(certs) != tc.want {
				t.Fatalf("got %d certificates, want %d", len(certs), tc.want)
			}
		})
	}
}

// TestParseKeyCertsHostileSize checks that parsing takes work in proportion to the
// size of the text. The text comes from a directory that may be hostile, and nothing
// in it is verified yet. Memory allocated stands in for work, because it does not
// depend on how busy the machine is.
func TestParseKeyCertsHostileSize(t *testing.T) {
	const size = 256 * 1024
	const maxPerByte = 100
	fill := func(unit string, size int) string { return strings.Repeat(unit, size/len(unit)) }
	const start, end = "dir-key-certificate-version 3\n", "\ndir-key-certification\n"

	tests := map[string]string{
		"dir-identity-key repeated":  start + fill("dir-identity-key\n", size) + end,
		"dir-signing-key repeated":   start + fill("dir-signing-key\n", size) + end,
		"dir-key-crosscert repeated": start + fill("dir-key-crosscert\n", size) + end,
		"many certificates":          fill(start+fill("dir-signing-key\n", 8*1024)+end, size),
		"empty lines":                start + fill("\n", size) + end,
		"tiny certificates":          fill(start, size),
	}
	for name, text := range tests {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			certs, err := ParseKeyCerts(text)
			runtime.ReadMemStats(&after)
			if err != nil || len(certs) != 0 {
				t.Fatalf("got %d certificates, %v; want none", len(certs), err)
			}
			if perByte := (after.TotalAlloc - before.TotalAlloc) / uint64(len(text)); perByte > maxPerByte {
				t.Errorf("allocated %d bytes for each byte of text, want at most %d", perByte, maxPerByte)
			}
		})
	}
}

func TestParseKeyCertsTooLarge(t *testing.T) {
	signingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	identityKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(t, fp)
	header := "dir-key-certificate-version 3\nfingerprint " + fp + "\ndir-key-expires " +
		time.Now().Add(time.Hour).UTC().Format("2006-01-02 15:04:05") + "\n"

	for padding, want := range map[int]int{maxKeyCertBytes / 2: 1, maxKeyCertBytes: 0} {
		padded := header + "dir-new " + strings.Repeat("a", padding) + "\n"
		certs, err := ParseKeyCerts(signTestKeyCert(t, padded, signingKey, identityKey))
		if err != nil {
			t.Fatalf("ParseKeyCerts: %v", err)
		}
		if len(certs) != want {
			t.Errorf("with %d bytes of padding: got %d certificates, want %d", padding, len(certs), want)
		}
	}
}

// TestParseOneKeyCertRealAuthority checks a certificate published by a real
// directory authority, at a fixed time so that the test does not expire.
func TestParseOneKeyCertRealAuthority(t *testing.T) {
	text, err := os.ReadFile("testdata/keycert.txt")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := parseOneKeyCert(string(text), time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("real certificate rejected: %v", err)
	}
	if cert.Text != string(text) {
		t.Fatal("certificate text was not kept verbatim")
	}
}
