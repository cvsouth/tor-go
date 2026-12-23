package directory

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

// maxKeyCertBytes is the most text one certificate may take up. A real one is
// about 2 KB, or 3 KB with the longest keys in use.
const maxKeyCertBytes = 16 * 1024

// KeyCert represents a parsed directory authority key certificate.
type KeyCert struct {
	IdentityFingerprint string         // SHA-1 of identity key DER, uppercase hex
	SigningKeyDigest    string         // SHA-1 of signing key DER, uppercase hex
	SigningKey          *rsa.PublicKey // The medium-term signing key
	Expires             time.Time      // dir-key-expires
	Text                string         // The certificate as published, so its signatures can be checked again
}

// FetchKeyCerts fetches authority key certificates via a BEGIN_DIR circuit.
func FetchKeyCerts(circ *circuit.Circuit) ([]KeyCert, error) {
	body, err := FetchViaBeginDir(circ, "/tor/keys/all", 5*1024*1024)
	if err != nil {
		return nil, fmt.Errorf("fetch key certs: %w", err)
	}
	certs, err := ParseKeyCerts(string(body))
	if err != nil {
		return nil, fmt.Errorf("parse key certs: %w", err)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no valid key certs returned")
	}
	return certs, nil
}

// ParseKeyCerts parses concatenated authority key certificate text.
// Only returns certificates for known authorities that have not expired and
// whose signatures verify.
func ParseKeyCerts(text string) ([]KeyCert, error) {
	var certs []KeyCert
	now := time.Now()

	// Split into individual certificates by "dir-key-certificate-version"
	blocks := splitCertBlocks(text)

	for _, block := range blocks {
		kc, err := parseOneKeyCert(block, now)
		if err != nil {
			continue // Skip unparseable certs
		}
		certs = append(certs, *kc)
	}
	return certs, nil
}

// splitCertBlocks splits concatenated certificate text into individual cert blocks.
func splitCertBlocks(text string) []string {
	const marker = "dir-key-certificate-version"
	var blocks []string
	remaining := text
	for {
		idx := strings.Index(remaining, marker)
		if idx < 0 {
			break
		}
		remaining = remaining[idx:]
		// Find the next cert boundary
		next := strings.Index(remaining[1:], marker)
		if next < 0 {
			blocks = append(blocks, remaining)
			break
		}
		blocks = append(blocks, remaining[:next+1])
		remaining = remaining[next+1:]
	}
	return blocks
}

func parseOneKeyCert(block string, now time.Time) (*KeyCert, error) {
	if len(block) > maxKeyCertBytes {
		return nil, fmt.Errorf("certificate too large: %d bytes, maximum %d", len(block), maxKeyCertBytes)
	}
	signed, certification, err := splitSignedKeyCert(block)
	if err != nil {
		return nil, err
	}
	// Read fields from the signed text only: anything after it is unauthenticated.
	fields, err := extractKeyCertFields(signed)
	if err != nil {
		return nil, err
	}

	if fields.fingerprint == "" {
		return nil, fmt.Errorf("missing fingerprint")
	}
	if !dirAuthorityFingerprints[fields.fingerprint] {
		return nil, fmt.Errorf("unknown authority: %s", fields.fingerprint)
	}

	identityKey, err := parseIdentityKey(fields.identityKeyPEM, fields.fingerprint)
	if err != nil {
		return nil, err
	}

	if fields.expires.IsZero() {
		return nil, fmt.Errorf("missing or unparseable dir-key-expires for %s", fields.fingerprint)
	}
	if now.After(fields.expires) {
		return nil, fmt.Errorf("expired cert for %s", fields.fingerprint)
	}

	cert, err := parseSigningKey(fields)
	if err != nil {
		return nil, err
	}
	if err := verifyKeyCertSignatures(signed, certification, fields, identityKey, cert.SigningKey); err != nil {
		return nil, err
	}
	cert.Text = signed + certification
	return cert, nil
}

// splitSignedKeyCert splits a certificate into the text covered by its
// certification signature (from the start of the certificate through the
// newline after "dir-key-certification") and the signature object after it.
func splitSignedKeyCert(block string) (signed, certification string, err error) {
	const marker = "\ndir-key-certification\n"
	idx := strings.Index(block, marker)
	if idx < 0 {
		return "", "", fmt.Errorf("missing dir-key-certification")
	}
	end := idx + len(marker)
	return block[:end], extractPEMBlock(strings.Split(block[end:], "\n")), nil
}

// verifyKeyCertSignatures checks both signatures that tie an authority's
// signing key to its identity key: the identity key's signature over the
// certificate, and the signing key's signature over the identity key digest.
// Without the first, anyone could pair a real authority's public identity key
// with a signing key of their own and forge a consensus.
func verifyKeyCertSignatures(signed, certification string, f keyCertFields, identityKey, signingKey *rsa.PublicKey) error {
	certDigest := sha1.Sum([]byte(signed))
	if err := verifyRawRSASignature(identityKey, certDigest[:], certification); err != nil {
		return fmt.Errorf("dir-key-certification for %s: %w", f.fingerprint, err)
	}
	identityDigest := sha1.Sum(x509.MarshalPKCS1PublicKey(identityKey))
	if err := verifyRawRSASignature(signingKey, identityDigest[:], f.crossCertPEM); err != nil {
		return fmt.Errorf("dir-key-crosscert for %s: %w", f.fingerprint, err)
	}
	return nil
}

// verifyRawRSASignature verifies a PEM-encoded Tor RSA signature. Tor pads the
// digest directly, without an ASN.1 DigestInfo prefix, hence crypto.Hash(0).
func verifyRawRSASignature(key *rsa.PublicKey, digest []byte, sigPEM string) error {
	block, _ := pem.Decode([]byte(sigPEM))
	if block == nil || (block.Type != "SIGNATURE" && block.Type != "ID SIGNATURE") {
		return fmt.Errorf("missing or malformed signature")
	}
	return rsa.VerifyPKCS1v15(key, crypto.Hash(0), digest, block.Bytes)
}

type keyCertFields struct {
	fingerprint    string
	expires        time.Time
	signingKeyPEM  string
	identityKeyPEM string
	crossCertPEM   string
}

// extractKeyCertFields reads the fields of a certificate. dir-spec allows each of
// them only once, so a repeat is an error. That also keeps the work linear: each
// key or signature is searched for once, not once for every repeat.
func extractKeyCertFields(block string) (keyCertFields, error) {
	var f keyCertFields
	seen := make(map[string]bool)
	lines := strings.Split(block, "\n")
	for i, line := range lines {
		keyword, arg, _ := strings.Cut(strings.TrimRight(line, "\r"), " ")
		if seen[keyword] {
			return f, fmt.Errorf("%s: appears more than once", keyword)
		}
		switch keyword {
		case "fingerprint":
			f.fingerprint = strings.ToUpper(strings.TrimSpace(arg))
		case "dir-key-expires":
			t, err := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(arg))
			if err == nil {
				f.expires = t
			}
		case "dir-identity-key":
			f.identityKeyPEM = extractPEMBlock(lines[i+1:])
		case "dir-signing-key":
			f.signingKeyPEM = extractPEMBlock(lines[i+1:])
		case "dir-key-crosscert":
			f.crossCertPEM = extractPEMBlock(lines[i+1:])
		default:
			continue
		}
		seen[keyword] = true
	}
	return f, nil
}

// parseIdentityKey decodes an authority's identity key and checks that it is
// the key the fingerprint names.
func parseIdentityKey(identityKeyPEM, fingerprint string) (*rsa.PublicKey, error) {
	if identityKeyPEM == "" {
		return nil, fmt.Errorf("missing identity key for %s", fingerprint)
	}
	idBlock, _ := pem.Decode([]byte(identityKeyPEM))
	if idBlock == nil {
		return nil, fmt.Errorf("failed to decode identity key PEM for %s", fingerprint)
	}
	idDigest := sha1.Sum(idBlock.Bytes)
	computedFP := strings.ToUpper(hex.EncodeToString(idDigest[:]))
	if computedFP != fingerprint {
		return nil, fmt.Errorf("identity key fingerprint mismatch for %s: computed %s", fingerprint, computedFP)
	}
	key, err := x509.ParsePKCS1PublicKey(idBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse identity key for %s: %w", fingerprint, err)
	}
	return key, nil
}

func parseSigningKey(f keyCertFields) (*KeyCert, error) {
	if f.signingKeyPEM == "" {
		return nil, fmt.Errorf("missing signing key for %s", f.fingerprint)
	}
	pemBlock, _ := pem.Decode([]byte(f.signingKeyPEM))
	if pemBlock == nil {
		return nil, fmt.Errorf("failed to decode PEM for %s", f.fingerprint)
	}
	pubKey, err := x509.ParsePKCS1PublicKey(pemBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse signing key for %s: %w", f.fingerprint, err)
	}
	digest := sha1.Sum(pemBlock.Bytes)
	return &KeyCert{
		IdentityFingerprint: f.fingerprint,
		SigningKeyDigest:    strings.ToUpper(hex.EncodeToString(digest[:])),
		SigningKey:          pubKey,
		Expires:             f.expires,
	}, nil
}

// extractPEMBlock extracts a PEM block from lines starting at the given position.
func extractPEMBlock(lines []string) string {
	var sb strings.Builder
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		sb.WriteString(line)
		sb.WriteString("\n")
		if strings.HasPrefix(line, "-----END ") {
			break
		}
	}
	return sb.String()
}
