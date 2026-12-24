// Package descriptor parses the server descriptors of relays.
package descriptor

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// RelayInfo contains the parsed relay descriptor fields needed for ntor handshake.
type RelayInfo struct {
	NodeID         [20]byte       // SHA-1 of relay's RSA identity key
	NtorOnionKey   [32]byte       // Curve25519 public key
	Address        string         // IP address
	ORPort         uint16         // OR port
	IPv6           netip.AddrPort // Further address and OR port; zero if none is known
	Fingerprint    string         // Hex fingerprint string (uppercase, no spaces)
	SigningKey     *rsa.PublicKey // RSA public key from the signing-key PEM block
	SignatureBytes []byte         // Raw bytes from the router-signature PEM block
	Ed25519ID      [32]byte       // Ed25519 identity key; zero if unknown
}

// ParseDescriptor parses a relay server descriptor text, verifies the RSA
// signature and fingerprint cross-check, and extracts RelayInfo. Fields are
// read only from the bytes the signature covers; other text is ignored. Errors do not say
// which relay it is, because the address of a bridge is secret.
func ParseDescriptor(text string) (*RelayInfo, error) {
	signedContent, rest, err := extractSignedContent(text)
	if err != nil {
		return nil, err
	}
	info, signingKey, derBytes, err := parseDescriptorFields(signedContent)
	if err != nil {
		return nil, err
	}
	sigBytes, err := parseSignaturePEM(rest)
	if err != nil {
		return nil, err
	}

	// Verify fingerprint: SHA-1 of signing key DER must match the fingerprint field
	if err := verifyDescriptorFingerprint(derBytes, info.Fingerprint); err != nil {
		return nil, err
	}

	if err := verifyDescriptorSignature(signedContent, signingKey, sigBytes); err != nil {
		return nil, err
	}

	info.SigningKey = signingKey
	info.SignatureBytes = sigBytes

	return info, nil
}

// maxPEMBytes is the upper bound on the size of a PEM block (8 KB).
const maxPEMBytes = 8 * 1024

// descriptorParseState holds state accumulated during line-by-line descriptor parsing.
type descriptorParseState struct {
	info           *RelayInfo
	inSigningKey   bool // accumulating the signing-key PEM block
	signingKeyPEM  strings.Builder
	hasRouter      bool
	hasFingerprint bool
	hasNtorKey     bool
	hasSigningKey  bool
}

// parseDescriptorFields parses all fields of the signed content using line-by-line
// iteration, including the multi-line PEM block for signing-key.
// Returns the parsed RelayInfo, the RSA signing key, and its DER bytes.
func parseDescriptorFields(signedContent string) (*RelayInfo, *rsa.PublicKey, []byte, error) {
	s := &descriptorParseState{info: &RelayInfo{}}

	for _, line := range strings.Split(signedContent, "\n") {
		if err := s.parseLine(line); err != nil {
			return nil, nil, nil, err
		}
	}

	if err := s.validateRequired(); err != nil {
		return nil, nil, nil, err
	}

	signingKey, derBytes, err := parseSigningKeyPEM(s.signingKeyPEM.String())
	if err != nil {
		return nil, nil, nil, err
	}

	return s.info, signingKey, derBytes, nil
}

// parseLine handles a single line of descriptor text, including PEM accumulation.
// dir-spec allows each of these items at most once, so a repeat is an error.
func (s *descriptorParseState) parseLine(line string) error {
	if s.inSigningKey {
		return s.accumulateSigningKey(line)
	}
	trimmed := strings.TrimSpace(line)
	switch {
	case strings.HasPrefix(trimmed, "router "):
		if s.hasRouter {
			return errRepeated("router")
		}
		if err := parseRouterLine(s.info, trimmed); err != nil {
			return err
		}
		s.hasRouter = true
	case strings.HasPrefix(trimmed, "fingerprint "):
		if s.hasFingerprint {
			return errRepeated("fingerprint")
		}
		if err := parseFingerprintLine(s.info, trimmed); err != nil {
			return err
		}
		s.hasFingerprint = true
	case strings.HasPrefix(trimmed, "ntor-onion-key "):
		if s.hasNtorKey {
			return errRepeated("ntor-onion-key")
		}
		if err := parseNtorKeyLine(s.info, trimmed); err != nil {
			return err
		}
		s.hasNtorKey = true
	case trimmed == "signing-key":
		if s.hasSigningKey {
			return errRepeated("signing-key")
		}
		s.inSigningKey = true
	}
	return nil
}

func errRepeated(keyword string) error {
	return fmt.Errorf("%s: appears more than once", keyword)
}

// accumulateSigningKey appends a line to the signing-key PEM block and checks for its end marker.
func (s *descriptorParseState) accumulateSigningKey(line string) error {
	s.signingKeyPEM.WriteString(line)
	s.signingKeyPEM.WriteString("\n")
	if s.signingKeyPEM.Len() > maxPEMBytes {
		return fmt.Errorf("signing-key: PEM block exceeds %d bytes", maxPEMBytes)
	}
	if strings.TrimRight(line, "\r") == "-----END RSA PUBLIC KEY-----" {
		s.inSigningKey = false
		s.hasSigningKey = true
	}
	return nil
}

// validateRequired checks that all required fields were found during parsing.
func (s *descriptorParseState) validateRequired() error {
	switch {
	case !s.hasRouter:
		return fmt.Errorf("missing router line")
	case !s.hasFingerprint:
		return fmt.Errorf("missing fingerprint line")
	case !s.hasNtorKey:
		return fmt.Errorf("missing ntor-onion-key line")
	case !s.hasSigningKey:
		return fmt.Errorf("signing-key: PEM block not found or incomplete")
	}
	return nil
}

// parseSigningKeyPEM decodes a signing-key PEM block and returns the RSA public key and DER bytes.
func parseSigningKeyPEM(pemText string) (*rsa.PublicKey, []byte, error) {
	pemBlock, _ := pem.Decode([]byte(pemText))
	if pemBlock == nil {
		return nil, nil, fmt.Errorf("signing-key: failed to decode PEM block")
	}
	signingKey, err := x509.ParsePKCS1PublicKey(pemBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("signing-key: %w", err)
	}
	return signingKey, pemBlock.Bytes, nil
}

// parseSignaturePEM extracts and base64-decodes the signature bytes from the first
// SIGNATURE PEM block in text, which is what follows the signed content.
func parseSignaturePEM(text string) ([]byte, error) {
	_, body, hasBegin := strings.Cut(text, "-----BEGIN SIGNATURE-----")
	b64, _, hasEnd := strings.Cut(body, "-----END SIGNATURE-----")
	if !hasBegin || !hasEnd {
		return nil, fmt.Errorf("router-signature: PEM block not found or incomplete")
	}
	if len(b64) > maxPEMBytes {
		return nil, fmt.Errorf("router-signature: PEM block exceeds %d bytes", maxPEMBytes)
	}
	b64 = strings.NewReplacer("\n", "", "\r", "", " ", "").Replace(b64)
	sigBytes, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("router-signature: %w", err)
	}
	return sigBytes, nil
}

func parseRouterLine(info *RelayInfo, line string) error {
	parts := strings.Fields(line)
	if len(parts) < 4 {
		return errors.New("malformed router line")
	}
	info.Address = parts[2]
	port, err := strconv.ParseUint(parts[3], 10, 16)
	if err != nil {
		return errors.New("router line: malformed OR port")
	}
	info.ORPort = uint16(port)
	return nil
}

func parseFingerprintLine(info *RelayInfo, line string) error {
	fpHex := strings.ReplaceAll(line[len("fingerprint "):], " ", "")
	fpBytes, err := hex.DecodeString(fpHex)
	if err != nil {
		return fmt.Errorf("decode fingerprint: %w", err)
	}
	if len(fpBytes) != 20 {
		return fmt.Errorf("fingerprint wrong length: %d", len(fpBytes))
	}
	copy(info.NodeID[:], fpBytes)
	info.Fingerprint = strings.ToUpper(fpHex)
	return nil
}

func parseNtorKeyLine(info *RelayInfo, line string) error {
	b64 := strings.TrimSpace(line[len("ntor-onion-key "):])
	keyBytes, err := base64.RawStdEncoding.DecodeString(b64)
	if err != nil {
		keyBytes, err = base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return fmt.Errorf("decode ntor-onion-key: %w", err)
		}
	}
	if len(keyBytes) != 32 {
		return fmt.Errorf("ntor-onion-key wrong length: %d", len(keyBytes))
	}
	copy(info.NtorOnionKey[:], keyBytes)
	return nil
}

func verifyDescriptorFingerprint(derBytes []byte, fingerprint string) error {
	fpHash := sha1.Sum(derBytes)
	computedFP := strings.ToUpper(hex.EncodeToString(fpHash[:]))
	if computedFP != fingerprint {
		return errors.New("fingerprint mismatch: it is not that of the signing-key")
	}
	return nil
}

func verifyDescriptorSignature(signedContent string, signingKey *rsa.PublicKey, sigBytes []byte) error {
	digest := sha1.Sum([]byte(signedContent))
	// crypto.Hash(0) is required because Tor uses raw PKCS#1 v1.5 signatures:
	// the SHA-1 digest is padded directly without an ASN.1 DigestInfo prefix,
	// so we cannot pass crypto.SHA1 (which would prepend the prefix).
	if err := rsa.VerifyPKCS1v15(signingKey, crypto.Hash(0), digest[:], sigBytes); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}
	return nil
}

// extractSignedContent returns the signed portion of a relay descriptor, from
// "router " through "router-signature\n" (inclusive), and the text after it.
// Both markers must appear at the start of a line. This is the only definition
// of what the signature covers: fields must not be read from anywhere else.
func extractSignedContent(text string) (signedContent, rest string, err error) {
	// Normalize CRLF to LF so marker searches work regardless of line-ending style.
	text = strings.ReplaceAll(text, "\r\n", "\n")

	startIdx := strings.Index(text, "router ")
	if startIdx < 0 {
		return "", "", fmt.Errorf("signed content: 'router ' not found")
	}
	// "router " must be at start of text or start of a line
	if startIdx != 0 && text[startIdx-1] != '\n' {
		return "", "", fmt.Errorf("signed content: 'router ' not found at start of line")
	}
	// Look for the end only after the start: an earlier one is not part of this descriptor.
	text = text[startIdx:]
	marker := "router-signature\n"
	endIdx := strings.Index(text, marker)
	if endIdx < 0 {
		return "", "", fmt.Errorf("signed content: 'router-signature' not found")
	}
	// "router-signature" must be at start of a line (endIdx > 0, as text starts with "router ")
	if text[endIdx-1] != '\n' {
		return "", "", fmt.Errorf("signed content: 'router-signature' not found at start of line")
	}
	endIdx += len(marker)
	return text[:endIdx], text[endIdx:], nil
}
