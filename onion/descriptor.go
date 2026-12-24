package onion

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
)

// FetchDescriptorViaCircuit fetches a v3 hidden service descriptor using
// BEGIN_DIR over an existing circuit. The circuit's last hop must be the
// HSDir relay.
//
// The circuit's read loop must be started before calling this function.
func FetchDescriptorViaCircuit(circ *circuit.Circuit, blindedKey [32]byte) (string, error) {
	keyB64 := base64.RawStdEncoding.EncodeToString(blindedKey[:])
	body, err := directory.FetchViaBeginDir(circ, "/tor/hs/3/"+keyB64, 256*1024)
	if err != nil {
		return "", fmt.Errorf("fetch descriptor: %w", err)
	}
	return string(body), nil
}

const (
	// descriptorSigPrefix precedes the signed text of a v3 HS descriptor.
	descriptorSigPrefix = "Tor onion service descriptor sig v3"
	// certTypeDescriptorSigning is the cert-spec type of descriptor-signing-key-cert.
	certTypeDescriptorSigning = 0x08
)

// DescriptorOuter holds the outer layer of a v3 HS descriptor.
type DescriptorOuter struct {
	LifetimeSeconds int
	SigningKeyCert  []byte // The signing key certificate
	RevisionCounter uint64
	Superencrypted  []byte // The superencrypted blob
	Signature       []byte
}

// ParseDescriptorOuter authenticates and parses the outer plaintext layer of an
// HS descriptor. blindedKey is the service's blinded public key for the current
// time period. It must have certified the descriptor's signing key, and that key
// must have signed the descriptor: the encryption keys derive from the public
// .onion address alone, so nothing else shows that the service made it.
func ParseDescriptorOuter(text string, blindedKey [32]byte, now time.Time) (*DescriptorOuter, error) {
	signed, sig, err := splitDescriptorSignature(text)
	if err != nil {
		return nil, err
	}
	cert, err := extractDescriptorSigningCert(signed)
	if err != nil {
		return nil, err
	}
	signingKey, err := verifyDescriptorSigningCert(cert, blindedKey, now)
	if err != nil {
		return nil, fmt.Errorf("descriptor-signing-key-cert: %w", err)
	}
	if !ed25519.Verify(signingKey, []byte(descriptorSigPrefix+signed), sig) {
		return nil, fmt.Errorf("descriptor signature verification failed")
	}

	if !strings.HasPrefix(signed, "hs-descriptor 3\n") {
		return nil, fmt.Errorf("not a version 3 descriptor")
	}
	if err := checkDescriptorFields(signed); err != nil {
		return nil, err
	}
	d, err := parseSignedDescriptor(signed)
	if err != nil {
		return nil, err
	}
	d.SigningKeyCert, d.Signature = cert, sig
	return d, nil
}

// splitDescriptorSignature splits a descriptor into the text its signature
// covers and the signature, which must be the last line.
func splitDescriptorSignature(text string) (string, []byte, error) {
	idx := strings.Index(text, "\nsignature ")
	if idx < 0 {
		return "", nil, fmt.Errorf("descriptor has no signature")
	}
	signed := text[:idx+1]
	line, rest, _ := strings.Cut(text[idx+1:], "\n")
	if rest != "" {
		return "", nil, fmt.Errorf("data after descriptor signature")
	}
	sig, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(line, "signature "))
	if err != nil {
		return "", nil, fmt.Errorf("decode descriptor signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return "", nil, fmt.Errorf("descriptor signature has invalid length: %d", len(sig))
	}
	return signed, sig, nil
}

// checkDescriptorFields checks that the outer layer has each of its fields exactly once,
// as C Tor does.
func checkDescriptorFields(text string) error {
	for _, field := range []string{"descriptor-lifetime", "descriptor-signing-key-cert", "revision-counter", "superencrypted"} {
		n := 0
		for line := range strings.Lines(text) {
			if keyword, _, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " "); keyword == field {
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("%s appears %d times, not once", field, n)
		}
	}
	return nil
}

// parseSignedDescriptor parses the fields of an HS descriptor whose signature
// has been verified.
func parseSignedDescriptor(text string) (*DescriptorOuter, error) {
	d := &DescriptorOuter{}
	lines := strings.Split(text, "\n")

	var inSuperencrypted bool
	var superencryptedLines []string

	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "descriptor-lifetime "):
			var minutes uint16
			n, err := fmt.Sscanf(line, "descriptor-lifetime %d", &minutes)
			if err != nil || n != 1 {
				return nil, fmt.Errorf("parse descriptor-lifetime: %w", err)
			}
			d.LifetimeSeconds = int(minutes) * 60

		case strings.HasPrefix(line, "revision-counter "):
			n, err := fmt.Sscanf(line, "revision-counter %d", &d.RevisionCounter)
			if err != nil || n != 1 {
				return nil, fmt.Errorf("parse revision-counter: %w", err)
			}

		case line == "-----BEGIN MESSAGE-----":
			inSuperencrypted = true

		case strings.Contains(line, "-----END MESSAGE-----"):
			if d.Superencrypted != nil {
				return nil, fmt.Errorf("more than one superencrypted layer")
			}
			if inSuperencrypted {
				before := strings.TrimSpace(strings.TrimSuffix(line, "-----END MESSAGE-----"))
				superencryptedLines = append(superencryptedLines, before)
			}
			inSuperencrypted = false
			blob := strings.Join(superencryptedLines, "")
			decoded, err := base64.StdEncoding.DecodeString(blob)
			if err != nil {
				return nil, fmt.Errorf("decode superencrypted blob: %w", err)
			}
			d.Superencrypted = decoded

		case inSuperencrypted:
			superencryptedLines = append(superencryptedLines, strings.TrimSpace(line))
		}
	}

	if d.Superencrypted == nil {
		return nil, fmt.Errorf("no superencrypted layer found")
	}

	return d, nil
}

// extractDescriptorSigningCert returns the decoded descriptor-signing-key-cert.
func extractDescriptorSigningCert(text string) ([]byte, error) {
	_, rest, _ := strings.Cut(text, "\ndescriptor-signing-key-cert\n")
	if !strings.HasPrefix(rest, "-----BEGIN ED25519 CERT-----\n") {
		return nil, fmt.Errorf("no descriptor-signing-key-cert found")
	}
	block, _ := pem.Decode([]byte(rest))
	if block == nil || block.Type != "ED25519 CERT" {
		return nil, fmt.Errorf("malformed descriptor-signing-key-cert")
	}
	return block.Bytes, nil
}

// verifyDescriptorSigningCert checks the certificate (cert-spec) with which the
// blinded key vouches for the descriptor signing key, and returns that key.
func verifyDescriptorSigningCert(cert []byte, blindedKey [32]byte, now time.Time) (ed25519.PublicKey, error) {
	// VERSION(1) | CERT_TYPE(1) | EXPIRATION_DATE(4, hours) | CERT_KEY_TYPE(1) |
	// CERTIFIED_KEY(32) | N_EXTENSIONS(1) | extensions | SIGNATURE(64)
	if len(cert) < 40+ed25519.SignatureSize {
		return nil, fmt.Errorf("too short: %d bytes", len(cert))
	}
	if cert[0] != 1 || cert[1] != certTypeDescriptorSigning || cert[6] != 1 {
		return nil, fmt.Errorf("unexpected version %d, type %d or key type %d", cert[0], cert[1], cert[6])
	}
	expires := time.Unix(int64(binary.BigEndian.Uint32(cert[2:6]))*3600, 0)
	if now.After(expires) {
		return nil, fmt.Errorf("expired at %v", expires)
	}
	signed, sig := cert[:len(cert)-ed25519.SignatureSize], cert[len(cert)-ed25519.SignatureSize:]
	if err := checkDescriptorCertSigner(signed[39], signed[40:], blindedKey); err != nil {
		return nil, err
	}
	if !ed25519.Verify(blindedKey[:], signed, sig) {
		return nil, fmt.Errorf("not signed by the blinded key")
	}
	return ed25519.PublicKey(cert[7:39]), nil
}

// checkDescriptorCertSigner checks that the certificate's n extensions name
// blindedKey as the signing key and that none has to be understood but is not.
func checkDescriptorCertSigner(n byte, ext []byte, blindedKey [32]byte) error {
	named := false
	for ; n > 0; n-- {
		// ExtLen(2) | ExtType(1) | ExtFlags(1) | ExtData(ExtLen)
		if len(ext) < 4 || len(ext)-4 < int(binary.BigEndian.Uint16(ext)) {
			return fmt.Errorf("truncated extension")
		}
		extType, flags := ext[2], ext[3]
		end := 4 + int(binary.BigEndian.Uint16(ext))
		data := ext[4:end]
		ext = ext[end:]

		switch {
		case extType == 0x04: // signed-with-ed25519-key
			if !bytes.Equal(data, blindedKey[:]) {
				return fmt.Errorf("signing key is not the blinded key")
			}
			named = true
		case flags&0x01 != 0: // AFFECTS_VALIDATION
			return fmt.Errorf("unrecognized critical extension type 0x%02x", extType)
		}
	}
	if !named {
		return fmt.Errorf("no signing key extension")
	}
	if len(ext) != 0 {
		return fmt.Errorf("data after last extension")
	}
	return nil
}
