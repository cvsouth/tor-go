package link

import (
	"crypto/hmac"
	"encoding/binary"
	"fmt"
	"log/slog"

	"github.com/cvsouth/tor-go/internal/torcert"
)

// Ed25519 Tor certificate types
const (
	certTypeIdentitySigning = 4
	certTypeSigningTLS      = 5
)

// parseCertsCell returns the CertType 4 and CertType 5 certificates in a CERTS
// cell payload, or nil for one that is not there.
func parseCertsCell(payload []byte, logger *slog.Logger) (cert4, cert5 *torcert.Cert, err error) {
	if len(payload) < 1 {
		return nil, nil, fmt.Errorf("empty CERTS payload")
	}
	nCerts := payload[0]
	logger.Debug("certs cell", "n_certs", nCerts)

	pos := 1
	var seen [256]bool

	for i := uint8(0); i < nCerts; i++ {
		if pos+3 > len(payload) {
			return nil, nil, fmt.Errorf("certs cell truncated at cert %d", i)
		}
		certType := payload[pos]
		certLen := int(binary.BigEndian.Uint16(payload[pos+1:]))
		pos += 3
		if pos+certLen > len(payload) {
			return nil, nil, fmt.Errorf("cert %d data overflows (type=%d, len=%d)", i, certType, certLen)
		}
		certData := payload[pos : pos+certLen]
		pos += certLen

		logger.Debug("cert entry", "index", i, "type", certType, "len", certLen)

		// A CERTS cell must not have more than one certificate of any type.
		if seen[certType] {
			return nil, nil, fmt.Errorf("duplicate cert type %d", certType)
		}
		seen[certType] = true

		if certType != certTypeIdentitySigning && certType != certTypeSigningTLS {
			// Skip RSA certs and others
			logger.Debug("skipping cert", "type", certType)
			continue
		}

		tc, err := torcert.Parse(certData)
		if err != nil {
			return nil, nil, fmt.Errorf("parse cert type %d: %w", certType, err)
		}
		if tc.CertType != certType {
			return nil, nil, fmt.Errorf("cert in CertType %d entry has CERT_TYPE 0x%02x", certType, tc.CertType)
		}
		if certType == certTypeIdentitySigning {
			cert4 = tc
		} else {
			cert5 = tc
		}
	}

	return cert4, cert5, nil
}

// validateCerts parses a CERTS cell payload and validates the Ed25519 certificate chain.
// Returns the relay's Ed25519 identity key.
func validateCerts(payload []byte, peerCertHash []byte, logger *slog.Logger) ([]byte, error) {
	cert4, cert5, err := parseCertsCell(payload, logger)
	if err != nil {
		return nil, err
	}
	if cert4 == nil {
		return nil, fmt.Errorf("missing CertType 4 (IDENTITY_V_SIGNING)")
	}
	if cert5 == nil {
		return nil, fmt.Errorf("missing CertType 5 (SIGNING_V_TLS_CERT)")
	}

	// Validate CertType 4: identity key signs signing key
	// The extension 0x04 contains the identity key; certified key is the signing key
	if err := cert4.Verify(nil); err != nil {
		return nil, fmt.Errorf("cert type 4 verification: %w", err)
	}
	identityKey := cert4.SigningKey // The key that signed cert4 IS the identity key
	signingKey := cert4.CertifiedKey

	logger.Debug("cert4 valid", "identity_key", fmt.Sprintf("%x", identityKey[:8]),
		"signing_key", fmt.Sprintf("%x", signingKey[:8]))

	// Validate CertType 5: signing key certifies TLS cert hash
	// cert5 may not have extension 0x04, so provide signing key explicitly
	if err := cert5.Verify(signingKey[:]); err != nil {
		return nil, fmt.Errorf("cert type 5 verification: %w", err)
	}

	// cert5's certified key should be SHA-256 of TLS cert. Tor before
	// 0.4.5.1-alpha labelled it 0x01, which cert-spec says to allow.
	if cert5.KeyType != 0x03 && cert5.KeyType != 0x01 {
		return nil, fmt.Errorf("cert type 5 key type should be 0x03 (SHA256-of-X509), got 0x%02x", cert5.KeyType)
	}
	if !hmac.Equal(cert5.CertifiedKey[:], peerCertHash[:32]) {
		return nil, fmt.Errorf("cert type 5 certified key does not match TLS certificate hash")
	}

	logger.Debug("cert5 valid: TLS cert hash matches")

	return identityKey[:], nil
}
