package torcert

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"slices"
	"testing"
	"time"
)

// buildCert creates a valid Ed25519 Tor certificate for testing.
func buildCert(certType uint8, keyType uint8, certifiedKey [32]byte, signingPrivKey ed25519.PrivateKey) []byte {
	// Header: version(1) + cert_type(1) + expiration(4) + key_type(1) + certified_key(32) = 39
	// Extensions: n_ext(1) + ext(2+1+1+32 = 36) = 37
	// Signature: 64
	// Total: 39 + 37 + 64 = 140
	buf := make([]byte, 0, 140)
	buf = append(buf, 0x01)     // version
	buf = append(buf, certType) // cert type
	// Expiration: 1 year from now in hours
	expHours := uint32(time.Now().Add(365*24*time.Hour).Unix() / 3600)
	var expBuf [4]byte
	binary.BigEndian.PutUint32(expBuf[:], expHours)
	buf = append(buf, expBuf[:]...)
	buf = append(buf, keyType) // key type
	buf = append(buf, certifiedKey[:]...)

	// Extensions: 1 extension (signed-with-ed25519-key, type 0x04)
	buf = append(buf, 0x01) // n_extensions = 1
	// ExtLen = 32 (ed25519 key), ExtType = 0x04, ExtFlags = 0x00
	var extLenBuf [2]byte
	binary.BigEndian.PutUint16(extLenBuf[:], 32)
	buf = append(buf, extLenBuf[:]...)
	buf = append(buf, 0x04) // ExtType
	buf = append(buf, 0x00) // ExtFlags
	signingPubKey := signingPrivKey.Public().(ed25519.PublicKey)
	buf = append(buf, signingPubKey...)

	// Sign everything so far
	sig := ed25519.Sign(signingPrivKey, buf)
	buf = append(buf, sig...)
	return buf
}

func TestParseValid(t *testing.T) {
	_, privKey, _ := ed25519.GenerateKey(rand.Reader)
	var certifiedKey [32]byte
	copy(certifiedKey[:], "test-certified-key-32-bytes!!!!!")
	certData := buildCert(0x04, 0x01, certifiedKey, privKey)

	tc, err := Parse(certData)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if tc.CertType != 0x04 {
		t.Fatalf("cert type: got %d, want 4", tc.CertType)
	}
	if tc.CertifiedKey != certifiedKey {
		t.Fatal("certified key mismatch")
	}
	if err := tc.Verify(nil); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
}

func TestParseExpired(t *testing.T) {
	_, privKey, _ := ed25519.GenerateKey(rand.Reader)
	var certifiedKey [32]byte
	certData := buildCert(0x04, 0x01, certifiedKey, privKey)
	// Set expiration to the past
	binary.BigEndian.PutUint32(certData[2:6], 1) // hour 1 since epoch = 1970
	// Re-sign
	sig := ed25519.Sign(privKey, certData[:len(certData)-64])
	copy(certData[len(certData)-64:], sig)

	tc, err := Parse(certData)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if err := tc.Verify(nil); err == nil {
		t.Fatal("expected expiration error")
	}
}

func TestParseBadSignature(t *testing.T) {
	_, privKey, _ := ed25519.GenerateKey(rand.Reader)
	var certifiedKey [32]byte
	certData := buildCert(0x04, 0x01, certifiedKey, privKey)
	// Corrupt signature
	certData[len(certData)-1] ^= 0xFF

	tc, err := Parse(certData)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if err := tc.Verify(nil); err == nil {
		t.Fatal("expected signature error")
	}
}

func TestParseRejectsUnrecognizedCriticalExtension(t *testing.T) {
	_, privKey, _ := ed25519.GenerateKey(rand.Reader)
	var certifiedKey [32]byte
	copy(certifiedKey[:], "test-certified-key-32-bytes!!!!!")

	// Build cert with an unrecognized extension (type 0xFF) with AFFECTS_VALIDATION flag set
	buf := make([]byte, 0, 160)
	buf = append(buf, 0x01) // version
	buf = append(buf, 0x04) // cert type
	expHours := uint32(time.Now().Add(365*24*time.Hour).Unix() / 3600)
	var expBuf [4]byte
	binary.BigEndian.PutUint32(expBuf[:], expHours)
	buf = append(buf, expBuf[:]...)
	buf = append(buf, 0x01) // key type
	buf = append(buf, certifiedKey[:]...)
	buf = append(buf, 0x01) // n_extensions = 1
	// Unknown extension with AFFECTS_VALIDATION
	var extLenBuf [2]byte
	binary.BigEndian.PutUint16(extLenBuf[:], 4) // 4 bytes of data
	buf = append(buf, extLenBuf[:]...)
	buf = append(buf, 0xFF)                   // ExtType = unknown
	buf = append(buf, 0x01)                   // ExtFlags = AFFECTS_VALIDATION
	buf = append(buf, 0xDE, 0xAD, 0xBE, 0xEF) // ExtData
	sig := ed25519.Sign(privKey, buf)
	buf = append(buf, sig...)

	_, err := Parse(buf)
	if err == nil {
		t.Fatal("expected rejection of unrecognized critical extension, got nil")
	}
}

func TestParseAllowsUnrecognizedNonCriticalExtension(t *testing.T) {
	_, privKey, _ := ed25519.GenerateKey(rand.Reader)
	var certifiedKey [32]byte
	copy(certifiedKey[:], "test-certified-key-32-bytes!!!!!")

	// Build cert with unrecognized extension WITHOUT AFFECTS_VALIDATION
	buf := make([]byte, 0, 160)
	buf = append(buf, 0x01)
	buf = append(buf, 0x04)
	expHours := uint32(time.Now().Add(365*24*time.Hour).Unix() / 3600)
	var expBuf [4]byte
	binary.BigEndian.PutUint32(expBuf[:], expHours)
	buf = append(buf, expBuf[:]...)
	buf = append(buf, 0x01)
	buf = append(buf, certifiedKey[:]...)
	buf = append(buf, 0x02) // n_extensions = 2
	// Extension 1: signing key (type 0x04)
	var extLenBuf [2]byte
	binary.BigEndian.PutUint16(extLenBuf[:], 32)
	buf = append(buf, extLenBuf[:]...)
	buf = append(buf, 0x04)
	buf = append(buf, 0x00)
	signingPubKey := privKey.Public().(ed25519.PublicKey)
	buf = append(buf, signingPubKey...)
	// Extension 2: unknown type, no AFFECTS_VALIDATION
	binary.BigEndian.PutUint16(extLenBuf[:], 4)
	buf = append(buf, extLenBuf[:]...)
	buf = append(buf, 0xFE) // ExtType = unknown
	buf = append(buf, 0x00) // ExtFlags = 0 (not critical)
	buf = append(buf, 0xDE, 0xAD, 0xBE, 0xEF)
	sig := ed25519.Sign(privKey, buf)
	buf = append(buf, sig...)

	tc, err := Parse(buf)
	if err != nil {
		t.Fatalf("expected non-critical extension to be allowed, got: %v", err)
	}
	if err := tc.Verify(nil); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
}

// TestParseRejectsMalformed checks that certificates which C Tor's tor_cert_parse refuses are
// refused here too, although their signature is right.
func TestParseRejectsMalformed(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	valid := buildCert(0x04, 0x01, [32]byte{1}, key)
	valid = valid[:len(valid)-64]
	header, extension := valid[:39], valid[40:]
	build := func(extensions int, body ...[]byte) []byte {
		cert := append(slices.Clone(header), byte(extensions))
		cert = append(cert, slices.Concat(body...)...)
		return append(cert, ed25519.Sign(key, cert)...)
	}
	short := slices.Concat([]byte{0, 31}, extension[2:35])
	long := slices.Concat([]byte{0, 33}, extension[2:], []byte{0})

	for _, tt := range []struct {
		name  string
		cert  []byte
		valid bool
	}{
		{"valid", build(1, extension), true},
		{"without a signing key", build(0), true},
		{"bytes before the signature", build(1, extension, []byte{0}), false},
		{"an extension that is not counted", build(0, extension), false},
		{"two signing keys", build(2, extension, extension), false},
		{"short signing key", build(1, short), false},
		{"long signing key", build(1, long), false},
	} {
		if _, err := Parse(tt.cert); (err == nil) != tt.valid {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}
