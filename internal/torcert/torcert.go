// Package torcert reads the Ed25519 certificates of cert-spec, with which relays sign
// their keys.
package torcert

import (
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"time"
)

// Cert is a parsed certificate. Nothing about it is checked before Verify.
type Cert struct {
	Version       uint8
	CertType      uint8
	ExpirationHrs uint32
	KeyType       uint8
	CertifiedKey  [32]byte
	SigningKey    [32]byte // from extension type 0x04
	Signature     [64]byte
	Raw           []byte // full cert bytes for signature verification
}

// Parse reads a certificate, which is all of data.
func Parse(data []byte) (*Cert, error) {
	if len(data) < 39+64 { // minimum: 39 header + 64 signature
		return nil, fmt.Errorf("tor cert too short: %d bytes", len(data))
	}

	if data[0] != 0x01 {
		return nil, fmt.Errorf("unsupported tor cert version 0x%02x", data[0])
	}

	tc := &Cert{
		Raw:           data,
		Version:       data[0],
		CertType:      data[1],
		ExpirationHrs: binary.BigEndian.Uint32(data[2:6]),
		KeyType:       data[6],
	}
	copy(tc.CertifiedKey[:], data[7:39])

	// Parse extensions
	nExt := data[39]
	pos := 40
	hasSigningKey := false
	for i := uint8(0); i < nExt; i++ {
		if pos+4 > len(data)-64 { // must leave room for signature
			return nil, fmt.Errorf("extension overflows cert at pos %d", pos)
		}
		extLen := int(binary.BigEndian.Uint16(data[pos:])) // length of ExtData only
		extType := data[pos+2]
		extFlags := data[pos+3]
		pos += 4 // skip ExtLen(2) + ExtType(1) + ExtFlags(1)
		if pos+extLen > len(data)-64 {
			return nil, fmt.Errorf("extension data overflows")
		}
		extData := data[pos : pos+extLen]
		if extType == 0x04 {
			if extLen != len(tc.SigningKey) || hasSigningKey {
				return nil, fmt.Errorf("a second signing key, or one of %d bytes", extLen)
			}
			copy(tc.SigningKey[:], extData)
			hasSigningKey = true
		} else if extFlags&0x01 != 0 {
			// AFFECTS_VALIDATION is set on an unrecognized extension - must reject per cert-spec
			return nil, fmt.Errorf("unrecognized critical extension type 0x%02x", extType)
		}
		pos += extLen
	}
	if pos != len(data)-64 {
		return nil, fmt.Errorf("%d bytes too many", len(data)-64-pos)
	}

	// Signature is the last 64 bytes
	copy(tc.Signature[:], data[len(data)-64:])

	return tc, nil
}

// Verify checks expiration and Ed25519 signature.
// If signingKey is non-nil, it's used instead of the embedded extension key.
func (tc *Cert) Verify(signingKey []byte) error {
	expTime := time.Unix(int64(tc.ExpirationHrs)*3600, 0)
	if time.Now().After(expTime) {
		return fmt.Errorf("cert expired at %v", expTime)
	}

	// Determine which key to verify with
	var pubKey ed25519.PublicKey
	if signingKey != nil {
		pubKey = ed25519.PublicKey(signingKey)
	} else {
		zeroKey := [32]byte{}
		if tc.SigningKey == zeroKey {
			return fmt.Errorf("no signing key extension (type 0x04) found and none provided")
		}
		pubKey = ed25519.PublicKey(tc.SigningKey[:])
	}

	signed := tc.Raw[:len(tc.Raw)-64]
	if !ed25519.Verify(pubKey, signed, tc.Signature[:]) {
		return fmt.Errorf("ed25519 signature verification failed")
	}

	return nil
}
