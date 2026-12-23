package onion

import (
	"crypto/sha3"
	"encoding/base32"
	"fmt"
	"strings"

	"filippo.io/edwards25519"
)

// onionAddressLen is the length of the base32 part of a v3 .onion address.
const onionAddressLen = 56

// DecodeOnion decodes a v3 .onion address and returns the 32-byte Ed25519 public key.
// Labels before the address, such as "www.", are ignored.
// It validates the checksum, version byte, and rejects keys with torsion components.
func DecodeOnion(address string) ([32]byte, error) {
	var pubkey [32]byte

	// Strip the trailing dot of a fully qualified name, then the .onion suffix
	address = strings.TrimSuffix(address, ".")
	if i := len(address) - len(".onion"); i >= 0 && strings.EqualFold(address[i:], ".onion") {
		address = address[:i]
	}

	// Drop any labels before the address. An empty first label is left to fail the length check.
	if i := strings.LastIndexByte(address, '.'); i > 0 {
		address = address[i+1:]
	}

	// Check the length before decoding: ToUpper maps some non-ASCII letters to ASCII and
	// the base32 decoder skips newlines, so other spellings of an address could decode too.
	if len(address) != onionAddressLen {
		return pubkey, fmt.Errorf("address length %d, expected %d", len(address), onionAddressLen)
	}

	// Base32 decode (uppercase for standard base32)
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(address))
	if err != nil {
		return pubkey, fmt.Errorf("base32 decode: %w", err)
	}

	// Must be exactly 35 bytes: pubkey(32) + checksum(2) + version(1)
	if len(decoded) != 35 {
		return pubkey, fmt.Errorf("decoded length %d, expected 35", len(decoded))
	}

	copy(pubkey[:], decoded[:32])
	checksum := decoded[32:34]
	version := decoded[34]

	// Version must be 0x03
	if version != 0x03 {
		return pubkey, fmt.Errorf("unsupported version: %d", version)
	}

	// Verify checksum: SHA3-256(".onion checksum" || pubkey || version)[:2]
	h := sha3.New256()
	_, _ = h.Write([]byte(".onion checksum"))
	_, _ = h.Write(pubkey[:])
	_, _ = h.Write([]byte{version})
	expectedChecksum := h.Sum(nil)[:2]

	if checksum[0] != expectedChecksum[0] || checksum[1] != expectedChecksum[1] {
		return pubkey, fmt.Errorf("checksum mismatch")
	}

	// Validate the public key is a valid Ed25519 point
	point, err := new(edwards25519.Point).SetBytes(pubkey[:])
	if err != nil {
		return pubkey, fmt.Errorf("invalid ed25519 point: %w", err)
	}
	if point.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return pubkey, fmt.Errorf("ed25519 key is the identity element")
	}
	if hasTorsion(point) {
		return pubkey, fmt.Errorf("ed25519 key has a torsion component")
	}

	return pubkey, nil
}

// hasTorsion reports whether l*p is not the identity, where l is the group order.
// A Scalar is reduced mod l and so cannot hold l: compare (l-1)*p with -p instead.
func hasTorsion(p *edwards25519.Point) bool {
	one := [32]byte{1}
	scalar, _ := edwards25519.NewScalar().SetCanonicalBytes(one[:])
	scalar.Negate(scalar) // l-1
	product := new(edwards25519.Point).ScalarMult(scalar, p)
	return product.Equal(new(edwards25519.Point).Negate(p)) != 1
}
