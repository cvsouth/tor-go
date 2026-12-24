package directory

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

func TestDirAuthoritiesCount(t *testing.T) {
	if len(DirAuthorities) != 9 {
		t.Fatalf("expected 9 directory authorities, got %d", len(DirAuthorities))
	}
}

func TestDirAuthoritiesUniqueNicknames(t *testing.T) {
	seen := make(map[string]bool)
	for _, auth := range DirAuthorities {
		if seen[auth.Nickname] {
			t.Fatalf("duplicate nickname: %s", auth.Nickname)
		}
		seen[auth.Nickname] = true
	}
}

func TestDirAuthoritiesUniqueV3Idents(t *testing.T) {
	seen := make(map[string]bool)
	for _, auth := range DirAuthorities {
		if seen[auth.V3Ident] {
			t.Fatalf("duplicate V3Ident: %s", auth.V3Ident)
		}
		seen[auth.V3Ident] = true
	}
}

func TestDirAuthoritiesV3IdentLength(t *testing.T) {
	for _, auth := range DirAuthorities {
		if len(auth.V3Ident) != 40 {
			t.Fatalf("%s: V3Ident length %d, expected 40", auth.Nickname, len(auth.V3Ident))
		}
	}
}

func TestDirAuthoritiesFingerprintIsRelayIdentity(t *testing.T) {
	seen := make(map[[20]byte]bool)
	for _, auth := range DirAuthorities {
		if auth.Fingerprint == ([20]byte{}) {
			t.Fatalf("%s: Fingerprint is zero", auth.Nickname)
		}
		// The voting key and the relay identity are different keys.
		if fmt.Sprintf("%X", auth.Fingerprint) == auth.V3Ident {
			t.Fatalf("%s: Fingerprint repeats V3Ident", auth.Nickname)
		}
		if seen[auth.Fingerprint] {
			t.Fatalf("%s: duplicate Fingerprint", auth.Nickname)
		}
		seen[auth.Fingerprint] = true
	}
}

// TestDirAuthoritiesRemovedKeys checks that keys C Tor has withdrawn stay untrusted.
func TestDirAuthoritiesRemovedKeys(t *testing.T) {
	// bastet, removed upstream in 81b703c0 "due to potential compromise".
	if dirAuthorityFingerprints["27102BC123E7AF1D4741AE047E160C91ADC76B21"] {
		t.Fatal("bastet's withdrawn v3 identity key is still trusted")
	}
}

func TestDirAuthoritiesPortsNonZero(t *testing.T) {
	for _, auth := range DirAuthorities {
		if auth.ORPort == 0 {
			t.Fatalf("%s: ORPort is 0", auth.Nickname)
		}
	}
}

// TestDirAuthoritiesIPv6 checks which authorities C Tor has an IPv6 address for.
func TestDirAuthoritiesIPv6(t *testing.T) {
	var got []string
	for _, auth := range DirAuthorities {
		if auth.IPv6 == (netip.AddrPort{}) {
			continue
		}
		got = append(got, auth.Nickname)
		if ip := auth.IPv6.Addr(); !ip.Is6() || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() || auth.IPv6.Port() == 0 {
			t.Errorf("%s: %s is not an address on the Internet with a port", auth.Nickname, auth.IPv6)
		}
	}
	if want := []string{"tor26", "gabelmoo", "dannenberg", "maatuska"}; !slices.Equal(got, want) {
		t.Errorf("authorities with IPv6: %q, want %q", got, want)
	}
}

func TestDirAuthoritiesAddressNonEmpty(t *testing.T) {
	for _, auth := range DirAuthorities {
		if auth.Address == "" {
			t.Fatalf("%s: Address is empty", auth.Nickname)
		}
	}
}

func TestDirAuthorityFingerprintsDerivedFromDirAuthorities(t *testing.T) {
	// Verify that dirAuthorityFingerprints (populated by init()) matches DirAuthorities
	if len(dirAuthorityFingerprints) != len(DirAuthorities) {
		t.Fatalf("dirAuthorityFingerprints has %d entries, DirAuthorities has %d",
			len(dirAuthorityFingerprints), len(DirAuthorities))
	}
	for _, auth := range DirAuthorities {
		if !dirAuthorityFingerprints[auth.V3Ident] {
			t.Fatalf("dirAuthorityFingerprints missing %s (%s)", auth.Nickname, auth.V3Ident)
		}
	}
}

func TestDirAuthoritiesKnownNicknames(t *testing.T) {
	expected := map[string]bool{
		"moria1": true, "tor26": true, "dizum": true,
		"gabelmoo": true, "dannenberg": true,
		"maatuska": true, "longclaw": true, "faravahar": true,
		"sekhmet": true,
	}
	if len(DirAuthorities) != len(expected) {
		t.Fatalf("expected %d authorities, got %d", len(expected), len(DirAuthorities))
	}
	for _, auth := range DirAuthorities {
		if !expected[auth.Nickname] {
			t.Fatalf("unexpected authority nickname: %s", auth.Nickname)
		}
	}
}
