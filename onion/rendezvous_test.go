package onion

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"
)

func TestBuildINTRODUCE1(t *testing.T) {
	authKey := make([]byte, 32)
	authKey[0] = 0x42
	var encKey [32]byte
	encKey[0] = 0x09 // Must be valid curve25519 point
	var subcred [32]byte
	subcred[0] = 0xAA
	var rendCookie [20]byte
	rendCookie[0] = 0xBB
	var rendOnionKey [32]byte
	rendOnionKey[0] = 0xCC

	rendLinkSpecs, err := BuildRendLinkSpecs([20]byte{0x01}, "127.0.0.1", 9001, [32]byte{0x02}, netip.AddrPort{})
	if err != nil {
		t.Fatalf("BuildRendLinkSpecs: %v", err)
	}

	payload, state, err := BuildINTRODUCE1(authKey, encKey, subcred, rendCookie, rendOnionKey, rendLinkSpecs)
	if err != nil {
		t.Fatalf("BuildINTRODUCE1: %v", err)
	}

	if state == nil {
		t.Fatal("expected non-nil state")
	}
	// C Tor makes the message 246 bytes long, not counting CLIENT_PK and the MAC.
	if want := 246 + 32 + 32; len(payload) != want {
		t.Fatalf("payload has %d bytes, want %d", len(payload), want)
	}

	// Header should start with 20 zero bytes (LEGACY_KEY_ID).
	for i := 0; i < 20; i++ {
		if payload[i] != 0 {
			t.Fatalf("LEGACY_KEY_ID byte %d: got 0x%02x, want 0x00", i, payload[i])
		}
	}

	// AUTH_KEY_TYPE should be 0x02.
	if payload[20] != 0x02 {
		t.Fatalf("AUTH_KEY_TYPE: got 0x%02x, want 0x02", payload[20])
	}
}

func TestBuildRendLinkSpecs(t *testing.T) {
	specs, err := BuildRendLinkSpecs([20]byte{0x01}, "192.168.1.1", 443, [32]byte{0x02}, netip.AddrPort{})
	if err != nil {
		t.Fatalf("BuildRendLinkSpecs: %v", err)
	}

	if specs[0] != 3 {
		t.Fatalf("NSPEC: got %d, want 3", specs[0])
	}

	// First spec: LSTYPE=0x00, LSLEN=0x06
	if specs[1] != 0x00 || specs[2] != 0x06 {
		t.Fatalf("first link spec type/len: got %x %x", specs[1], specs[2])
	}
	// IP: 192.168.1.1
	if specs[3] != 192 || specs[4] != 168 || specs[5] != 1 || specs[6] != 1 {
		t.Fatalf("IP bytes: %v", specs[3:7])
	}
	// Port: 443 = 0x01BB
	if specs[7] != 0x01 || specs[8] != 0xBB {
		t.Fatalf("port bytes: %x %x", specs[7], specs[8])
	}
}

func TestBuildRendLinkSpecsNoEd25519(t *testing.T) {
	specs, err := BuildRendLinkSpecs([20]byte{0x01}, "10.0.0.1", 9001, [32]byte{}, netip.AddrPort{})
	if err != nil {
		t.Fatalf("BuildRendLinkSpecs: %v", err)
	}
	if specs[0] != 2 {
		t.Fatalf("NSPEC without ed25519: got %d, want 2", specs[0])
	}
}

// TestBuildRendLinkSpecsLikeCTor checks that a relay is described with everything
// that C Tor includes, in the same order.
func TestBuildRendLinkSpecsLikeCTor(t *testing.T) {
	identity, ed25519ID := [20]byte{0x01}, [32]byte{0x02}
	ipv6 := netip.MustParseAddrPort("[2001:db8::1]:9002")
	specs, err := BuildRendLinkSpecs(identity, "192.168.1.1", 443, ed25519ID, ipv6)
	if err != nil {
		t.Fatalf("BuildRendLinkSpecs: %v", err)
	}
	ip := ipv6.Addr().As16()
	want := slices.Concat([]byte{4},
		[]byte{0, 6, 192, 168, 1, 1, 0x01, 0xBB},
		[]byte{2, 20}, identity[:],
		[]byte{3, 32}, ed25519ID[:],
		[]byte{1, 18}, ip[:], []byte{0x23, 0x2A})
	if !bytes.Equal(specs, want) {
		t.Errorf("got  %x\nwant %x", specs, want)
	}
	if parsed, err := ParseLinkSpecifiers(specs); err != nil || parsed.Address != "192.168.1.1" || parsed.ORPort != 443 {
		t.Errorf("parsed as %+v, %v", parsed, err)
	}
}

func TestGenerateRendezvousCookie(t *testing.T) {
	c1, err := GenerateRendezvousCookie()
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := GenerateRendezvousCookie()
	if c1 == c2 {
		t.Fatal("cookies should be different")
	}
	if c1 == [20]byte{} {
		t.Fatal("cookie should not be zero")
	}
}

func TestCompleteRendezvousTooShort(t *testing.T) {
	_, err := CompleteRendezvous(&HsNtorClientState{}, make([]byte, 32))
	if err == nil {
		t.Fatal("expected error for short RENDEZVOUS2 body")
	}
}

func TestHsNtorExpandKeys(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 0x42
	df, db, kf, kb := HsNtorExpandKeys(seed)

	// All should be non-zero and different.
	if df == [32]byte{} || db == [32]byte{} || kf == [32]byte{} || kb == [32]byte{} {
		t.Fatal("keys should not be zero")
	}
	if df == db || kf == kb || df == kf {
		t.Fatal("keys should be different")
	}

	// Deterministic.
	df2, db2, kf2, kb2 := HsNtorExpandKeys(seed)
	if df != df2 || db != db2 || kf != kf2 || kb != kb2 {
		t.Fatal("key expansion should be deterministic")
	}
}
