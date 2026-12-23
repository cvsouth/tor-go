package onion

import (
	"crypto/sha3"
	"encoding/base32"
	"encoding/hex"
	"strings"
	"testing"

	"filippo.io/edwards25519"
)

// encodeOnion is the inverse of DecodeOnion. It does not check the key.
func encodeOnion(pubkey []byte) string {
	h := sha3.New256()
	_, _ = h.Write([]byte(".onion checksum"))
	_, _ = h.Write(pubkey)
	_, _ = h.Write([]byte{0x03})
	buf := append(append([]byte{}, pubkey...), h.Sum(nil)[:2]...)
	buf = append(buf, 0x03)
	return strings.ToLower(base32.StdEncoding.EncodeToString(buf)) + ".onion"
}

func TestDecodeOnionKnownAddresses(t *testing.T) {
	// Known valid v3 .onion addresses from rend-spec-v3
	addrs := []string{
		"pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion",
		"sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd.onion",
		"xa4r2iadxm55fbnqgwwi5mymqdcofiu3w6rpbtqn7b2dyn7mgwj64jyd.onion",
	}

	for _, addr := range addrs {
		pubkey, err := DecodeOnion(addr)
		if err != nil {
			t.Fatalf("DecodeOnion(%q): %v", addr, err)
		}
		if pubkey == [32]byte{} {
			t.Fatalf("got zero pubkey for %q", addr)
		}
	}
}

func TestDecodeOnionRoundTrip(t *testing.T) {
	addr := "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"
	pk, err := DecodeOnion(addr)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	// Re-encode and verify
	var buf [35]byte
	copy(buf[:32], pk[:])
	h := sha3.New256()
	_, _ = h.Write([]byte(".onion checksum"))
	_, _ = h.Write(pk[:])
	_, _ = h.Write([]byte{0x03})
	checksum := h.Sum(nil)[:2]
	buf[32] = checksum[0]
	buf[33] = checksum[1]
	buf[34] = 0x03
	reEncoded := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf[:])) + ".onion"
	if reEncoded != addr {
		t.Fatalf("round-trip failed: %q != %q", reEncoded, addr)
	}
}

func TestDecodeOnionBadChecksum(t *testing.T) {
	// Take a valid address and corrupt the checksum (change a character)
	addr := "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscrye.onion"
	_, err := DecodeOnion(addr)
	if err == nil {
		t.Fatal("expected error for bad checksum")
	}
}

func TestDecodeOnionBadVersion(t *testing.T) {
	// Decode a valid address, change version to 0x02, re-encode
	decoded, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(
		strings.ToUpper("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd"))
	decoded[34] = 0x02
	addr := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(decoded)) + ".onion"

	_, err := DecodeOnion(addr)
	if err == nil {
		t.Fatal("expected error for bad version")
	}
}

func TestDecodeOnionTooShort(t *testing.T) {
	_, err := DecodeOnion("short.onion")
	if err == nil {
		t.Fatal("expected error for short address")
	}
}

func TestDecodeOnionWithoutSuffix(t *testing.T) {
	// Should work without .onion suffix
	addr := "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd"
	_, err := DecodeOnion(addr)
	if err != nil {
		t.Fatalf("DecodeOnion without .onion suffix: %v", err)
	}
}

func TestDecodeOnionHostnameForms(t *testing.T) {
	const label = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd"
	want, err := DecodeOnion(label + ".onion")
	if err != nil {
		t.Fatalf("DecodeOnion: %v", err)
	}

	for _, addr := range []string{
		"www." + label + ".onion",
		"a.b.c." + label + ".onion",
		"WWW." + strings.ToUpper(label) + ".ONION",
		label + ".Onion",
		label + ".onion.",
		"www." + label + ".onion.",
	} {
		got, err := DecodeOnion(addr)
		if err != nil {
			t.Errorf("DecodeOnion(%q): %v", addr, err)
		} else if got != want {
			t.Errorf("DecodeOnion(%q) = %x, want %x", addr, got, want)
		}
	}

	for _, addr := range []string{
		"",
		".",
		".onion",
		"www.onion",
		"." + label + ".onion",
		label + "..onion",
		label + ".onion..",
		label + ".www.onion",
		label + ".example.com",
		label[:10] + "\n" + label[10:] + ".onion",
		strings.Replace(label, "s", "\u017f", 1) + ".onion", // long s, upper case S
		strings.Replace(label, "i", "\u0131", 1) + ".onion", // dotless i, upper case I
		strings.Replace(label, "k", "\u212a", 1) + ".onion", // Kelvin sign, lower case k
	} {
		if _, err := DecodeOnion(addr); err == nil {
			t.Errorf("DecodeOnion(%q) succeeded, want an error", addr)
		}
	}
}

func TestDecodeOnionTorsion(t *testing.T) {
	key, err := DecodeOnion("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion")
	if err != nil {
		t.Fatalf("DecodeOnion: %v", err)
	}
	point, err := new(edwards25519.Point).SetBytes(key[:])
	if err != nil {
		t.Fatalf("SetBytes: %v", err)
	}

	// A generator of the 8-element torsion subgroup.
	enc, _ := hex.DecodeString("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	generator, err := new(edwards25519.Point).SetBytes(enc)
	if err != nil {
		t.Fatalf("SetBytes: %v", err)
	}

	torsion := edwards25519.NewIdentityPoint()
	for i := range 8 {
		// The torsion point alone, which for i == 0 is the identity.
		if _, err := DecodeOnion(encodeOnion(torsion.Bytes())); err == nil {
			t.Errorf("accepted small-order key %d", i)
		}
		// A real key plus the torsion point, which for i == 0 is the real key.
		sum := new(edwards25519.Point).Add(point, torsion)
		_, err := DecodeOnion(encodeOnion(sum.Bytes()))
		if i == 0 && err != nil {
			t.Errorf("rejected a key without torsion: %v", err)
		}
		if i != 0 && err == nil {
			t.Errorf("accepted a key with torsion component %d", i)
		}
		torsion.Add(torsion, generator)
	}
	if torsion.Equal(edwards25519.NewIdentityPoint()) != 1 {
		t.Fatal("test torsion point does not have order 8")
	}
}

func TestIsOnionAddress(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"example.onion:80", true},
		{"abc123.onion:443", true},
		{"ABC.ONION:80", true},
		{"example.onion.", true},
		{"example.onion.:80", true},
		{"example.onion..", true},
		{"example.com:80", false},
		{"onion.", false},
		{"example.onion.com.", false},
		{"example.onion", true},
		{"notanonion.com", false},
		{"", false},
	}
	for _, tt := range tests {
		got := IsOnionAddress(tt.input)
		if got != tt.want {
			t.Errorf("IsOnionAddress(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestCurrentTimePeriod(t *testing.T) {
	tp := CurrentTimePeriod()
	if tp <= 0 {
		t.Fatalf("CurrentTimePeriod() = %d, expected positive", tp)
	}
}
