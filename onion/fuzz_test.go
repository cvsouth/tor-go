package onion

import (
	"crypto/ecdh"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"
)

func FuzzParseLinkSpecifiers(f *testing.F) {
	// Seed: valid IPv4 + RSA identity link specifier block
	f.Add([]byte{
		0x02,       // NSPEC = 2
		0x00, 0x06, // LSTYPE=IPv4, LSLEN=6
		192, 168, 1, 1, // IP
		0x01, 0xBB, // port 443
		0x02, 0x14, // LSTYPE=RSA, LSLEN=20
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
		11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
	})

	// Seed: single IPv6 specifier
	f.Add([]byte{
		0x01,       // NSPEC = 1
		0x01, 0x12, // LSTYPE=IPv6, LSLEN=18
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, // IPv6
		0x00, 0x50, // port 80
	})

	// Seed: empty
	f.Add([]byte{})

	// Seed: zero specifiers
	f.Add([]byte{0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		// Must not panic on any input.
		_, _ = ParseLinkSpecifiers(data)
	})
}

func FuzzDecodeOnion(f *testing.F) {
	// Known valid v3 .onion addresses
	f.Add("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion")
	f.Add("sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd.onion")
	f.Add("xa4r2iadxm55fbnqgwwi5mymqdcofiu3w6rpbtqn7b2dyn7mgwj64jyd.onion")
	// Without suffix
	f.Add("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd")
	// Short / invalid
	f.Add("short.onion")
	f.Add("")

	// With a line break, which the base32 decoder skips
	f.Add("pg6mmjiyjmcrsslvykfwnntlaru7\np5svn6y2ymmju6nubxndf4pscryd.onion")

	// With labels before it, a trailing dot and capitals
	f.Add("www.example.PG6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.Onion.")

	f.Fuzz(func(t *testing.T, address string) {
		pubkey, err := DecodeOnion(address)
		if err != nil {
			return
		}
		// The key must be the one that the last label before .onion spells out.
		labels := strings.Split(strings.TrimSuffix(strings.ToLower(strings.TrimSuffix(address, ".")), ".onion"), ".")
		if got := labels[len(labels)-1] + ".onion"; got != encodeOnion(pubkey[:]) {
			t.Fatalf("%q gave the key of %s", address, encodeOnion(pubkey[:]))
		}
	})
}

func FuzzParseDescriptorOuter(f *testing.F) {
	// Minimal valid-ish descriptor
	blob := base64.StdEncoding.EncodeToString([]byte("test-superencrypted-data"))
	f.Add("hs-descriptor 3\n" +
		"descriptor-lifetime 180\n" +
		"descriptor-signing-key-cert\n" +
		"-----BEGIN ED25519 CERT-----\n" +
		base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n" +
		"-----END ED25519 CERT-----\n" +
		"revision-counter 1\n" +
		"superencrypted\n" +
		"-----BEGIN MESSAGE-----\n" +
		blob + "\n" +
		"-----END MESSAGE-----\n" +
		"signature AAAA\n")

	// A genuine descriptor
	if raw, err := os.ReadFile("testdata/hsdesc1.txt"); err == nil {
		f.Add(string(raw))
	}

	// Empty
	f.Add("")

	// Just headers, no message block
	f.Add("descriptor-lifetime 999\nrevision-counter 42\n")

	f.Fuzz(func(t *testing.T, text string) {
		_, _ = ParseDescriptorOuter(text, [32]byte{}, time.Now())
	})
}

// checkIntroPoints fails the test unless every introduction point is usable.
func checkIntroPoints(t *testing.T, points []IntroPoint) {
	t.Helper()
	if len(points) > maxIntroPoints {
		t.Fatalf("got %d introduction points", len(points))
	}
	var unset [32]byte
	for _, p := range points {
		if p.OnionKey == unset || p.AuthKey == unset || p.EncKey == unset {
			t.Fatalf("introduction point without a key: %+v", p)
		}
		if _, err := ParseLinkSpecifiers(p.LinkSpecifiers); err != nil {
			t.Fatalf("introduction point with bad link specifiers: %v", err)
		}
	}
}

func FuzzParseIntroPoints(f *testing.F) {
	// Seed: valid introduction points
	f.Add("create2-formats 2\n" + testIntroPoint(1) + testIntroPoint(2))

	// Seed: too many
	f.Add(strings.Repeat(testIntroPoint(1), maxIntroPoints+1))

	// Seed: certificate with no end
	f.Add(strings.Replace(testIntroPoint(1), "-----END ED25519 CERT-----\n", "", 1))

	// Seed: empty
	f.Add("")

	f.Fuzz(func(t *testing.T, text string) {
		points, err := parseIntroPoints(text, testSigningKey)
		if err != nil {
			return
		}
		checkIntroPoints(t, points)
		if entries := strings.Count(text, introPointPrefix); len(points) > entries {
			t.Fatalf("got %d introduction points from %d entries", len(points), entries)
		}
	})
}

// FuzzDescriptorLayers encrypts and signs the fuzzed text of the two inner layers.
func FuzzDescriptorLayers(f *testing.F) {
	svc := newSimService(f, 1, "192.0.2.1")
	inner := svc.introText()

	// Seeds: valid descriptors
	f.Add("", inner, "")
	f.Add("desc-auth-type x25519\n", inner, "")

	// Seed: padding
	f.Add("", inner, "\x00\x00\x00")

	// Seed: message markers around the inner layer
	f.Add("-----BEGIN MESSAGE-----\n", inner, "-----END MESSAGE-----\n")

	// Seed: nothing in the inner layer
	f.Add("", "create2-formats 2\n", "")

	f.Fuzz(func(t *testing.T, before, text, after string) {
		middle := before + "encrypted\n" + svc.encryptLayer(t, text, "hsdir-encrypted-data") + after
		result, err := openDescriptor(svc.signDescriptor(svc.outerLayer(t, svc.signingCert(), middle)), svc.blinded, svc.subcred, 0, noClientKey)
		if err != nil {
			if before+after == "" && text == inner {
				t.Fatalf("valid descriptor: %v", err)
			}
			return
		}
		if len(result.IntroPoints) == 0 {
			t.Fatal("no introduction points and no error")
		}
		checkIntroPoints(t, result.IntroPoints)
	})
}

// FuzzAuthClients fuzzes the lines about clients in the descriptor of a service with client
// authorization, which come from the service.
func FuzzAuthClients(f *testing.F) {
	key := simClientKey(f)
	svc := newSimService(f, 1, "192.0.2.1")
	svc.clients = []*ecdh.PublicKey{key.PublicKey()}
	valid, cookie := svc.authLines(f)
	message := "encrypted\n" + svc.encryptLayer(f, svc.introText(), "hsdir-encrypted-data", cookie...)

	// Seed: valid lines
	f.Add(valid)

	// Seeds: without their order, and with something else among them
	first, rest, _ := strings.Cut(valid, "\n")
	f.Add(rest + first + "\n")
	f.Add("new-field 1\n\n" + valid)

	// Seeds: lines cut short
	f.Add("desc-auth-type\ndesc-auth-ephemeral-key\nauth-client\n")
	f.Add(first + "\nauth-client AAAAAAAAAAA AAAAAAAAAAAAAAAAAAAAAA\n")

	// Seed: message markers among the lines
	f.Add(valid + "-----BEGIN MESSAGE-----\nAAAA\n-----END MESSAGE-----\n")

	f.Fuzz(func(t *testing.T, lines string) {
		_, clients, err := parseAuthClients(lines)
		if err != nil && clients != nil {
			t.Fatalf("clients and an error: %v", err)
		}
		for _, c := range clients {
			if len(c.id) != clientIDLen || len(c.iv) != 16 || len(c.encryptedCookie) != cookieLen {
				t.Fatalf("client with fields of wrong size: %+v", c)
			}
		}

		text := svc.signDescriptor(svc.outerLayer(t, svc.signingCert(), lines+message))
		result, err := openDescriptor(text, svc.blinded, svc.subcred, 0, func() *ecdh.PrivateKey { return key })
		if err != nil {
			if lines == valid {
				t.Fatalf("valid descriptor: %v", err)
			}
			return
		}
		checkIntroPoints(t, result.IntroPoints)
		if len(clients) == 0 {
			t.Fatal("opened without a descriptor cookie")
		}
	})
}

// FuzzParseSignedDescriptorOuter puts a valid certificate in the place of certHere in
// the fuzzed text and signs the result.
func FuzzParseSignedDescriptorOuter(f *testing.F) {
	const certHere = "<certificate>\n"
	const valid = "hs-descriptor 3\ndescriptor-lifetime 180\ndescriptor-signing-key-cert\n" + certHere +
		"revision-counter 42\nsuperencrypted\n-----BEGIN MESSAGE-----\nAAAA\n-----END MESSAGE-----\n"
	svc := newSimService(f, 1)
	cert := simPEM(svc.signingCert())

	// Seed: valid descriptor
	f.Add(valid, "")

	// Seed: unsigned text after the signature
	f.Add(valid, "revision-counter 43\n")

	// Seed: signature line inside the signed text
	f.Add(valid+"signature AAAA\n", "")

	// Seed: number out of range
	f.Add(strings.Replace(valid, "revision-counter 42", "revision-counter -1", 1), "")

	f.Fuzz(func(t *testing.T, text, after string) {
		signed := strings.Replace(text, certHere, cert, 1)
		d, err := ParseDescriptorOuter(svc.signDescriptor(signed)+after, svc.blinded, time.Now())
		if err != nil {
			if text == valid && after == "" {
				t.Fatalf("valid descriptor: %v", err)
			}
			return
		}
		if after != "" {
			t.Fatalf("accepted unsigned text %q", after)
		}
		if len(d.Superencrypted) > len(text) {
			t.Fatalf("superencrypted layer of %d bytes from %d bytes", len(d.Superencrypted), len(text))
		}
	})
}
