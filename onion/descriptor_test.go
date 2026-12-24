package onion

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestParseDescriptorOuter(t *testing.T) {
	// Create a minimal valid descriptor.
	blob := []byte("encrypted-data-here-for-testing-purposes!")
	blobB64 := base64.StdEncoding.EncodeToString(blob)
	svc := newSimService(t, 1)

	text := "hs-descriptor 3\n" +
		"descriptor-lifetime 180\n" +
		"descriptor-signing-key-cert\n" +
		simPEM(svc.signingCert()) +
		"revision-counter 42\n" +
		"superencrypted\n" +
		"-----BEGIN MESSAGE-----\n" +
		blobB64 + "\n" +
		"-----END MESSAGE-----\n"

	d, err := ParseDescriptorOuter(svc.signDescriptor(text), svc.blinded, time.Now())
	if err != nil {
		t.Fatalf("ParseDescriptorOuter: %v", err)
	}

	if d.LifetimeSeconds != 180*60 {
		t.Fatalf("lifetime: got %d s, want 180 minutes", d.LifetimeSeconds)
	}
	if d.RevisionCounter != 42 {
		t.Fatalf("revision: got %d, want 42", d.RevisionCounter)
	}
	if string(d.Superencrypted) != string(blob) {
		t.Fatalf("superencrypted: got %q, want %q", d.Superencrypted, blob)
	}
}

func TestParseDescriptorOuterNoBlob(t *testing.T) {
	svc := newSimService(t, 1)
	text := "hs-descriptor 3\ndescriptor-lifetime 180\ndescriptor-signing-key-cert\n" +
		simPEM(svc.signingCert()) + "revision-counter 1\n"
	_, err := ParseDescriptorOuter(svc.signDescriptor(text), svc.blinded, time.Now())
	if err == nil {
		t.Fatal("expected error for missing superencrypted blob")
	}
}

// TestParseDescriptorOuterGenuine checks a descriptor made by C Tor, from Arti's
// crates/tor-netdoc/testdata/hsdesc1.txt.
func TestParseDescriptorOuterGenuine(t *testing.T) {
	raw, err := os.ReadFile("testdata/hsdesc1.txt")
	if err != nil {
		t.Fatal(err)
	}
	blinded := [32]byte(mustDecodeHex("43cc0d62fc6252f578705ca645a46109e265290343b1137e90189744b20b3f2d"))
	subcred := [32]byte(mustDecodeHex("78210A0D2C72BB7A0CAF606BCD938B9A3696894FDDDBC3B87D424753A7E3DF37"))
	validAt := time.Date(2023, 1, 23, 15, 0, 0, 0, time.UTC)

	d, err := ParseDescriptorOuter(string(raw), blinded, validAt)
	if err != nil {
		t.Fatalf("ParseDescriptorOuter: %v", err)
	}
	if d.LifetimeSeconds != 180*60 || d.RevisionCounter != 19655750 {
		t.Errorf("lifetime %d s, revision %d; want 180 minutes, 19655750", d.LifetimeSeconds, d.RevisionCounter)
	}
	if len(d.SigningKeyCert) != 140 || len(d.Signature) != ed25519.SignatureSize {
		t.Errorf("certificate of %d bytes and signature of %d bytes; want 140 and 64", len(d.SigningKeyCert), len(d.Signature))
	}
	for days, want := range map[int]int{0: 3, 7: 0} { // The certificates of the points expire too
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(time.Until(validAt.AddDate(0, 0, days)))
			if points, err := DecryptAndParseDescriptor(d, blinded, subcred); len(points) != want || (err == nil) != (want > 0) {
				t.Errorf("got %d introduction points after %d days, %v; want %d", len(points), days, err, want)
			}
		})
	}

	if _, err := ParseDescriptorOuter(string(raw), blinded, validAt.AddDate(0, 0, 7)); err == nil {
		t.Error("accepted after its certificate expired")
	}
	tampered := strings.Replace(string(raw), "revision-counter 19655750", "revision-counter 19655751", 1)
	if _, err := ParseDescriptorOuter(tampered, blinded, validAt); err == nil {
		t.Error("accepted with a changed revision counter")
	}
}

func TestParseDescriptorOuterRejectsForgeries(t *testing.T) {
	const period = 1
	svc := newSimService(t, period, "192.0.2.1")
	other := newSimService(t, period, "192.0.2.2")
	genuine := svc.descriptor(t)
	signed, signature, _ := strings.Cut(genuine, "\nsignature ")
	signed += "\n"

	// withCert returns a descriptor that is genuine but for its certificate.
	withCert := func(alter func(c *simCert)) string {
		c := svc.signingCert()
		alter(&c)
		return svc.signDescriptor(svc.unsignedDescriptor(t, c))
	}
	_, attacker := simKey(t)
	attackerSign := func(msg []byte) []byte { return ed25519.Sign(attacker, msg) }
	attackerPub := attacker.Public().(ed25519.PublicKey)

	tests := []struct {
		name, text, wantErr string
	}{
		{"genuine", genuine, ""},
		{"unsigned", signed, "no signature"},
		{"signature of wrong length", signed + "signature AAAA\n", "invalid length"},
		{"signature by another key", other.signDescriptor(signed), "signature verification failed"},
		{"tampered text", strings.Replace(genuine, "revision-counter 42", "revision-counter 43", 1), "signature verification failed"},
		{"line added before the signature", signed + "revision-counter 43\nsignature " + signature, "signature verification failed"},
		{"line added after the signature", genuine + "revision-counter 43\n", "data after descriptor signature"},
		{"descriptor of a different service", other.descriptor(t), "signing key is not the blinded key"},
		{"wrong descriptor version", svc.signDescriptor(strings.Replace(signed, "hs-descriptor 3", "hs-descriptor 4", 1)), "not a version 3"},
		{"second superencrypted layer", svc.signDescriptor(signed + "superencrypted\n-----BEGIN MESSAGE-----\nAAAA\n-----END MESSAGE-----\n"), "superencrypted appears 2 times"},
		{"second message", svc.signDescriptor(signed + "-----BEGIN MESSAGE-----\nAAAA\n-----END MESSAGE-----\n"), "more than one superencrypted layer"},
		{"second revision", svc.signDescriptor(signed + "revision-counter 43\n"), "revision-counter appears 2 times"},
		{"no revision", svc.signDescriptor(strings.Replace(signed, "revision-counter 42\n", "", 1)), "revision-counter appears 0 times"},
		{"no lifetime", svc.signDescriptor(strings.Replace(signed, "descriptor-lifetime 180\n", "", 1)), "descriptor-lifetime appears 0 times"},
		{"no certificate", svc.signDescriptor(strings.Replace(signed, "descriptor-signing-key-cert\n", "other-cert\n", 1)), "no descriptor-signing-key-cert"},
		{"certificate signed by another key", withCert(func(c *simCert) { c.sign = attackerSign }), "not signed by the blinded key"},
		{"certificate naming and signed by another key", withCert(func(c *simCert) {
			c.sign, c.exts = attackerSign, signedWith(attackerPub)
		}), "signing key is not the blinded key"},
		{"certificate naming no signing key", withCert(func(c *simCert) { c.exts = []byte{0} }), "no signing key extension"},
		{"certificate with an unknown critical extension", withCert(func(c *simCert) {
			c.exts = slices.Concat(c.exts, []byte{0, 1, 9, 1, 0})
			c.exts[0] = 2
		}), "unrecognized critical extension"},
		{"certificate with a truncated extension", withCert(func(c *simCert) { c.exts[0] = 2 }), "truncated extension"},
		{"expired certificate", withCert(func(c *simCert) { c.expires = time.Now().Add(-2 * time.Hour) }), "expired"},
		{"wrong certificate type", withCert(func(c *simCert) { c.certType = 0x09 }), "type 9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseDescriptorOuter(tt.text, svc.blinded, time.Now())
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tt.wantErr)
			}
		})
	}
}
