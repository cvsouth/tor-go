package descriptor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// testBridge has what the descriptor of a bridge is made of. A test changes one part.
type testBridge struct {
	rsa               *rsa.PrivateKey
	identity, signing ed25519.PrivateKey

	cert       string // the identity-ed25519 item
	masterKey  ed25519.PublicKey
	ntorKey    [32]byte
	items      string              // further items
	edit       func(string) string // changes the text before both signatures are made
	edSigner   ed25519.PrivateKey  // makes router-sig-ed25519
	afterEdSig string              // items between the signatures
	resign     func(string) string // changes the text before the RSA signature is made
}

func newTestBridge(t testing.TB) *testBridge {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024) // as long as those of relays
	if err != nil {
		t.Fatal(err)
	}
	b := &testBridge{rsa: rsaKey, identity: edKey(1), signing: edKey(2), ntorKey: [32]byte{1, 2, 3}}
	b.cert = "identity-ed25519\n" + edCert("ED25519 CERT", 4, time.Hour, b.signing, b.identity)
	b.masterKey, b.edSigner = public(b.identity), b.signing
	b.edit = func(text string) string { return text }
	b.resign = b.edit
	return b
}

// edKey returns the same key each time. The fuzzer needs that, because it runs the seeds in
// other processes than the one that made them.
func edKey(number byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{number}, ed25519.SeedSize))
}

func public(key ed25519.PrivateKey) ed25519.PublicKey { return key.Public().(ed25519.PublicKey) }

// edCert returns the certificate with which signer signs the key of certified.
func edCert(label string, certType byte, valid time.Duration, certified, signer ed25519.PrivateKey) string {
	expires := uint32(time.Now().Add(valid).Unix()/3600) + 1
	b := binary.BigEndian.AppendUint32([]byte{1, certType}, expires)
	b = slices.Concat(b, []byte{1}, public(certified), []byte{1, 0, 32, 4, 0}, public(signer))
	b = append(b, ed25519.Sign(signer, b)...)
	return string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: b}))
}

func (b *testBridge) descriptor(t testing.TB) string {
	der := x509.MarshalPKCS1PublicKey(&b.rsa.PublicKey)
	var s strings.Builder
	s.WriteString("router Nick77 192.0.2.7 9001 0 0\n" + b.cert)
	fmt.Fprintf(&s, "master-key-ed25519 %s\n", base64.RawStdEncoding.EncodeToString(b.masterKey))
	fmt.Fprintf(&s, "fingerprint %X\n", sha1.Sum(der))
	fmt.Fprintf(&s, "signing-key\n%s", pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))
	fmt.Fprintf(&s, "ntor-onion-key %s\n", base64.RawStdEncoding.EncodeToString(b.ntorKey[:]))
	s.WriteString(b.items + "router-sig-ed25519 ")
	text := b.edit(s.String())
	digest := sha256.Sum256([]byte("Tor router descriptor signature v1" + text))
	text += base64.RawStdEncoding.EncodeToString(ed25519.Sign(b.edSigner, digest[:])) + "\n"
	return signDescriptor(t, b.rsa, b.resign(text+b.afterEdSig+"router-signature\n"))
}

func TestParseBridge(t *testing.T) {
	b, family, family2 := newTestBridge(t), edKey(3), edKey(4)
	b.items = "or-address 192.0.2.8:9001\nor-address [2001:db8::7]:9002\nor-address [2001:db8::8]:9003\n" +
		"family $AAAA $BBBB\n" +
		"family-cert\n" + edCert("FAMILY CERT", 12, time.Hour, b.identity, family) +
		"family-cert\n" + edCert("FAMILY CERT", 12, time.Hour, b.identity, family2) +
		"reject *:*\n"
	info, err := ParseBridge(b.descriptor(t))
	if err != nil {
		t.Fatal(err)
	}
	if want := sha1.Sum(x509.MarshalPKCS1PublicKey(&b.rsa.PublicKey)); info.NodeID != want {
		t.Errorf("identity %x, want %x", info.NodeID, want)
	}
	if info.Ed25519ID != [32]byte(public(b.identity)) || info.NtorOnionKey != b.ntorKey {
		t.Errorf("Ed25519 identity %x and onion key %x are not those of the bridge", info.Ed25519ID, info.NtorOnionKey)
	}
	if info.IPv6.String() != "[2001:db8::7]:9002" {
		t.Errorf("IPv6 address %v is not the first one", info.IPv6)
	}
	id := func(key ed25519.PrivateKey) string {
		return "ed25519:" + base64.RawStdEncoding.EncodeToString(public(key))
	}
	if info.Family != "$AAAA $BBBB" || !slices.Equal(info.FamilyIDs, []string{id(family), id(family2)}) {
		t.Errorf("family %q and %q", info.Family, info.FamilyIDs)
	}
}

func TestParseBridgeRefuses(t *testing.T) {
	other := edKey(3)
	for name, change := range map[string]func(b *testBridge){
		"no certificate": func(b *testBridge) { b.cert = "" },
		"certificate not after the router line": func(b *testBridge) {
			b.cert = "platform Tor\n" + b.cert
		},
		"no certificate after identity-ed25519": func(b *testBridge) { b.cert = "identity-ed25519\n" },
		"certificate that is not base64": func(b *testBridge) {
			b.cert = "identity-ed25519\n-----BEGIN ED25519 CERT-----\n!\n-----END ED25519 CERT-----\n"
		},
		"certificate that is too short": func(b *testBridge) {
			b.cert = "identity-ed25519\n-----BEGIN ED25519 CERT-----\nAQQA\n-----END ED25519 CERT-----\n"
		},
		"certificate of another type": func(b *testBridge) {
			b.cert = "identity-ed25519\n" + edCert("ED25519 CERT", 5, time.Hour, b.signing, b.identity)
		},
		"certificate that has expired": func(b *testBridge) {
			b.cert = "identity-ed25519\n" + edCert("ED25519 CERT", 4, -2*time.Hour, b.signing, b.identity)
		},
		"certificate with a wrong signature": func(b *testBridge) {
			block, _ := pem.Decode([]byte(strings.TrimPrefix(b.cert, "identity-ed25519\n")))
			block.Bytes[len(block.Bytes)-1] ^= 1
			b.cert = "identity-ed25519\n" + string(pem.EncodeToMemory(block))
		},
		"master key of another relay": func(b *testBridge) { b.masterKey = public(other) },
		"signed with another key":     func(b *testBridge) { b.edSigner = other },
		"signed with the identity":    func(b *testBridge) { b.edSigner = b.identity },
		"other onion key than signed": func(b *testBridge) {
			b.resign = func(text string) string { // only the RSA signature is made again
				return strings.Replace(text, "\nntor-onion-key A", "\nntor-onion-key B", 1)
			}
		},
		"no Ed25519 signature": func(b *testBridge) {
			b.resign = func(text string) string {
				before, _, _ := strings.Cut(text, "router-sig-ed25519 ")
				return before + "router-signature\n"
			}
		},
		"signature that is not base64": func(b *testBridge) {
			b.resign = func(text string) string {
				return strings.Replace(text, "router-sig-ed25519 ", "router-sig-ed25519 !", 1)
			}
		},
		"item after the Ed25519 signature": func(b *testBridge) { b.afterEdSig = "family $AAAA\n" },
		"family of another relay": func(b *testBridge) {
			b.items = "family-cert\n" + edCert("FAMILY CERT", 12, time.Hour, b.signing, other)
		},
		"family certificate that has expired": func(b *testBridge) {
			b.items = "family-cert\n" + edCert("FAMILY CERT", 12, -2*time.Hour, b.identity, other)
		},
		"family certificate of another type": func(b *testBridge) {
			b.items = "family-cert\n" + edCert("FAMILY CERT", 4, time.Hour, b.identity, other)
		},
		"family certificate that is missing": func(b *testBridge) { b.items = "family-cert\n" },
	} {
		b := newTestBridge(t)
		change(b)
		text := b.descriptor(t)
		if _, err := ParseBridge(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
		// Everything else about it is fine.
		if _, err := ParseDescriptor(text); err != nil {
			t.Errorf("%s: wrong for another reason: %v", name, err)
		}
	}

	b := newTestBridge(t)
	text := b.descriptor(t)
	if _, err := ParseBridge(text); err != nil {
		t.Errorf("unchanged descriptor: %v", err)
	}
	if _, err := ParseBridge(strings.Replace(text, "router Nick77", "router Another", 1)); err == nil {
		t.Error("descriptor with a wrong RSA signature: accepted")
	}
}

// TestParseBridgeErrorsAreAnonymous checks that errors do not say which bridge it is.
func TestParseBridgeErrorsAreAnonymous(t *testing.T) {
	for name, test := range map[string]struct{ old, new string }{
		"short router line":         {" 192.0.2.7 9001 0 0\n", " 192.0.2.7\n"},
		"port that is not a number": {"192.0.2.7 9001", "192.0.2.7 192.0.2.7"},
		"IPv6 in the router line":   {" 192.0.2.7 ", " 2001:db8::2:7 "},
		"name in the router line":   {" 192.0.2.7 ", " Nick77.example.com "},
		"another fingerprint":       {"\nfingerprint ", "\nfingerprint " + strings.Repeat("77", 20) + "\nx "},
		"fingerprint too short":     {"\nfingerprint ", "\nfingerprint 77777777\nx "},
		"malformed fingerprint":     {"\nfingerprint ", "\nfingerprint x"},
		"malformed onion key":       {"\nntor-onion-key ", "\nntor-onion-key Nick77"},
	} {
		b := newTestBridge(t)
		b.edit = func(text string) string { return strings.Replace(text, test.old, test.new, 1) }
		text := b.descriptor(t)
		_, err := ParseBridge(text)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		fingerprint := fmt.Sprintf("%X", sha1.Sum(x509.MarshalPKCS1PublicKey(&b.rsa.PublicKey)))
		for _, secret := range []string{"192.0.2", "2001:", "Nick", "7777", fingerprint} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error has %q: %v", name, secret, err)
			}
		}
	}
}

func FuzzParseBridge(f *testing.F) {
	b := newTestBridge(f)
	b.items = "or-address [2001:db8::7]:9002\nfamily $AAAA\nfamily-cert\n" + edCert("FAMILY CERT", 12, time.Hour, b.identity, edKey(3))
	f.Add(b.items)
	f.Add("family-cert\n-----BEGIN FAMILY CERT-----\n-----END FAMILY CERT-----\n")
	f.Add("identity-ed25519\nmaster-key-ed25519\nfamily\nor-address\n")
	// The descriptor has valid signatures, or the fuzzer would hardly get beyond them.
	f.Fuzz(func(t *testing.T, items string) {
		b.items = items + "\n"
		if info, err := ParseBridge(b.descriptor(t)); err == nil && info.Ed25519ID != [32]byte(public(b.identity)) {
			t.Errorf("identity %x is not that of the bridge", info.Ed25519ID)
		}
	})
}
