package directory

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// The targets below sign the text around the fuzzed part themselves, with a new key
// in each process. Otherwise nearly every input would stop at the signature check.
func fuzzKey(f *testing.F) *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 1024) // small, because it signs every input
	if err != nil {
		f.Fatal(err)
	}
	return key
}

func FuzzParseConsensus(f *testing.F) {
	// Seed: valid minimal consensus from existing tests
	f.Add(`network-status-version 3 microdesc
vote-status consensus
consensus-method 32
valid-after 2025-01-15 12:00:00
fresh-until 2025-01-15 13:00:00
valid-until 2025-01-15 15:00:00
shared-rand-current-value 12 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
r TestRelay1 AAAAAAAAAAAAAAAAAAAAAAAAAAA 2025-01-15 11:30:00 1.2.3.4 9001 0
m sha256=abcdefghijklmnopqrstuvwxyz012345678901234567
s Exit Fast Guard Running Stable Valid
w Bandwidth=5000
bandwidth-weights Wbd=0 Wbe=0 Wbg=4131 Wbm=10000
`)

	// Seed: empty document
	f.Add("")

	// Seed: just headers, no relays
	f.Add("valid-after 2025-01-15 12:00:00\nfresh-until 2025-01-15 13:00:00\n")

	// Seed: relay with incomplete fields
	f.Add("r Broken\ns Exit\nw Bandwidth=abc\n")

	f.Fuzz(func(t *testing.T, text string) {
		// Must not panic on any input.
		_, _ = ParseConsensus(text)
	})
}

func FuzzParseSignatureBlocks(f *testing.F) {
	const head = "network-status-version 3 microdesc\ndirectory-signature sha256 AA BB\n"

	// Seed: valid block
	f.Add(head + "-----BEGIN SIGNATURE-----\nAAAA\n-----END SIGNATURE-----\n")

	// Seed: markers in the wrong order (used to panic)
	f.Add(head + "-----END SIGNATURE-----\n-----BEGIN SIGNATURE-----\n")

	// Seed: missing end marker
	f.Add(head + "-----BEGIN SIGNATURE-----\nAAAA\n")

	// Seed: item with no arguments, twice
	f.Add("\ndirectory-signature \ndirectory-signature ")

	// Seed: empty
	f.Add("")

	f.Fuzz(func(t *testing.T, text string) {
		// Must not panic on any input.
		_ = parseSignatureBlocks(text)
	})
}

func FuzzParseMicrodescriptor(f *testing.F) {
	// Seed: valid microdescriptor
	f.Add("onion-key\nntor-onion-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nid ed25519 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n")

	// Seed: no keys
	f.Add("onion-key\n")

	// Seed: empty
	f.Add("")

	// Seed: bad base64
	f.Add("ntor-onion-key !!!invalid!!!\nid ed25519 ???also-bad???\n")

	f.Fuzz(func(t *testing.T, text string) {
		_, _, _, _ = ParseMicrodescriptor(text)
	})
}

func FuzzParseKeyCertsUnsignedText(f *testing.F) {
	identityKey, signingKey, otherKey := fuzzKey(f), fuzzKey(f), fuzzKey(f)
	fp := fingerprintFromKey(&identityKey.PublicKey)
	registerTestFingerprint(f, fp)

	// Seed: a certificate and nothing else
	f.Add("", "", "")

	// Seed: other certificates around it, and an unknown field inside
	f.Add("dir-key-certificate-version 3\n", "dir-new 1\n", "dir-key-certificate-version 3\nfingerprint "+fp+"\n")

	// Seed: fields that the signature does not cover
	f.Add("fingerprint "+fp+"\n", "", "dir-signing-key\n"+rsaPublicKeyPEM(&otherKey.PublicKey)+"dir-key-expires 2099-01-01 00:00:00\n")

	f.Fuzz(func(t *testing.T, before, inside, after string) {
		if strings.Contains(inside, "dir-key") || strings.Contains(inside, "dir-signing-key") || strings.Contains(inside, "fingerprint") {
			return // an authority may sign any value for its own fields
		}
		header := "dir-key-certificate-version 3\nfingerprint " + fp + "\ndir-key-expires 2090-01-02 03:04:05\n" + inside + "\n"
		certs, err := ParseKeyCerts(before + signTestKeyCert(t, header, signingKey, identityKey) + after)
		if err != nil {
			t.Fatalf("ParseKeyCerts: %v", err)
		}
		if len(certs) == 0 && inside == "" && len(after) < maxKeyCertBytes/2 {
			t.Fatal("unsigned text broke the certificate")
		}
		for _, c := range certs {
			if !c.SigningKey.Equal(&signingKey.PublicKey) || c.IdentityFingerprint != fp || c.Expires.Year() != 2090 {
				t.Fatalf("accepted a certificate that nobody signed: %+v", c)
			}
			if again, _ := ParseKeyCerts(c.Text); len(again) != 1 {
				t.Fatalf("certificate is not accepted a second time, as from the cache: %q", c.Text)
			}
		}
	})
}

func FuzzConsensusUnsignedText(f *testing.F) {
	const preamble = "network-status-version 3 microdesc\nvalid-after 2025-01-15 12:00:00\nvalid-until 2025-01-15 15:00:00\n" +
		"r TestRelay1 AAAAAAAAAAAAAAAAAAAAAAAAAAA 2025-01-15 11:30:00 1.2.3.4 9001 0\ns Exit\nw Bandwidth=5\nbandwidth-weights Wbd=1\n"
	text, certs := signConsensus(f, preamble, 5)
	want, err := ParseConsensus(text)
	if err != nil {
		f.Fatal(err)
	}
	signatures := strings.SplitAfter(text, "-----END SIGNATURE-----\n")

	// Seed: nothing added
	f.Add(uint8(0), "")

	// Seed: consensus items after the signed part
	f.Add(uint8(4), "r B AAAAAAAAAAAAAAAAAAAAAAAAAAA 2025-01-15 11:30:00 1.2.3.4 9001 0\nvalid-until 2099-01-01 00:00:00\n")

	// Seed: malformed signatures
	f.Add(uint8(1), "directory-signature \ndirectory-signature sha1 A B\n-----BEGIN SIGNATURE-----\n")

	f.Fuzz(func(t *testing.T, at uint8, added string) {
		// Put the text after one of the signatures.
		i := 1 + int(at)%(len(signatures)-1)
		text := strings.Join(signatures[:i], "") + added + "\n" + strings.Join(signatures[i:], "")
		if err := ValidateSignatures(text, certs); err != nil {
			t.Fatalf("unsigned text broke the signatures: %v", err)
		}
		got, err := ParseConsensus(text)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("unsigned text changed the consensus to %+v, %v", got, err)
		}
	})
}

func FuzzParseAuthorityDescriptorUnsignedText(f *testing.F) {
	key := fuzzKey(f)
	der := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	fingerprint := sha1.Sum(der)
	good, bad := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	goodB64, badB64 := base64.RawStdEncoding.EncodeToString(good), base64.RawStdEncoding.EncodeToString(bad)

	// Seed: a descriptor and nothing else
	f.Add("", "", "")

	// Seed: other keys before and after the signed part
	evil := "master-key-ed25519 " + badB64 + "\nntor-onion-key " + badB64 + "\n"
	f.Add(evil, "platform Tor\n", evil+"router-signature\n")

	// Seed: end of the signed part inside it
	f.Add("", "\r\nrouter-signature\n", "")

	f.Fuzz(func(t *testing.T, before, inside, after string) {
		if strings.Contains(inside, "-key") {
			return // an authority may sign any key as its own
		}
		signed := fmt.Sprintf("router a 1.2.3.4 443 0 80\nfingerprint %X\n%s\nmaster-key-ed25519 %s\nsigning-key\n%sntor-onion-key %s\nrouter-signature\n",
			fingerprint, inside, goodB64, rsaPublicKeyPEM(&key.PublicKey), goodB64)
		text := before + signed + rsaSignaturePEM(t, "SIGNATURE", key, []byte(signed)) + after
		info, ed25519ID, err := parseAuthorityDescriptor(text, fingerprint)
		if err != nil {
			if before+inside+after == "" {
				t.Fatalf("parseAuthorityDescriptor: %v", err)
			}
			return
		}
		if !bytes.Equal(info.NtorOnionKey[:], good) || !bytes.Equal(ed25519ID[:], good) || info.Address != "1.2.3.4" || info.ORPort != 443 {
			t.Fatalf("accepted fields that nobody signed: %+v, %x", info, ed25519ID)
		}
	})
}

func FuzzReadHTTPResponse(f *testing.F) {
	for _, response := range []string{
		// Seeds: ends given by a length, by chunks and by the end of the stream
		"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nA: b\r\n\r\n",
		"HTTP/1.0 200 OK\r\n\r\nhello",
		// Seeds: lengths that do not fit
		"HTTP/1.0 200 OK\r\nContent-Length: 99999999999\r\n\r\nhello",
		"HTTP/1.0 200 OK\r\nContent-Length: -1\r\n\r\nhello",
		// Seeds: other statuses
		"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx",
		"HTTP/1.0 404 Not found\r\n\r\n",
	} {
		f.Add([]byte(response), uint16(64))
		f.Add([]byte(response), uint16(4)) // shorter than "hello"
	}

	f.Fuzz(func(t *testing.T, response []byte, limit uint16) {
		body, err := readHTTPResponse(bufio.NewReader(bytes.NewReader(response)), "/", int(limit))
		if err == nil && (len(body) > int(limit) || len(body) > len(response)) {
			t.Fatalf("got a body of %d bytes from %d bytes with limit %d", len(body), len(response), limit)
		}
	})
}
