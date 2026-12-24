package onion

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// testLinkSpecs is a link specifier block with an IPv4 address and an RSA identity.
func testLinkSpecs(lastOctet byte) []byte {
	block := []byte{2, 0x00, 6, 192, 0, 2, lastOctet, 0x23, 0x29, 0x02, 20}
	return append(block, make([]byte, 20)...)
}

// testSigner signs the certificates of the introduction points.
var testSigner = ed25519.NewKeyFromSeed(make([]byte, 32))

var testSigningKey = [32]byte(testSigner.Public().(ed25519.PublicKey))

// testCert is an Ed25519 certificate for a key filled with b.
func testCert(certType, b byte) string {
	return simPEM(testSimCert(certType, b))
}

func testSimCert(certType, b byte) simCert {
	return simCert{
		certType: certType,
		expires:  time.Now().Add(time.Hour),
		key:      bytes.Repeat([]byte{b}, 32),
		exts:     signedWith(testSigningKey[:]),
		sign:     func(msg []byte) []byte { return ed25519.Sign(testSigner, msg) },
	}
}

// testIntroPoint is a well-formed introduction point at 192.0.2.<lastOctet>.
func testIntroPoint(lastOctet byte) string {
	key := make([]byte, 32)
	key[0] = lastOctet
	b64 := base64.StdEncoding.EncodeToString(key)
	return "introduction-point " + base64.StdEncoding.EncodeToString(testLinkSpecs(lastOctet)) + "\n" +
		"onion-key ntor " + b64 + "\n" +
		"auth-key\n" + testCert(0x09, lastOctet) +
		"enc-key ntor " + b64 + "\n" +
		"enc-key-cert\n" + testCert(0x0b, lastOctet)
}

func TestParseIntroPoints(t *testing.T) {
	// Create test keys.
	linkSpec := testLinkSpecs(1)
	onionKey := make([]byte, 32)
	onionKey[0] = 0xAA
	encKey := make([]byte, 32)
	encKey[0] = 0xBB

	text := "introduction-point " + base64.StdEncoding.EncodeToString(linkSpec) + "\n" +
		"onion-key ntor " + base64.RawStdEncoding.EncodeToString(onionKey) + "\n" +
		"auth-key\n" + testCert(0x09, 0xCC) +
		"enc-key ntor " + base64.RawStdEncoding.EncodeToString(encKey) + "\n" +
		"enc-key-cert\n" + testCert(0x0b, 0xDD)

	points, err := parseIntroPoints(text, testSigningKey)
	if err != nil {
		t.Fatalf("parseIntroPoints: %v", err)
	}
	if len(points) != 1 {
		t.Fatalf("expected 1 intro point, got %d", len(points))
	}

	p := points[0]
	if p.OnionKey[0] != 0xAA {
		t.Fatalf("onion key: got 0x%02x, want 0xAA", p.OnionKey[0])
	}
	if p.EncKey[0] != 0xBB {
		t.Fatalf("enc key: got 0x%02x, want 0xBB", p.EncKey[0])
	}
	if len(p.AuthKeyCert) == 0 {
		t.Fatal("expected auth-key cert")
	}
	if p.AuthKey[0] != 0xCC {
		t.Fatalf("auth key: got 0x%02x, want 0xCC", p.AuthKey[0])
	}
	if len(p.LinkSpecifiers) == 0 {
		t.Fatal("expected link specifiers")
	}
}

func TestParseIntroPointsMultiple(t *testing.T) {
	text := testIntroPoint(1) + testIntroPoint(2) + testIntroPoint(3)

	points, err := parseIntroPoints(text, testSigningKey)
	if err != nil {
		t.Fatalf("parseIntroPoints: %v", err)
	}
	if len(points) != 3 {
		t.Fatalf("expected 3 intro points, got %d", len(points))
	}
}

func TestParseIntroPointsEmpty(t *testing.T) {
	points, err := parseIntroPoints("", testSigningKey)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(points) != 0 {
		t.Fatalf("expected 0 intro points, got %d", len(points))
	}
}

func TestParseIntroPointsSkipsMalformed(t *testing.T) {
	good := testIntroPoint(9)
	replaceLine := func(prefix, with string) string {
		lines := strings.SplitAfter(good, "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, prefix) {
				lines[i] = with
				return strings.Join(lines, "")
			}
		}
		t.Fatalf("no line starts with %q", prefix)
		return ""
	}
	// withSpecs changes the link specifiers, and withCert one of the certificates.
	withSpecs := func(specs ...[]byte) string {
		return replaceLine("introduction-point ", "introduction-point "+base64.StdEncoding.EncodeToString(slices.Concat(specs...))+"\n")
	}
	withCert := func(certType byte, alter func(c *simCert)) string {
		c := testSimCert(certType, 9)
		alter(&c)
		return strings.Replace(good, testCert(certType, 9), simPEM(c), 1)
	}
	_, other := simKey(t)
	unsigned := func(c *simCert) { c.sign = func(msg []byte) []byte { return ed25519.Sign(other, msg) } }
	expired := func(c *simCert) { c.expires = time.Now().Add(-2 * time.Hour) }
	otherKey := func(c *simCert) {
		unsigned(c)
		c.exts = signedWith(other.Public().(ed25519.PublicKey))
	}

	tests := map[string]string{
		"link specifiers not base64":  replaceLine("introduction-point ", "introduction-point !!!\n"),
		"link specifiers truncated":   replaceLine("introduction-point ", "introduction-point AgAGCgAAASMp\n"),
		"link specifiers, no address": withSpecs([]byte{1, 0x02, 20}, make([]byte, 20)),
		"link specifiers, bad length": withSpecs([]byte{3}, testLinkSpecs(9)[1:], []byte{3, 2, 0, 0}),
		"link specifiers, more after": withSpecs(testLinkSpecs(9), []byte{0}),
		"onion-key not base64":        replaceLine("onion-key ", "onion-key ntor !!!\n"),
		"onion-key too short":         replaceLine("onion-key ", "onion-key ntor AAAA\n"),
		"onion-key missing":           replaceLine("onion-key ", ""),
		"auth-key missing":            replaceLine("auth-key", ""),
		"auth-key truncated":          strings.Replace(good, testCert(0x09, 9), "-----BEGIN ED25519 CERT-----\nAQkA\n-----END ED25519 CERT-----\n", 1),
		"auth-key unterminated":       strings.Replace(good, "-----END ED25519 CERT-----\n", "", 2),
		"auth-key cert not base64":    strings.Replace(good, testCert(0x09, 9), "-----BEGIN ED25519 CERT-----\n!!!\n-----END ED25519 CERT-----\n", 1),
		"auth-key of another type":    withCert(0x09, func(c *simCert) { c.certType = 0x0b }),
		"auth-key expired":            withCert(0x09, expired),
		"auth-key not signed":         withCert(0x09, unsigned),
		"auth-key signed by another":  withCert(0x09, otherKey),
		"auth-key twice":              good + "auth-key\n" + testCert(0x09, 9),
		"enc-key-cert of other type":  withCert(0x0b, func(c *simCert) { c.certType = 0x09 }),
		"enc-key-cert expired":        withCert(0x0b, expired),
		"enc-key-cert not signed":     withCert(0x0b, unsigned),
		"enc-key-cert by another":     withCert(0x0b, otherKey),
		"enc-key-cert twice":          good + "enc-key-cert\n" + testCert(0x0b, 9),
		"enc-key-cert missing":        strings.Replace(good, "enc-key-cert\n"+testCert(0x0b, 9), "", 1),
		"enc-key-cert is empty":       strings.Replace(good, testCert(0x0b, 9), "", 1),
		"enc-key-cert unterminated":   strings.TrimSuffix(good, "-----END ED25519 CERT-----\n"),
		"enc-key-cert not base64":     strings.Replace(good, testCert(0x0b, 9), "-----BEGIN ED25519 CERT-----\n!!!\n-----END ED25519 CERT-----\n", 1),
		"enc-key not base64":          replaceLine("enc-key ", "enc-key ntor !!!\n"),
		"enc-key missing":             replaceLine("enc-key ", ""),
		"nothing but the first line":  strings.SplitAfter(good, "\n")[0],
	}
	for name, bad := range tests {
		t.Run(name, func(t *testing.T) {
			points, err := parseIntroPoints("create2-formats 2\n"+testIntroPoint(1)+bad+testIntroPoint(2), testSigningKey)
			if err != nil {
				t.Fatalf("parseIntroPoints: %v", err)
			}
			if len(points) != 2 {
				t.Fatalf("got %d intro points, want the 2 good ones", len(points))
			}
			for i, p := range points {
				want := byte(i + 1)
				if p.OnionKey[0] != want || p.AuthKey[0] != want || p.EncKey[0] != want {
					t.Errorf("intro point %d has keys %x, %x, %x, want %x", i, p.OnionKey[0], p.AuthKey[0], p.EncKey[0], want)
				}
			}

			if _, err := parseIntroPoints("create2-formats 2\n"+bad, testSigningKey); err == nil {
				t.Error("expected an error when no introduction point is usable")
			}
		})
	}
}

// TestDescriptorHostileSize checks that parsing takes work in proportion to the
// size of the text, which an onion service chooses. Memory allocated stands in for
// work, because it does not depend on how busy the machine is.
func TestDescriptorHostileSize(t *testing.T) {
	const size = 128 * 1024
	const maxPerByte = 100
	fill := func(unit string) string { return strings.Repeat(unit, size/len(unit)) }
	const begin, end = "-----BEGIN ED25519 CERT-----\n", "-----END ED25519 CERT-----\n"
	first, _, _ := strings.Cut(testIntroPoint(1), "\n")
	first += "\n"

	outer := func(text string) { _, _ = parseSignedDescriptor(text) }
	middle := func(text string) { _, _ = parseFirstLayerPlaintext(text) }
	authorized := func(text string) { _, _, _ = parseAuthClients(text) }
	inner := func(text string) { _, _ = parseIntroPoints(text, testSigningKey) }
	tests := []struct {
		name  string
		parse func(string)
		text  string
	}{
		{"outer layer ended repeatedly", outer, "-----BEGIN MESSAGE-----\n" + fill("AAAA\n") + fill("-----END MESSAGE-----\n")},
		{"middle layer ended repeatedly", middle, "-----BEGIN MESSAGE-----\n" + fill("AAAA\n") + fill("-----END MESSAGE-----\n")},
		{"clients that are let in", authorized, fill("auth-client " + strings.Repeat("A", 11) + " " + strings.Repeat("A", 22) + " " + strings.Repeat("A", 22) + "\n")},
		{"words", authorized, fill("a ")},
		{"auth-key with no end", inner, first + fill("auth-key\n"+begin)},
		{"auth-key with an end after all of them", inner, first + fill("auth-key\n"+begin) + end},
		{"enc-key-cert with no end", inner, first + fill("enc-key-cert\n"+begin)},
		{"enc-key-cert with an end after all of them", inner, first + fill("enc-key-cert\n"+begin) + end},
		{"certificates in full", inner, first + fill("auth-key\n"+testCert(0x09, 1))},
		{"introduction points", inner, fill(introPointPrefix + "\n")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			tc.parse(tc.text)
			runtime.ReadMemStats(&after)
			if perByte := (after.TotalAlloc - before.TotalAlloc) / uint64(len(tc.text)); perByte > maxPerByte {
				t.Errorf("allocated %d bytes for each byte of text, want at most %d", perByte, maxPerByte)
			}
		})
	}
}

func TestParseIntroPointsLimit(t *testing.T) {
	var text strings.Builder
	for i := range 20 {
		text.WriteString(testIntroPoint(byte(i + 1)))
	}
	// Malformed introduction points do not count.
	text.WriteString("introduction-point !!!\n")

	points, err := parseIntroPoints(text.String(), testSigningKey)
	if err != nil {
		t.Fatalf("20 intro points: %v", err)
	}
	if len(points) != 20 {
		t.Fatalf("got %d intro points, want 20", len(points))
	}

	text.WriteString(testIntroPoint(21))
	if points, err := parseIntroPoints(text.String(), testSigningKey); err == nil {
		t.Fatalf("accepted a descriptor with %d intro points", len(points))
	}
}

func TestParseLinkSpecifiers(t *testing.T) {
	// Build a link specifier block: NSPEC=2, IPv4 + RSA identity
	data := []byte{
		0x02,       // NSPEC = 2
		0x00, 0x06, // LSTYPE=IPv4, LSLEN=6
		192, 168, 1, 1, // IP
		0x01, 0xBB, // port 443
		0x02, 0x14, // LSTYPE=RSA, LSLEN=20
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
		11, 12, 13, 14, 15, 16, 17, 18, 19, 20, // identity
	}

	specs, err := ParseLinkSpecifiers(data)
	if err != nil {
		t.Fatalf("ParseLinkSpecifiers: %v", err)
	}
	if specs.Address != "192.168.1.1" {
		t.Errorf("address: got %q, want 192.168.1.1", specs.Address)
	}
	if specs.ORPort != 443 {
		t.Errorf("port: got %d, want 443", specs.ORPort)
	}
	if specs.Identity[0] != 1 || specs.Identity[19] != 20 {
		t.Errorf("identity mismatch")
	}
}

func TestParseLinkSpecifiersPrefersIPv4(t *testing.T) {
	ipv4 := []byte{0x00, 6, 192, 0, 2, 1, 0x23, 0x29} // 192.0.2.1:9001
	ipv6 := []byte{0x01, 18, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01, 0xBB}

	tests := []struct {
		name     string
		specs    [][]byte
		wantAddr string
		wantPort uint16
	}{
		{"IPv4 first", [][]byte{ipv4, ipv6}, "192.0.2.1", 9001},
		{"IPv6 first", [][]byte{ipv6, ipv4}, "192.0.2.1", 9001},
		{"IPv6 only", [][]byte{ipv6}, "2001:db8::1", 443},
		{"two of IPv4", [][]byte{ipv4, {0x00, 6, 192, 0, 2, 2, 0, 80}}, "192.0.2.1", 9001},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := []byte{byte(len(tt.specs))}
			for _, spec := range tt.specs {
				data = append(data, spec...)
			}
			specs, err := ParseLinkSpecifiers(data)
			if err != nil {
				t.Fatalf("ParseLinkSpecifiers: %v", err)
			}
			if specs.Address != tt.wantAddr || specs.ORPort != tt.wantPort {
				t.Errorf("got %s port %d, want %s port %d", specs.Address, specs.ORPort, tt.wantAddr, tt.wantPort)
			}
		})
	}
}

func TestParseLinkSpecifiersNoAddress(t *testing.T) {
	// Only RSA identity, no IPv4/IPv6
	data := []byte{0x01, 0x02, 0x14}
	data = append(data, make([]byte, 20)...)
	_, err := ParseLinkSpecifiers(data)
	if err == nil {
		t.Fatal("expected error for missing address")
	}
}

func TestParseFirstLayerPlaintext(t *testing.T) {
	innerBlob := []byte("encrypted-inner-data")
	b64 := base64.StdEncoding.EncodeToString(innerBlob)

	text := "desc-auth-type x25519\n" +
		"desc-auth-ephemeral-key AAAA\n" +
		"auth-client AAAA BBBB CCCC\n" +
		"encrypted\n" +
		"-----BEGIN MESSAGE-----\n" +
		b64 + "\n" +
		"-----END MESSAGE-----\n"

	result, err := parseFirstLayerPlaintext(text)
	if err != nil {
		t.Fatalf("parseFirstLayerPlaintext: %v", err)
	}
	if string(result) != string(innerBlob) {
		t.Fatalf("got %q, want %q", result, innerBlob)
	}
}
