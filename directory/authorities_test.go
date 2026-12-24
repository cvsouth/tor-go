package directory

import (
	"bytes"
	"crypto"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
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
		if auth.DirPort == 0 {
			t.Fatalf("%s: DirPort is 0", auth.Nickname)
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

func TestDirAuthorityDirAddr(t *testing.T) {
	tests := []struct {
		nickname string
		expected string
	}{
		{"moria1", "128.31.0.39:9231"},
		{"tor26", "217.196.147.77:80"},
		{"sekhmet", "204.13.164.118:80"},
		{"maatuska", "91.223.231.13:443"},
	}
	for _, tt := range tests {
		for i := range DirAuthorities {
			if DirAuthorities[i].Nickname == tt.nickname {
				got := DirAuthorities[i].DirAddr()
				if got != tt.expected {
					t.Errorf("%s: DirAddr() = %q, want %q", tt.nickname, got, tt.expected)
				}
				break
			}
		}
	}
}

func TestDirAuthoritiesEd25519IDZero(t *testing.T) {
	var zero [32]byte
	for _, auth := range DirAuthorities {
		if auth.Ed25519ID != zero {
			t.Fatalf("%s: Ed25519ID should be zero until FetchAuthorityDescriptor sets it", auth.Nickname)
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

func TestFetchAuthorityDescriptorIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	// Shuffle authorities so we don't always hit the same one first
	auths := make([]DirAuthority, len(DirAuthorities))
	copy(auths, DirAuthorities)
	rand.Shuffle(len(auths), func(i, j int) { auths[i], auths[j] = auths[j], auths[i] })

	var lastErr error
	for _, auth := range auths {
		auth := auth
		info, err := FetchAuthorityDescriptor(&auth)
		if err != nil {
			t.Logf("authority %s failed: %v", auth.Nickname, err)
			lastErr = err
			continue
		}

		// Verify key is non-zero
		var zero [32]byte
		if info.NtorOnionKey == zero {
			t.Fatalf("authority %s returned zero ntor key", auth.Nickname)
		}

		t.Logf("authority %s returned ntor key: %x", auth.Nickname, info.NtorOnionKey)
		return // success
	}

	t.Fatalf("all authorities unreachable; last error: %v", lastErr)
}

func testAuthFromServer(ts *httptest.Server) *DirAuthority {
	// Parse the test server's host:port into a DirAuthority
	addr := ts.Listener.Addr().String()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		panic("testAuthFromServer: failed to split host:port: " + err.Error())
	}
	port, err2 := strconv.ParseUint(portStr, 10, 16)
	if err2 != nil {
		panic("testAuthFromServer: failed to parse port: " + err2.Error())
	}
	return &DirAuthority{
		Nickname: "test-auth",
		Address:  host,
		DirPort:  uint16(port),
	}
}

// buildAuthorityDescriptor returns a server descriptor signed by a new relay
// identity key, with that key's fingerprint.
func buildAuthorityDescriptor(t *testing.T, onionKey, ed25519ID [32]byte) (string, [20]byte) {
	t.Helper()
	key, err := rsa.GenerateKey(crand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	fingerprint := sha1.Sum(der)
	signed := fmt.Sprintf("router test 127.0.0.1 9001 0 0\nmaster-key-ed25519 %s\nfingerprint %X\nsigning-key\n%sntor-onion-key %s\nrouter-signature\n",
		base64.RawStdEncoding.EncodeToString(ed25519ID[:]), fingerprint,
		pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}),
		base64.RawStdEncoding.EncodeToString(onionKey[:]))
	digest := sha1.Sum([]byte(signed))
	sig, err := rsa.SignPKCS1v15(crand.Reader, key, crypto.Hash(0), digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + string(pem.EncodeToMemory(&pem.Block{Type: "SIGNATURE", Bytes: sig})), fingerprint
}

// serveDescriptor returns an authority with the given fingerprint whose DirPort
// answers with body.
func serveDescriptor(t *testing.T, body string, fingerprint [20]byte) *DirAuthority {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	auth := testAuthFromServer(ts)
	auth.Fingerprint = fingerprint
	return auth
}

func TestFetchAuthorityDescriptorPinnedIdentity(t *testing.T) {
	onionKey, ed25519ID := [32]byte{1}, [32]byte{2}
	desc, fingerprint := buildAuthorityDescriptor(t, onionKey, ed25519ID)

	auth := serveDescriptor(t, desc, fingerprint)
	info, err := FetchAuthorityDescriptor(auth)
	if err != nil {
		t.Fatalf("genuine descriptor rejected: %v", err)
	}
	if info.NodeID != fingerprint || info.NtorOnionKey != onionKey {
		t.Fatalf("got NodeID %x, onion key %x", info.NodeID, info.NtorOnionKey)
	}
	if auth.Ed25519ID != ed25519ID {
		t.Fatalf("Ed25519ID = %x, want %x", auth.Ed25519ID, ed25519ID)
	}

	// An Ed25519 identity the caller already pinned is not replaced.
	auth.Ed25519ID = [32]byte{3}
	if _, err := FetchAuthorityDescriptor(auth); err != nil {
		t.Fatal(err)
	}
	if auth.Ed25519ID != ([32]byte{3}) {
		t.Fatalf("existing Ed25519ID was replaced with %x", auth.Ed25519ID)
	}
}

// TestFetchAuthorityDescriptorRequest compares the request, which is not encrypted,
// with what C Tor sends when a relay asks a directory port.
func TestFetchAuthorityDescriptorRequest(t *testing.T) {
	desc, fingerprint := buildAuthorityDescriptor(t, [32]byte{1}, [32]byte{2})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		request := make([]byte, 0, 1024)
		for !bytes.HasSuffix(request, []byte("\r\n\r\n")) {
			n, err := conn.Read(request[len(request):cap(request)])
			if err != nil {
				break
			}
			request = request[:len(request)+n]
		}
		got <- string(request)
		_, _ = conn.Write([]byte("HTTP/1.0 200 OK\r\n\r\n" + desc))
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	auth := &DirAuthority{Nickname: "test", Address: "127.0.0.1", DirPort: uint16(port), Fingerprint: fingerprint}
	if _, err := FetchAuthorityDescriptor(auth); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("GET /tor/server/authority HTTP/1.0\r\nHost: 127.0.0.1:%d\r\n"+
		"Accept-Encoding: deflate, gzip, identity\r\n\r\n", port)
	if request := <-got; request != want {
		t.Errorf("client sent\n%q, want\n%q", request, want)
	}
}

// TestFetchAuthorityDescriptorImpostor serves a valid descriptor that an
// on-path attacker has made with a relay identity of their own.
func TestFetchAuthorityDescriptorImpostor(t *testing.T) {
	desc, _ := buildAuthorityDescriptor(t, [32]byte{1}, [32]byte{2})
	auth := serveDescriptor(t, desc, DirAuthorities[0].Fingerprint)
	if _, err := FetchAuthorityDescriptor(auth); err == nil || !strings.Contains(err.Error(), "relay identity") {
		t.Fatalf("expected a relay identity error, got: %v", err)
	}
	if auth.Ed25519ID != ([32]byte{}) {
		t.Fatal("Ed25519ID was taken from a rejected descriptor")
	}
}

// TestFetchAuthorityDescriptorUnsignedText adds lines to a genuine descriptor
// outside the part its signature covers. They must never be used.
func TestFetchAuthorityDescriptorUnsignedText(t *testing.T) {
	onionKey, ed25519ID := [32]byte{1}, [32]byte{2}
	desc, fingerprint := buildAuthorityDescriptor(t, onionKey, ed25519ID)
	evil := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	evil = "master-key-ed25519 " + evil + "\nntor-onion-key " + evil + "\n"
	tail := evil + desc[strings.Index(desc, "router-signature\n"):]

	for name, body := range map[string]string{
		"before":           evil + desc,
		"after":            desc + evil,
		"second signature": desc + tail,
		"crlf":             strings.Replace(desc, "router-signature\n", "router-signature\r\n", 1) + tail,
	} {
		t.Run(name, func(t *testing.T) {
			auth := serveDescriptor(t, body, fingerprint)
			info, err := FetchAuthorityDescriptor(auth)
			if err != nil {
				return // refusing the whole response is fine too
			}
			if info.NtorOnionKey != onionKey {
				t.Errorf("used unsigned onion key %x", info.NtorOnionKey)
			}
			if auth.Ed25519ID != ed25519ID {
				t.Errorf("used unsigned Ed25519 identity %x", auth.Ed25519ID)
			}
		})
	}
}

func TestFetchAuthorityDescriptorHTTPError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	auth := testAuthFromServer(ts)
	_, err := FetchAuthorityDescriptor(auth)
	if err == nil {
		t.Fatal("expected error for HTTP 500")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("expected HTTP 500 in error, got: %v", err)
	}
}

func TestFetchAuthorityDescriptorMissingNtorKey(t *testing.T) {
	// Serve a descriptor that's missing the ntor-onion-key line.
	// Fingerprint must be 20 hex bytes (40 chars) with spaces every 4 chars.
	body := "router test 127.0.0.1 9001 0 0\nfingerprint AAAA BBBB CCCC DDDD EEEE FFFF 0000 1111 2222 3333\nrouter-signature\n"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()

	auth := testAuthFromServer(ts)
	_, err := FetchAuthorityDescriptor(auth)
	if err == nil {
		t.Fatal("expected error for missing ntor key")
	}
	if !strings.Contains(err.Error(), "ntor-onion-key") {
		t.Fatalf("expected ntor-onion-key error, got: %v", err)
	}
}

func TestFetchAuthorityDescriptorEmptyBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	auth := testAuthFromServer(ts)
	_, err := FetchAuthorityDescriptor(auth)
	if err == nil {
		t.Fatal("expected error for empty body")
	}
	errMsg := err.Error()
	if !strings.Contains(errMsg, auth.Nickname) || !strings.Contains(errMsg, "parse") {
		t.Fatalf("expected error to contain both authority nickname %q and 'parse', got: %v", auth.Nickname, err)
	}
}

func TestFetchAuthorityDescriptorConnectionRefused(t *testing.T) {
	auth := &DirAuthority{
		Nickname: "test-refused",
		Address:  "127.0.0.1", // localhost port 1 — instant ECONNREFUSED
		DirPort:  1,
	}
	_, err := FetchAuthorityDescriptor(auth)
	if err == nil {
		t.Fatal("expected error for unreachable authority")
	}
	if !strings.Contains(err.Error(), "test-refused") {
		t.Fatalf("expected authority nickname %q in error, got: %v", "test-refused", err)
	}
}

func TestFetchAuthorityDescriptorRejectRedirect(t *testing.T) {
	// Verify that FetchAuthorityDescriptor does not follow HTTP redirects (anti-SSRF).
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("should not reach here"))
	}))
	defer redirectTarget.Close()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusMovedPermanently)
	}))
	defer ts.Close()

	auth := testAuthFromServer(ts)
	_, err := FetchAuthorityDescriptor(auth)
	if err == nil {
		t.Fatal("expected error for redirect response")
	}
	if !strings.Contains(err.Error(), "HTTP 301") {
		t.Fatalf("expected HTTP 301 in error, got: %v", err)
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
