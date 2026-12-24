package directory

import (
	"bufio"
	"crypto"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/big"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

func TestBootstrapCircuitUnreachable(t *testing.T) {
	auth := &DirAuthority{Nickname: "unreachable", Address: "127.0.0.1", ORPort: 1, Fingerprint: [20]byte{1}} // Nobody listens there
	for _, logger := range []*slog.Logger{nil, slog.Default()} {
		_, _, err := BootstrapCircuit(auth, false, logger)
		if err == nil || !strings.Contains(err.Error(), "handshake with unreachable (127.0.0.1:1)") {
			t.Errorf("got error %v, want one with the authority and its address", err)
		}
	}
}

// serveLinkIdentity starts a TLS server that proves the given Ed25519 identity, and the
// RSA identity if it is not nil, in a CERTS cell and then hangs up. It returns the server's
// port.
func serveLinkIdentity(t *testing.T, identity ed25519.PrivateKey, rsaIdentity *rsa.PrivateKey) uint16 {
	t.Helper()
	signingPub, signing, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	tlsCert, err := x509.CreateCertificate(crand.Reader, template, template, signingPub, signing)
	if err != nil {
		t.Fatal(err)
	}

	// torCert builds a certificate in the format of cert-spec section 2.1.
	torCert := func(certType, keyType uint8, key []byte, signer ed25519.PrivateKey) []byte {
		c := []byte{1, certType}
		c = binary.BigEndian.AppendUint32(c, uint32(time.Now().Add(2*time.Hour).Unix()/3600))
		c = append(append(c, keyType), key...)
		c = append(c, 1, 0, 32, 4, 0) // one extension: the signing key
		c = append(c, signer.Public().(ed25519.PublicKey)...)
		c = append(c, ed25519.Sign(signer, c)...)
		return append(binary.BigEndian.AppendUint16([]byte{certType}, uint16(len(c))), c...)
	}
	tlsHash := sha256.Sum256(tlsCert)
	certs := append([]byte{2}, torCert(4, 1, signingPub, identity)...)
	certs = append(certs, torCert(5, 3, tlsHash[:], signing)...)
	if rsaIdentity != nil {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
		own, err := x509.CreateCertificate(crand.Reader, template, template, &rsaIdentity.PublicKey, rsaIdentity)
		if err != nil {
			t.Fatal(err)
		}
		cross := binary.BigEndian.AppendUint32([]byte(identity.Public().(ed25519.PublicKey)), uint32(time.Now().Add(2*time.Hour).Unix()/3600))
		hash := sha256.Sum256(append([]byte("Tor TLS RSA/Ed25519 cross-certificate"), cross...))
		sig, err := rsa.SignPKCS1v15(nil, rsaIdentity, crypto.Hash(0), hash[:])
		if err != nil {
			t.Fatal(err)
		}
		cross = append(append(cross, byte(len(sig))), sig...)
		certs[0] += 2
		certs = append(append(binary.BigEndian.AppendUint16(append(certs, 2), uint16(len(own))), own...), 7)
		certs = append(binary.BigEndian.AppendUint16(certs, uint16(len(cross))), cross...)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{tlsCert}, PrivateKey: signing}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if _, err := cell.NewReader(bufio.NewReader(conn)).ReadVersionsCell(); err != nil {
			return
		}
		w := cell.NewWriter(conn)
		_ = w.WriteCell(cell.NewVersionsCell([]uint16{4, 5}))
		_ = w.WriteCell(cell.NewVarCell(0, cell.CmdCerts, certs))
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

// TestBootstrapCircuitChecksIdentity checks that the client creates a circuit only with
// the relay that has the authority's fingerprint. Nothing else protects that circuit.
func TestBootstrapCircuitChecksIdentity(t *testing.T) {
	_, ed25519Key, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newKey := func() *rsa.PrivateKey {
		key, err := rsa.GenerateKey(crand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	authority := newKey()
	fingerprint := sha1.Sum(x509.MarshalPKCS1PublicKey(&authority.PublicKey))

	for _, tt := range []struct {
		name    string
		key     *rsa.PrivateKey
		wantErr string
	}{
		{"authority", authority, "read AUTH_CHALLENGE"}, // past the check; the test server stops there
		{"impostor", newKey(), "has another RSA identity"},
		{"no RSA identity", nil, "does not prove its RSA identity"},
	} {
		for _, overIPv6 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, over IPv6: %v", tt.name, overIPv6), func(t *testing.T) {
				port := serveLinkIdentity(t, ed25519Key, tt.key)
				// Nobody listens at the address that is not to be used.
				auth := &DirAuthority{Nickname: "test", Fingerprint: fingerprint, Address: "127.0.0.1", ORPort: port, IPv6: netip.MustParseAddrPort("127.0.0.1:1")}
				if overIPv6 {
					auth.ORPort, auth.IPv6 = 1, netip.AddrPortFrom(auth.IPv6.Addr(), port)
				}
				_, _, err := BootstrapCircuit(auth, overIPv6, slog.Default())
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("got error %v, want one containing %q", err, tt.wantErr)
				}
			})
		}
	}
}

func TestBootstrapCircuitIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	// Shuffle authorities to spread load
	auths := make([]DirAuthority, len(DirAuthorities))
	copy(auths, DirAuthorities)
	rand.Shuffle(len(auths), func(i, j int) { auths[i], auths[j] = auths[j], auths[i] })

	var lastErr error
	for _, auth := range auths {
		auth := auth
		t.Logf("trying authority %s (%s:%d)", auth.Nickname, auth.Address, auth.ORPort)

		circ, l, err := BootstrapCircuit(&auth, false, slog.Default())
		if err != nil {
			t.Logf("  BootstrapCircuit failed: %v", err)
			lastErr = err
			continue
		}

		if circ.ID == 0 {
			_ = circ.Destroy()
			_ = l.Close()
			t.Fatal("circuit ID is 0")
		}
		t.Logf("  circuit ID: 0x%08x", circ.ID)

		// Cleanup
		if err := circ.Destroy(); err != nil {
			t.Logf("  destroy circuit: %v", err)
		}
		if err := l.Close(); err != nil {
			t.Logf("  close link: %v", err)
		}

		t.Logf("  success with authority %s", auth.Nickname)
		return
	}

	t.Fatalf("all authorities unreachable; last error: %v", lastErr)
}
