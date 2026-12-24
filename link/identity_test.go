package link

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

// The certificates for the RSA identity of a relay in a private test network, as C Tor
// 0.4.9.18 sent them at ctorTime, and the identities in its fingerprint files.
const (
	ctorCert2 = "MIIBvjCCASegAwIBAgIJAMWhYb7JEyJrMA0GCSqGSIb3DQEBCwUAMCExHzAdBgNVBAMMFnd3dy5wZm93aXNrbHZj" +
		"c2RyZC5jb20wHhcNMjYxMjExMDAwMDAwWhcNMjcxMjExMDAwMDAwWjAhMR8wHQYDVQQDDBZ3d3cucGZvd2lza2x2Y3NkcmQu" +
		"Y29tMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDMRICAZBBoqv1JeoJcPiCPSJ7Aqjx6IH7wHls5kRCieFEHFSuW56Mc" +
		"paTi4DH6K8lOj5nIepyqJmj5QoSQyEDC0zNzduhtX1CSpqTNe6/0ac8HeJLIBclp2ADmoaM3rboJ3Yc28fPq9cYKDRC92obT" +
		"zaEAD8iXneQFfnT7nTCA/QIDAQABMA0GCSqGSIb3DQEBCwUAA4GBAMDPKANWAdbBJ6MTH390CGI7aeZFNn2lSh65ej8Kaii5" +
		"ZuEk3Drj1nN/bNAhLT9bUjoL/0hJG6Cbfphntxk/m3jUy0MZKX/BqG9h1Xiro+LhqIkHZJvyE4hI1E3lf/3mYNDGrJlEcXVV" +
		"Wq6F8z4OpNpCbHoknEM15XRjFpGeF9rC"
	ctorCert7 = "pxs9z3cE7sjSffPfdzLLO8hs8PkGCWa0fmGq1oZjCXgAB6/jgHYwrOocu5HIxFxoaNFXIlNPJDWUUM2F98z9iW4/" +
		"dw8HQqiLYCoryl9YXMycolloZAAIMH9/mM92orWSMP6aRIe4PjLaotGhPr5+msbIqMQw/qWEqQntlMc8DCWZtHmCKDQMGwPJ" +
		"XmM9H7aO6IgWh5wjbOBClqPHFuvpFQ/JCZx8"
	ctorRSA     = "a26e7578e9d0441bb80263c53024b95bc4063c51"
	ctorEd25519 = "a71b3dcf7704eec8d27df3df7732cb3bc86cf0f9060966b47e61aad686630978"
)

var ctorTime = time.Unix(1798073422, 0)

// ctorCerts returns the payload of a CERTS cell with these certificates, and the
// Ed25519 identity that they are for.
func ctorCerts(t testing.TB) (payload, ed25519ID []byte) {
	t.Helper()
	cert2, err2 := base64.StdEncoding.DecodeString(ctorCert2)
	cert7, err7 := base64.StdEncoding.DecodeString(ctorCert7)
	ed25519ID, err := hex.DecodeString(ctorEd25519)
	if err2 != nil || err7 != nil || err != nil {
		t.Fatal(err2, err7, err)
	}
	return buildCertsPayload([]certEntry{{2, cert2}, {7, cert7}}), ed25519ID
}

func TestRSAIdentityOfCTor(t *testing.T) {
	payload, ed25519ID := ctorCerts(t)
	id, err := rsaIdentity(payload, ed25519ID, ctorTime)
	if err != nil || hex.EncodeToString(id[:]) != ctorRSA {
		t.Errorf("got %x (%v), want %s", id, err, ctorRSA)
	}
}

func newRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func rsaID(key *rsa.PrivateKey) [20]byte {
	return sha1.Sum(x509.MarshalPKCS1PublicKey(&key.PublicKey))
}

// buildRSAIdentityCert makes a certificate of type 2.
func buildRSAIdentityCert(t *testing.T, key crypto.PublicKey, signer crypto.Signer, from, until time.Time) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: from, NotAfter: until}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key, signer)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// buildCrossCert makes a certificate of type 7.
func buildCrossCert(t *testing.T, ed25519ID []byte, expires time.Time, context string, signer *rsa.PrivateKey) []byte {
	t.Helper()
	signed := binary.BigEndian.AppendUint32(slices.Clone(ed25519ID), uint32(expires.Unix()/3600))
	digest := sha256.Sum256(append([]byte(context), signed...))
	signature, err := rsa.SignPKCS1v15(nil, signer, crypto.Hash(0), digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return slices.Concat(signed, []byte{byte(len(signature))}, signature)
}

const crossCertContext = "Tor TLS RSA/Ed25519 cross-certificate"

// TestRSAIdentity checks which certificates prove an RSA identity.
func TestRSAIdentity(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Now()
	ed25519ID, otherEd25519ID := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	key, other, long := newRSAKey(t, 1024), newRSAKey(t, 1024), newRSAKey(t, 1536)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	identity := func(from, until time.Duration) []byte {
		return buildRSAIdentityCert(t, &key.PublicKey, key, now.Add(from), now.Add(until))
	}
	signedWith := func(public crypto.PublicKey, signer crypto.Signer) []byte {
		return buildRSAIdentityCert(t, public, signer, now.Add(-day), now.Add(day))
	}
	cross := func(ed25519ID []byte, until time.Duration, context string, signer *rsa.PrivateKey) []byte {
		return buildCrossCert(t, ed25519ID, now.Add(until), context, signer)
	}
	good2, good7 := identity(-day, day), cross(ed25519ID, day, crossCertContext, key)
	wrongLength := slices.Clone(good7)
	wrongLength[36]--
	changed := func(cert []byte, at int) []byte {
		cert = slices.Clone(cert)
		cert[at] ^= 1
		return cert
	}

	for name, tc := range map[string]struct {
		cert2, cert7 []byte
		want         bool
	}{
		"right":                               {good2, good7, true},
		"clock ahead by less than two days":   {identity(-9*day, -47*time.Hour), good7, true},
		"clock ahead by more":                 {identity(-9*day, -49*time.Hour), good7, false},
		"clock behind by less than 30 days":   {identity(29*day, 99*day), good7, true},
		"clock behind by more":                {identity(31*day, 99*day), good7, false},
		"no RSA identity":                     {nil, good7, false},
		"unreadable RSA identity":             {good2[:len(good2)-1], good7, false},
		"RSA identity signed with other key":  {signedWith(&key.PublicKey, other), good7, false},
		"RSA identity with changed signature": {changed(good2, len(good2)-1), good7, false},
		"identity with 1536 bits":             {signedWith(&long.PublicKey, long), cross(ed25519ID, day, crossCertContext, long), false},
		"identity that is not RSA":            {signedWith(&ec.PublicKey, ec), good7, false},
		"no cross-certificate":                {good2, nil, false},
		"cross-certificate without signature": {good2, good7[:36], false},
		"cross-certificate cut short":         {good2, good7[:len(good7)-1], false},
		"cross-certificate with more behind":  {good2, append(slices.Clone(good7), 0), false},
		"wrong length of the signature":       {good2, wrongLength, false},
		"for another Ed25519 identity":        {good2, cross(otherEd25519ID, day, crossCertContext, key), false},
		"expired cross-certificate":           {good2, cross(ed25519ID, -time.Hour, crossCertContext, key), false},
		"cross-certificate from another key":  {good2, cross(ed25519ID, day, crossCertContext, other), false},
		"signature for another purpose":       {good2, cross(ed25519ID, day, "", key), false},
		"changed expiry":                      {good2, changed(good7, 34), false},
		"changed signature":                   {good2, changed(good7, len(good7)-1), false},
	} {
		var certs []certEntry
		for certType, cert := range map[uint8][]byte{2: tc.cert2, 7: tc.cert7} {
			if cert != nil {
				certs = append(certs, certEntry{certType, cert})
			}
		}
		id, err := rsaIdentity(buildCertsPayload(certs), ed25519ID, now)
		switch {
		case !tc.want && (err == nil || id != [20]byte{}):
			t.Errorf("%s: accepted %x (%v)", name, id, err)
		case tc.want && (err != nil || id != rsaID(key)):
			t.Errorf("%s: got %x (%v), want %x", name, id, err, rsaID(key))
		}
	}
}

// FuzzRSAIdentity checks that nobody can prove an RSA identity by changing certificates
// that are for another one.
func FuzzRSAIdentity(f *testing.F) {
	payload, ed25519ID := ctorCerts(f)
	f.Add(payload)
	f.Add([]byte{0})
	f.Add([]byte{1, 2, 0, 0})
	f.Add(buildCertsPayload([]certEntry{{7, make([]byte, 37)}, {9, nil}, {2, []byte{0x30, 0}}}))
	f.Fuzz(func(t *testing.T, payload []byte) {
		if _, _, err := parseCertsCell(payload, newTestLogger()); err != nil {
			return
		}
		if id, err := rsaIdentity(payload, ed25519ID, ctorTime); err == nil && hex.EncodeToString(id[:]) != ctorRSA {
			t.Errorf("proved the identity %x", id)
		}
	})
}

// addRSAIdentity makes the relay prove an RSA identity too, which is returned.
func (r *fakeRelay) addRSAIdentity(t *testing.T) [20]byte {
	t.Helper()
	key, now := newRSAKey(t, 1024), time.Now()
	more := buildCertsPayload([]certEntry{
		{2, buildRSAIdentityCert(t, &key.PublicKey, key, now.Add(-time.Hour), now.Add(time.Hour))},
		{7, buildCrossCert(t, r.identity, now.Add(2*time.Hour), crossCertContext, key)},
	})
	certs := slices.Concat(r.cells[1].Payload(), more[1:])
	certs[0] += more[0]
	r.cells[1] = cell.NewVarCell(0, cell.CmdCerts, certs)
	return rsaID(key)
}

// accept does the relay's side of the handshake. It returns the client's NETINFO cell, or
// nil if the client leaves before that.
func (r *fakeRelay) accept(conn net.Conn) cell.Cell {
	tc := tls.Server(conn, r.tls)
	reader, w := cell.NewReader(bufio.NewReader(tc)), cell.NewWriter(tc)
	if _, err := reader.ReadVersionsCell(); err != nil {
		return nil
	}
	for _, c := range r.cells {
		if w.WriteCell(c) != nil {
			return nil
		}
	}
	netinfo, err := reader.ReadCell()
	if err != nil {
		return nil
	}
	return netinfo
}

// TestLinkChecksIdentity checks that a link leads to the right relay, also if only the RSA
// identity of that is known. If not, the relay does not learn that the client is one.
func TestLinkChecksIdentity(t *testing.T) {
	relay, onlyEd25519 := newFakeRelay(t), newFakeRelay(t)
	rsaKnown := relay.addRSAIdentity(t)
	ed25519Known, other := [32]byte(relay.identity), rsaKnown
	other[19] ^= 1

	for name, tc := range map[string]struct {
		relay         *fakeRelay
		want          Relay
		connects, own bool
	}{
		"right RSA identity":                    {relay, Relay{Identity: rsaKnown}, true, true},
		"wrong RSA identity":                    {relay, Relay{Identity: other}, true, false},
		"both right":                            {relay, Relay{Identity: rsaKnown, Ed25519ID: ed25519Known}, true, true},
		"right RSA, but wrong Ed25519 identity": {relay, Relay{Identity: rsaKnown, Ed25519ID: [32]byte{1}}, true, false},
		"wrong RSA, but right Ed25519 identity": {relay, Relay{Identity: other, Ed25519ID: ed25519Known}, true, true},
		"relay only proves an Ed25519 identity": {onlyEd25519, Relay{Identity: rsaKnown}, true, false},
		"which is known":                        {onlyEd25519, Relay{Identity: rsaKnown, Ed25519ID: [32]byte(onlyEd25519.identity)}, true, true},
		"client does not know who the relay is": {relay, Relay{}, false, false},
		"which does not matter":                 {relay, Relay{AnyIdentity: true}, true, true},
		"but the relay has to have an identity": {onlyEd25519, Relay{AnyIdentity: true}, true, false},
		"and the right one if it is known":      {relay, Relay{Identity: other, AnyIdentity: true}, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			connected, netinfo := false, make(chan cell.Cell, 1)
			dial := line{}.dial(func(conn net.Conn) {
				netinfo <- tc.relay.accept(conn)
				waitForClose(conn)
			})
			links := &Links{Dial: func(addr string) (net.Conn, error) {
				connected = true
				return dial(addr)
			}}
			tc.want.Addr = testAddr
			share, err := links.Get(tc.want, newTestLogger())
			if connected != tc.connects {
				t.Errorf("client connected: %v, want %v", connected, tc.connects)
			}
			if connected {
				if told := <-netinfo != nil; told != tc.own {
					t.Errorf("client sent NETINFO: %v, want %v", told, tc.own)
				}
			}
			if !tc.own {
				if err == nil {
					t.Fatal("client uses the link")
				}
				for _, id := range [][]byte{rsaKnown[:], other[:]} {
					if strings.Contains(strings.ToLower(err.Error()), hex.EncodeToString(id[:4])) {
						t.Errorf("the error has an RSA identity, which can be that of a bridge: %v", err)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = share.Link.Close() }()
			var proved [20]byte
			if tc.relay == relay {
				proved = rsaKnown
			}
			if share.Link.RelayIdentityRSA != proved || !bytes.Equal(share.Link.RelayIdentityEd25519, tc.relay.identity) {
				t.Errorf("link has the identities %x and %x", share.Link.RelayIdentityRSA, share.Link.RelayIdentityEd25519)
			}
		})
	}
}
