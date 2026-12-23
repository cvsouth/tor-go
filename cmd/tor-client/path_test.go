package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"math/big"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
)

// pathRelay returns a relay that is not running anywhere, for path selection.
func pathRelay(id byte, addr string, flags directory.RelayFlags) directory.Relay {
	flags.Fast, flags.Running, flags.Valid = true, true, true
	return directory.Relay{
		Address: addr, ORPort: 9001, Identity: [20]byte{id}, Flags: flags, Bandwidth: 1,
		HasNtorKey: true, HasEd25519: true, Ed25519ID: [32]byte{id},
	}
}

// TestSelectPathToTarget checks that the constraints on a path are applied to the
// target of the circuit. Each relay that must not be used has nearly all of the
// bandwidth.
func TestSelectPathToTarget(t *testing.T) {
	const huge = 1 << 40
	guard := pathRelay(1, "10.1.0.1", directory.RelayFlags{Guard: true})
	middle := pathRelay(2, "10.2.0.1", directory.RelayFlags{})
	exit := pathRelay(3, "10.3.0.1", directory.RelayFlags{Exit: true})
	other := pathRelay(4, "10.4.0.1", directory.RelayFlags{Guard: true})
	other.Bandwidth = huge

	relative := pathRelay(5, "10.5.0.1", directory.RelayFlags{})
	relative.FamilyIDs = []string{"ed25519:x"}
	otherWithFamily := other
	otherWithFamily.FamilyIDs = relative.FamilyIDs

	for _, tc := range []struct {
		name   string
		relays []directory.Relay
		target *descriptor.RelayInfo
	}{
		{"target is a guard", []directory.Relay{guard, middle, exit, other}, relayInfoFromConsensus(&other)},
		{"family of the target", []directory.Relay{guard, middle, exit, otherWithFamily, relative}, relayInfoFromConsensus(&relative)},
		{"network of a target that is not in the consensus", []directory.Relay{guard, middle, exit, other},
			&descriptor.RelayInfo{NodeID: [20]byte{9}, Address: "10.4.9.9", ORPort: 9001}},
	} {
		path, err := selectPath(&directory.Consensus{Relays: tc.relays}, tc.target)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if path.Guard.Identity != guard.Identity || path.Middle.Identity == other.Identity {
			t.Errorf("%s: path goes through %s and %s, and %s should be neither",
				tc.name, path.Guard.Address, path.Middle.Address, other.Address)
		}
	}
}

// TestCircuitBuilderChecksGuardIdentity checks that no circuit is created over a
// link to a relay other than the guard that was selected.
func TestCircuitBuilderChecksGuardIdentity(t *testing.T) {
	fake := startFakeGuard(t)
	build := func(guard directory.Relay) {
		t.Helper()
		cb := &circuitBuilder{logger: testLogger(), consensus: &directory.Consensus{Relays: []directory.Relay{
			guard,
			pathRelay(2, "10.2.0.1", directory.RelayFlags{}),
			pathRelay(3, "10.3.0.1", directory.RelayFlags{Exit: true}),
		}}}
		if _, err := cb.tryBuildCircuit(nil); err == nil {
			t.Fatal("built a circuit, but the fake guard does not support that")
		}
	}

	build(fake.relay)
	if n := fake.creates.Load(); n != 1 {
		t.Fatalf("the right guard received %d CREATE2 cells, want 1", n)
	}

	expected := fake.relay
	expected.Ed25519ID = [32]byte{1}
	build(expected)
	if n := fake.creates.Load(); n != 1 {
		t.Error("a relay with another identity than the guard's received a CREATE2 cell")
	}
}

// fakeGuard is a relay on 127.0.0.1 that completes the link handshake. It hangs up
// when it receives a CREATE2 cell.
type fakeGuard struct {
	relay       directory.Relay
	identityKey ed25519.PrivateKey
	tlsCert     tls.Certificate
	creates     atomic.Int32
}

func startFakeGuard(t *testing.T) *fakeGuard {
	t.Helper()
	identity, identityKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &tlsKey.PublicKey, tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	g := &fakeGuard{
		relay:       pathRelay(1, "127.0.0.1", directory.RelayFlags{Guard: true}),
		identityKey: identityKey,
		tlsCert:     tls.Certificate{Certificate: [][]byte{der}, PrivateKey: tlsKey},
	}
	g.relay.ORPort = uint16(ln.Addr().(*net.TCPAddr).Port)
	g.relay.Ed25519ID = [32]byte(identity)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go g.serve(conn)
		}
	}()
	return g
}

func (g *fakeGuard) serve(tcp net.Conn) {
	defer func() { _ = tcp.Close() }()
	conn := tls.Server(tcp, &tls.Config{Certificates: []tls.Certificate{g.tlsCert}, MinVersion: tls.VersionTLS12})
	in, out := cell.NewReader(bufio.NewReader(conn)), cell.NewWriter(conn)
	if _, err := in.ReadVersionsCell(); err != nil {
		return
	}

	// The Ed25519 certificates of a CERTS cell, per cert-spec.
	signingPub, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	expires := uint32(time.Now().Add(24*time.Hour).Unix() / 3600)
	cert := func(certType, keyType byte, key []byte, signer ed25519.PrivateKey) []byte {
		b := binary.BigEndian.AppendUint32([]byte{1, certType}, expires)
		b = slices.Concat(b, []byte{keyType}, key, []byte{1, 0, 32, 4, 0}, signer.Public().(ed25519.PublicKey))
		b = append(b, ed25519.Sign(signer, b)...)
		return append([]byte{certType, 0, byte(len(b))}, b...)
	}
	tlsHash := sha256.Sum256(g.tlsCert.Certificate[0])
	certs := slices.Concat([]byte{2}, cert(4, 1, signingPub, g.identityKey), cert(5, 3, tlsHash[:], signingKey))

	for _, c := range []cell.Cell{
		cell.NewVersionsCell([]uint16{4, 5}),
		cell.NewVarCell(0, cell.CmdCerts, certs),
		cell.NewVarCell(0, cell.CmdAuthChallenge, make([]byte, 36)),
		cell.NewFixedCell(0, cell.CmdNetInfo),
	} {
		if err := out.WriteCell(c); err != nil {
			return
		}
	}
	for {
		c, err := in.ReadCell()
		if err != nil {
			return
		}
		if c.Command() == cell.CmdCreate2 {
			g.creates.Add(1)
			return
		}
	}
}
