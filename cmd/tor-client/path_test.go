package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/pathselect"
	"golang.org/x/crypto/curve25519"
)

// pathRelay returns a relay that is not running anywhere, for path selection.
func pathRelay(id byte, addr string, flags directory.RelayFlags) directory.Relay {
	flags.Fast, flags.Stable, flags.Running, flags.Valid = true, true, true, true
	return directory.Relay{
		Address: addr, ORPort: 9001, Identity: [20]byte{id}, Flags: flags, Bandwidth: 1,
		HasNtorKey: true, HasEd25519: true, Ed25519ID: [32]byte{id},
	}
}

// TestSelectOrdinaryPath checks that circuits keep to the first guard, and that the
// other relays are not near it or near each other.
func TestSelectOrdinaryPath(t *testing.T) {
	guard := pathRelay(1, "10.1.0.1", directory.RelayFlags{Guard: true})
	guard.Bandwidth = 1 << 40 // So that it is the client's first guard
	guard.FamilyIDs = []string{"ed25519:x"}
	other := pathRelay(2, "10.2.0.1", directory.RelayFlags{Guard: true})
	all := directory.RelayFlags{Exit: true, V2Dir: true}
	relative := pathRelay(3, "10.3.0.1", all)
	relative.FamilyIDs = guard.FamilyIDs
	neighbour := pathRelay(4, "10.1.9.9", all)
	relays := []directory.Relay{guard, other, relative, neighbour}
	for i := range byte(3) {
		relays = append(relays, pathRelay(5+i, fmt.Sprintf("10.%d.0.1", 5+i), all))
	}
	relays = append(relays, pathRelay(8, "10.7.9.9", directory.RelayFlags{})) // Near relay 7
	for i := range relays {
		relays[i].ExitPolicy = "accept 22,80,443"
	}
	guardIsLastHop := slices.Clone(relays)
	guardIsLastHop[0].Flags.Exit, guardIsLastHop[0].Flags.V2Dir = true, true

	for name, choose := range map[string]lastHopChooser{
		"exit": func(consensus *directory.Consensus, guard *directory.Relay) (*directory.Relay, error) {
			return selectExit(consensus, 0, guard)
		},
		"exit for a port": func(consensus *directory.Consensus, guard *directory.Relay) (*directory.Relay, error) {
			return selectExit(consensus, 22, guard)
		},
		"directory cache": func(consensus *directory.Consensus, guard *directory.Relay) (*directory.Relay, error) {
			return pathselect.SelectDirCache(consensus, guard)
		},
	} {
		for _, relays := range [][]directory.Relay{relays, guardIsLastHop} {
			cb := &circuitBuilder{logger: testLogger(), consensus: &directory.Consensus{Relays: relays}}
			for range 100 {
				first, rest, err := cb.selectOrdinaryPath(choose)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if first.Identity != guard.Identity {
					t.Fatalf("%s: client uses another guard, %s", name, first.Address)
				}
				middle, last := rest[0].Identity[0], rest[1].Identity[0]
				nearGuard := middle == 1 || middle == 3 || middle == 4 || last < 5
				if nearGuard || middle == last || middle == 8 && last == 7 {
					t.Fatalf("%s: path goes through relays 1, %d and %d", name, middle, last)
				}
			}
		}
	}
}

// TestCircuitsAvoidRelaysNearGuard checks that exits and directory caches are chosen to
// suit the guard. The one near the guard has nearly all of the bandwidth.
func TestCircuitsAvoidRelaysNearGuard(t *testing.T) {
	relay := newLoopbackRelay(t)
	log := &pathLog{paths: make(map[uint32][][20]byte)}
	relay.onExtend = log.onExtend
	cb := relay.circuitBuilder()
	last := &cb.consensus.Relays[2]
	last.Flags.V2Dir, last.ExitPolicy = true, "accept 22,80,443"
	near := *last
	near.Identity, near.Address, near.Bandwidth = [20]byte{99}, "127.0.9.9", 1<<40
	cb.consensus.Relays = append(cb.consensus.Relays, near)

	pool := &poolBuilder{cb: cb}
	for name, build := range map[string]func() (*circuit.Circuit, io.Closer, error){
		"exit": pool.Build,
		"exit for a port": func() (*circuit.Circuit, io.Closer, error) {
			circ, l, _, err := pool.BuildExit(22)
			return circ, l, err
		},
		"directory cache": directoryCaches(cb, 1)[0].connect,
	} {
		_, l, err := build()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		_ = l.Close()
		if paths := log.take(); len(paths) != 1 || paths[0][len(paths[0])-1] == near.Identity {
			t.Errorf("%s: circuits go through %x, want one that does not end near the guard", name, paths)
		}
	}
}

// TestCircuitBuilderChecksGuardIdentity checks that no circuit is created over a
// link to a relay other than the guard that was selected. Whether the consensus has
// clients tell relays the Ed25519 identities of others makes no difference.
func TestCircuitBuilderChecksGuardIdentity(t *testing.T) {
	for _, params := range []map[string]int64{nil, {"ExtendByEd25519ID": 0}, {"ExtendByEd25519ID": 1}} {
		testChecksGuardIdentity(t, params)
	}
}

func testChecksGuardIdentity(t *testing.T, params map[string]int64) {
	fake := startFakeGuard(t)
	build := func(guard directory.Relay) {
		t.Helper()
		cb := &circuitBuilder{logger: testLogger(), consensus: &directory.Consensus{Params: params, Relays: []directory.Relay{
			guard,
			pathRelay(2, "10.2.0.1", directory.RelayFlags{}),
			pathRelay(3, "10.3.0.1", directory.RelayFlags{Exit: true}),
		}}}
		if _, err := cb.tryBuildCircuit(); err == nil {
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

// TestCircuitBuilderKeepsItsGuard checks that the client keeps to one guard for all
// circuits, also after a restart, and that it moves on when that guard fails.
func TestCircuitBuilderKeepsItsGuard(t *testing.T) {
	consensus := &directory.Consensus{ValidUntil: time.Now().Add(time.Hour), Relays: []directory.Relay{
		pathRelay(100, "10.2.0.1", directory.RelayFlags{}),
		pathRelay(101, "10.3.0.1", directory.RelayFlags{Exit: true}),
	}}
	var fakes []*fakeGuard
	for i := range 10 {
		fake := startFakeGuard(t)
		fake.relay.Identity = [20]byte{byte(i + 1)}
		fakes = append(fakes, fake)
		consensus.Relays = append(consensus.Relays, fake.relay)
	}
	// contacted returns the guards that received a CREATE2 cell since the last call.
	contacted := func() (guards []*fakeGuard) {
		for _, fake := range fakes {
			if fake.creates.Swap(0) > 0 {
				guards = append(guards, fake)
			}
		}
		return guards
	}
	dir := t.TempDir()
	start := func() *circuitBuilder {
		cb := &circuitBuilder{logger: testLogger(), consensus: consensus}
		cb.guards.Dir, cb.guards.Logger = dir, cb.logger
		return cb
	}
	build := func(cb *circuitBuilder) {
		if _, err := cb.BuildCircuit(nil); err == nil {
			t.Fatal("built a circuit, but the fake guards do not support that")
		}
	}

	cb := start()
	for range 10 {
		build(cb)
	}
	first := contacted()
	if len(first) != 1 {
		t.Fatalf("client created circuits through %d guards, want 1", len(first))
	}

	state, err := os.ReadFile(filepath.Join(dir, "guards.json"))
	if err != nil || strings.Count(string(state), "used_on") != 1 {
		t.Fatalf("client did not record that it used one guard: %v\n%s", err, state)
	}
	cb = start()
	build(cb)
	if again := contacted(); len(again) != 1 || again[0] != first[0] {
		t.Fatal("client did not return to its guard after a restart")
	}

	first[0].stop()
	for range 10 {
		build(cb)
	}
	if next := contacted(); len(next) != 1 || next[0] == first[0] {
		t.Fatalf("client created circuits through %d guards after the first one stopped, want 1 other", len(next))
	}
}

// TestCircuitBuilderFollowsNewConsensus replaces the consensus while circuits are
// being built. In the new one, the client's guard has another address and other keys.
func TestCircuitBuilderFollowsNewConsensus(t *testing.T) {
	before, after := startFakeGuard(t), startFakeGuard(t)
	now := time.Now()
	consensus := func(guard *fakeGuard, validAfter time.Time) *directory.Consensus {
		return &directory.Consensus{ValidAfter: validAfter, ValidUntil: now.Add(time.Hour), Relays: []directory.Relay{
			guard.relay,
			pathRelay(2, "10.2.0.1", directory.RelayFlags{}),
			pathRelay(3, "10.3.0.1", directory.RelayFlags{Exit: true}),
		}}
	}
	cb := &circuitBuilder{logger: testLogger(), consensus: consensus(before, now.Add(-time.Hour))}
	build := func() {
		if _, err := cb.tryBuildCircuit(); err == nil {
			t.Error("built a circuit, but the fake guards do not support that")
		}
	}

	build()
	if before.creates.Load() != 1 {
		t.Fatal("client did not use its guard")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for after.creates.Load() == 0 && !t.Failed() {
				build()
				if time.Since(now) > 10*time.Second {
					t.Error("client did not contact its guard at the new address")
				}
			}
		})
	}
	cb.setConsensus(consensus(after, now))
	wg.Wait()

	before.creates.Store(0)
	after.creates.Store(0)
	build()
	if before.creates.Load() != 0 || after.creates.Load() != 1 {
		t.Error("client did not keep to the new address of its guard")
	}
}

// fakeGuard is a relay on 127.0.0.1 that creates circuits. It hangs up when it is
// asked to extend one.
type fakeGuard struct {
	relay       directory.Relay
	ntorKey     []byte
	identityKey ed25519.PrivateKey
	tlsCert     tls.Certificate
	creates     atomic.Int32
	stop        func()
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
	stop := func() { _ = ln.Close() }
	t.Cleanup(stop)
	ntorKey := make([]byte, 32)
	_, _ = rand.Read(ntorKey)
	ntorPub, err := curve25519.X25519(ntorKey, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}

	g := &fakeGuard{
		stop:        stop,
		relay:       pathRelay(1, "127.0.0.1", directory.RelayFlags{Guard: true}),
		ntorKey:     ntorKey,
		identityKey: identityKey,
		tlsCert:     tls.Certificate{Certificate: [][]byte{der}, PrivateKey: tlsKey},
	}
	g.relay.ORPort = uint16(ln.Addr().(*net.TCPAddr).Port)
	g.relay.Ed25519ID = [32]byte(identity)
	g.relay.NtorOnionKey = [32]byte(ntorPub)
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
		switch c.Command() {
		case cell.CmdCreate2:
			g.creates.Add(1)
			created := cell.NewFixedCell(c.CircID(), cell.CmdCreated2)
			copy(created.Payload(), g.ntorReply(c.Payload()[4:88]))
			if err := out.WriteCell(created); err != nil {
				return
			}
		case cell.CmdRelayEarly:
			return
		}
	}
}

// ntorReply answers NODEID | KEYID | CLIENT_PK with HLEN | SERVER_PK | AUTH, per
// tor-spec. The circuit's keys are not needed.
func (g *fakeGuard) ntorReply(client []byte) []byte {
	const protoID = "ntor-curve25519-sha256-1"
	nodeID, keyID, clientPK := client[:20], client[20:52], client[52:84]
	private := make([]byte, 32)
	_, _ = rand.Read(private)
	serverPK, _ := curve25519.X25519(private, curve25519.Basepoint)
	xy, _ := curve25519.X25519(private, clientPK)
	xb, _ := curve25519.X25519(g.ntorKey, clientPK)

	mac := func(tweak string, message ...[]byte) []byte {
		h := hmac.New(sha256.New, []byte(protoID+tweak))
		_, _ = h.Write(slices.Concat(message...))
		return h.Sum(nil)
	}
	verify := mac(":verify", xy, xb, nodeID, keyID, clientPK, serverPK, []byte(protoID))
	auth := mac(":mac", verify, nodeID, keyID, serverPK, clientPK, []byte(protoID+"Server"))
	return slices.Concat([]byte{0, 64}, serverPK, auth)
}
