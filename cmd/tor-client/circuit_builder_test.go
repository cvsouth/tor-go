package main

import (
	"bufio"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/stream"
	"golang.org/x/crypto/curve25519"
)

// TestCircuitBuilderLeavesReadLoopToOnion checks that onion.ConnectOnionService
// can exchange its setup messages on the client's circuits, which it cannot do
// once a circuit's read loop is running.
func TestCircuitBuilderLeavesReadLoopToOnion(t *testing.T) {
	cb := newLoopbackRelay(t).circuitBuilder()
	for name, target := range map[string]*descriptor.RelayInfo{
		"rendezvous point":   nil,
		"introduction point": {Address: "10.3.0.1", ORPort: 9001, NtorOnionKey: cb.consensus.Relays[0].NtorOnionKey},
	} {
		t.Run(name, func(t *testing.T) {
			built, err := cb.BuildCircuit(target)
			if err != nil {
				t.Fatalf("BuildCircuit: %v", err)
			}
			defer func() { _ = built.LinkCloser.Close() }()
			// In this network the Ed25519 identities follow from the others.
			if last := built.LastHop; target == nil && last.Ed25519ID != [32]byte{last.NodeID[0]} {
				t.Errorf("rendezvous point %x has Ed25519 identity %x", last.NodeID, last.Ed25519ID)
			}

			if err := built.Circuit.SendRelay(circuit.RelayEstablishRendezvous, 0, make([]byte, 20)); err != nil {
				t.Fatalf("SendRelay: %v", err)
			}
			_, cmd, _, _, err := built.Circuit.ReceiveRelaySetup(10 * time.Second)
			if err != nil || cmd != circuit.RelayRendezvousEstablished {
				t.Fatalf("ReceiveRelaySetup: command %d, %v; want RENDEZVOUS_ESTABLISHED", cmd, err)
			}
		})
	}
}

// TestPoolBuilderCircuitCarriesStreams checks that ordinary traffic works on a
// pooled circuit, which needs its read loop running.
func TestPoolBuilderCircuitCarriesStreams(t *testing.T) {
	pb := &poolBuilder{cb: newLoopbackRelay(t).circuitBuilder()}
	circ, closer, err := pb.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer func() { _ = closer.Close() }()

	s, err := stream.Begin(circ, "example.com:80")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := s.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("read %q, %v; want an echo", buf, err)
	}
}

// TestPoolBuilderChoosesExitByPort checks that circuits for a port end at an exit
// that allows it, and the others at one that allows the web ports.
func TestPoolBuilderChoosesExitByPort(t *testing.T) {
	pb := &poolBuilder{cb: newLoopbackRelay(t).circuitBuilder()}
	consensus := *pb.cb.consensus
	web := consensus.Relays[2]
	web.ExitPolicy, web.IPv6Policy = "accept 80,443", "accept 443"
	ssh := web
	ssh.Identity, ssh.ExitPolicy, ssh.IPv6Policy = [20]byte{9}, "accept 22", ""
	consensus.Relays = append(slices.Clone(consensus.Relays[:2]), web, ssh)
	pb.cb.setConsensus(&consensus)

	for range 10 { // the choice is random
		for port, allowed := range map[uint16][]uint16{0: {80, 443}, 443: {80, 443}, 22: {22}} {
			circ, closer, allows, err := pb.BuildExit(port)
			if err != nil {
				t.Fatalf("BuildExit(%d): %v", port, err)
			}
			_ = circ.Destroy()
			_ = closer.Close()
			for _, p := range []uint16{22, 80, 443} {
				if allows(p) != slices.Contains(allowed, p) {
					t.Fatalf("circuit for port %d: allows(%d) = %v", port, p, allows(p))
				}
				if v6 := circ.ExitAllowsIPv6(p); v6 != (allows(443) && p == 443) {
					t.Fatalf("circuit for port %d: ExitAllowsIPv6(%d) = %v", port, p, v6)
				}
			}
		}
	}

	// The only exit for SSH is not a stable one, so it has to do for that, but not for IRC.
	ssh.Flags.Stable, ssh.ExitPolicy = false, "accept 22,6667"
	consensus.Relays = append(slices.Clone(consensus.Relays[:2]), web, ssh)
	pb.cb.setConsensus(&consensus)
	circ, closer, allows, err := pb.BuildExit(22)
	if err != nil {
		t.Fatalf("BuildExit(22) with an unstable exit: %v", err)
	}
	_ = circ.Destroy()
	_ = closer.Close()
	if !allows(22) || allows(6667) {
		t.Errorf("circuit for port 22 at an unstable exit: allows(22) = %v, allows(6667) = %v", allows(22), allows(6667))
	}

	if !pb.HasExit(22) || pb.HasExit(25) {
		t.Errorf("HasExit(22) = %v, HasExit(25) = %v; want true and false", pb.HasExit(22), pb.HasExit(25))
	}
	if _, _, _, err := pb.BuildExit(25); err == nil {
		t.Error("built a circuit for a port that no exit allows")
	}
}

// loopbackRelay is a relay on 127.0.0.1. It speaks the link protocol and plays
// every hop of the circuits built through it: it never contacts another relay.
type loopbackRelay struct {
	ln         *net.TCPListener
	tlsCert    tls.Certificate
	certsCell  cell.Cell
	identity   [20]byte
	edID       ed25519.PublicKey
	keyMu      sync.Mutex // for changeOnionKey
	ntorPriv   []byte
	ntorPub    []byte
	rsaKey     *rsa.PrivateKey
	edKey      ed25519.PrivateKey
	networkKey []byte         // the onion key of all hops but the first, if it is not nil
	publicAddr netip.AddrPort // its address in the bridge line, if it is another one

	// serveDir answers a directory request. Other data is echoed.
	serveDir func(path string) string
	// manyRequests makes it take more than one directory request on a circuit, as
	// authorities do and directory caches do not.
	manyRequests bool

	conns atomic.Int32 // connections accepted so far
	// down makes it close each connection as soon as the client uses it.
	down atomic.Bool
	// onCell, if set, is called for each cell before it is handled, with the number
	// of its connection. It can block, and returns whether to ignore the cell.
	onCell func(conn int32, c cell.Cell) bool
	// hold, if set, returns whether to keep a cell back for now. It is asked again
	// after each other cell on the connection.
	hold func(c cell.Cell) bool
	// onExtend, if set, is called when a circuit is to be extended to a relay.
	onExtend func(circID uint32, relay [20]byte) extendAnswer
	// onRequest, if set, is called for each directory request, with the number of hops that
	// its circuit has.
	onRequest func(hops int, request string)
	// onExtend2, if set, is called with each EXTEND2 message.
	onExtend2 func(msg []byte)
	// padding, if set, is how often it sends PADDING, also when it ignores all cells.
	padding time.Duration
	// pause, if set, is how much later than the last one it sends each cell of an answer.
	// There can only be one connection then. replied is when it sends the last one so far.
	pause   time.Duration
	replied time.Time
}

// extendAnswer is what comes of extending a circuit to a relay.
type extendAnswer int

const (
	extendWorks   extendAnswer = iota
	extendRefused              // by the relay that was asked to
	extendIgnored
	extendRefusedByNext   // and the relay that was asked closes the circuit
	extendTruncatedByNext // as above, but the circuit stays
)

func newLoopbackRelay(t *testing.T) *loopbackRelay {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	r := &loopbackRelay{ntorPriv: make([]byte, 32)}
	_, _ = rand.Read(r.ntorPriv)
	var err error
	r.ntorPub, err = curve25519.X25519(r.ntorPriv, curve25519.Basepoint)
	must(err)

	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	tlsDER, err := x509.CreateCertificate(rand.Reader, template, template, &tlsKey.PublicKey, tlsKey)
	must(err)
	r.tlsCert = tls.Certificate{Certificate: [][]byte{tlsDER}, PrivateKey: tlsKey}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	must(err)
	rsaDER, err := x509.CreateCertificate(rand.Reader, template, template, &rsaKey.PublicKey, rsaKey)
	must(err)
	r.identity, r.rsaKey = sha1.Sum(x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)), rsaKey

	var edKey, signingKey ed25519.PrivateKey
	r.edID, edKey, err = ed25519.GenerateKey(rand.Reader)
	must(err)
	r.edKey = edKey
	signingPub, signingKey, err := ed25519.GenerateKey(rand.Reader)
	must(err)

	// The certificates of a CERTS cell, per cert-spec.
	expires := uint32(time.Now().Add(24*time.Hour).Unix() / 3600)
	edCert := func(certType, keyType byte, key []byte, signer ed25519.PrivateKey) []byte {
		b := binary.BigEndian.AppendUint32([]byte{1, certType}, expires)
		b = slices.Concat(b, []byte{keyType}, key, []byte{1, 0, 32, 4, 0}, signer.Public().(ed25519.PublicKey))
		return append(b, ed25519.Sign(signer, b)...)
	}
	cross := binary.BigEndian.AppendUint32(slices.Clone(r.edID), expires)
	crossHash := sha256.Sum256(append([]byte("Tor TLS RSA/Ed25519 cross-certificate"), cross...))
	crossSig, err := rsa.SignPKCS1v15(nil, rsaKey, crypto.Hash(0), crossHash[:])
	must(err)
	tlsHash := sha256.Sum256(tlsDER)
	certs := []byte{4}
	for _, c := range []struct {
		certType byte
		body     []byte
	}{
		{2, rsaDER},
		{4, edCert(4, 1, signingPub, edKey)},
		{5, edCert(5, 3, tlsHash[:], signingKey)},
		{7, slices.Concat(cross, []byte{byte(len(crossSig))}, crossSig)},
	} {
		certs = binary.BigEndian.AppendUint16(append(certs, c.certType), uint16(len(c.body)))
		certs = append(certs, c.body...)
	}
	r.certsCell = cell.NewVarCell(0, cell.CmdCerts, certs)

	r.ln, err = net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	t.Cleanup(func() { _ = r.ln.Close() })
	go func() {
		for {
			conn, err := r.ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				if err := r.serve(conn); err != nil {
					t.Errorf("loopback relay: %v", err)
				}
			}()
		}
	}()
	return r
}

// circuitBuilder returns the client's circuit builder on a network in which this
// relay is the only guard.
func (r *loopbackRelay) circuitBuilder() *circuitBuilder {
	relay := func(addr string, port uint16, id [20]byte, flags directory.RelayFlags) directory.Relay {
		flags.Fast, flags.Stable, flags.Running, flags.Valid = true, true, true, true
		return directory.Relay{
			Address: addr, ORPort: port, Identity: id, Flags: flags, Bandwidth: 1000,
			NtorOnionKey: [32]byte(r.ntorPub), HasNtorKey: true, Ed25519ID: [32]byte{id[0]}, HasEd25519: true,
		}
	}
	guard := relay("127.0.0.1", uint16(r.ln.Addr().(*net.TCPAddr).Port), r.identity, directory.RelayFlags{Guard: true})
	guard.Ed25519ID = [32]byte(r.edID)
	cb := newCircuitBuilder(testLogger())
	cb.network.find = onlyIPv4.routes
	cb.consensus = &directory.Consensus{ValidUntil: time.Now().Add(time.Hour), Relays: []directory.Relay{
		guard,
		relay("10.1.0.1", 9001, [20]byte{1}, directory.RelayFlags{}),
		relay("10.2.0.1", 9001, [20]byte{2}, directory.RelayFlags{Exit: true}),
	}}
	return cb
}

// handshake sends what a relay sends in the link handshake.
func (r *loopbackRelay) handshake(out *cell.Writer) error {
	netinfo := cell.NewFixedCell(0, cell.CmdNetInfo)
	copy(netinfo.Payload()[4:], []byte{4, 4, 127, 0, 0, 1, 1, 4, 4, 127, 0, 0, 1})
	authChallenge := make([]byte, 36)
	authChallenge = append(authChallenge[:32], 0, 1, 0, 3)
	for _, c := range []cell.Cell{
		cell.NewVersionsCell([]uint16{3, 4, 5}), r.certsCell,
		cell.NewVarCell(0, cell.CmdAuthChallenge, authChallenge), netinfo,
	} {
		if err := out.WriteCell(c); err != nil {
			return err
		}
	}
	return nil
}

// serve handles one connection until the client closes it.
func (r *loopbackRelay) serve(tcp net.Conn) error {
	connNum := r.conns.Add(1)
	if r.down.Load() {
		return nil
	}
	conn := tls.Server(tcp, &tls.Config{Certificates: []tls.Certificate{r.tlsCert}, MinVersion: tls.VersionTLS12})
	in, out := cell.NewReader(bufio.NewReader(conn)), cell.NewWriter(conn)
	if _, err := in.ReadVersionsCell(); err != nil {
		return err
	}
	if r.handshake(out) != nil {
		return nil // the client closed the link, as it does if this is not the relay that it wants
	}
	go r.sendPadding(out)

	var held []cell.Cell
	circuits := make(map[uint32][]relayHop)
	for {
		c, err := r.nextCell(connNum, in, &held)
		if err != nil || r.down.Load() {
			return nil // the client closed the link, or the relay does
		}
		id := c.CircID()
		switch c.Command() {
		case cell.CmdNetInfo, cell.CmdPadding:
		case cell.CmdCreateFast: // to get the descriptor of a bridge, or to test the link
			created := cell.NewFixedCell(id, cell.CmdCreatedFast)
			circuits[id] = append(circuits[id], fastReply(c.Payload()[:20], created.Payload()))
			_ = out.WriteCell(created)
		case cell.CmdDestroy:
			delete(circuits, id)
		case cell.CmdCreate2:
			reply, hop := ntorReply(r.onionKey(), c.Payload()[4:88])
			created := cell.NewFixedCell(id, cell.CmdCreated2)
			copy(created.Payload(), reply)
			circuits[id] = append(circuits[id], hop)
			_ = out.WriteCell(created)
		case cell.CmdRelay, cell.CmdRelayEarly:
			if circuits[id] == nil {
				continue // sent before the client's DESTROY, or just after
			}
			reply, hop, err := r.answer(circuits[id], c)
			if err != nil {
				return err
			}
			r.sendReply(out, reply)
			if hop != nil {
				circuits[id] = append(circuits[id], *hop)
			}
		default:
			return fmt.Errorf("unexpected cell command %d", c.Command())
		}
	}
}

// sendPadding sends PADDING until the connection ends, if r.padding is set.
func (r *loopbackRelay) sendPadding(out *cell.Writer) {
	for r.padding > 0 && out.WriteCell(cell.NewFixedCell(0, cell.CmdPadding)) == nil {
		time.Sleep(r.padding)
	}
}

// nextCell returns the next cell to handle: one that was held back, or one from the
// client.
func (r *loopbackRelay) nextCell(connNum int32, in *cell.Reader, held *[]cell.Cell) (cell.Cell, error) {
	for {
		var c cell.Cell
		if i := slices.IndexFunc(*held, func(c cell.Cell) bool { return !r.hold(c) }); i >= 0 {
			c = (*held)[i]
			*held = slices.Delete(*held, i, i+1)
		} else {
			var err error
			if c, err = in.ReadCell(); err != nil {
				return nil, err
			}
			if r.hold != nil && r.hold(c) {
				*held = append(*held, c)
				continue
			}
		}
		if r.onCell == nil || !r.onCell(connNum, c) {
			return c, nil
		}
	}
}

// sendReply sends what answer returned.
func (r *loopbackRelay) sendReply(out *cell.Writer, reply []cell.Cell) {
	for _, c := range reply {
		if r.pause > 0 {
			if now := time.Now(); r.replied.Before(now) {
				r.replied = now
			}
			r.replied = r.replied.Add(r.pause)
			time.AfterFunc(time.Until(r.replied), func() { _ = out.WriteCell(c) })
			continue
		}
		_ = out.WriteCell(c)
	}
}

// extend reports whether a circuit can be extended as an EXTEND2 message asks for. If
// not, it returns the answer, or nil if there is none.
func (r *loopbackRelay) extend(hops []relayHop, circID uint32, msg []byte) (reply []cell.Cell, works bool) {
	if r.onExtend2 != nil {
		r.onExtend2(msg)
	}
	if r.onExtend == nil {
		return nil, true
	}
	// NSPEC(1) | IPv4 specifier(8) | type and length(2) of the RSA identity
	switch r.onExtend(circID, [20]byte(msg[11:31])) {
	case extendRefused:
		return []cell.Cell{cell.NewFixedCell(circID, cell.CmdDestroy)}, false
	case extendIgnored:
		return nil, false
	case extendRefusedByNext:
		destroy := cell.NewFixedCell(circID, cell.CmdDestroy)
		destroy.Payload()[0] = 11 // END_CIRC_REASON_DESTROYED
		return []cell.Cell{destroy}, false
	case extendTruncatedByNext:
		return seal(hops, circID, circuit.RelayTruncated, []byte{0, 0}, []byte{11}), false
	}
	return nil, true
}

// open decrypts a relay cell for the last hop. It returns an error if real relays would
// not take the cell.
func open(hops []relayHop, c cell.Cell) ([]byte, error) {
	msg := slices.Clone(c.Payload())
	for _, h := range hops {
		h.kf.XORKeyStream(msg, msg)
	}
	last := &hops[len(hops)-1]
	digest := [4]byte(msg[5:9])
	clear(msg[5:9])
	_, _ = last.df.Write(msg)
	if [4]byte(last.df.Sum(nil)) != digest {
		return nil, fmt.Errorf("relay cell not addressed to the last hop")
	}
	if c.Command() == cell.CmdRelayEarly {
		hops[0].early++
	} else if msg[0] == circuit.RelayExtend2 {
		return nil, fmt.Errorf("EXTEND2 is not in a RELAY_EARLY cell, so relays drop it")
	}
	if hops[0].early > 8 {
		return nil, fmt.Errorf("more than 8 RELAY_EARLY cells, for which relays close a circuit")
	}
	return msg, nil
}

// answer replies to a relay cell as the last hop, or returns nil if it needs no
// reply. For EXTEND2 it also returns the new hop.
func (r *loopbackRelay) answer(hops []relayHop, c cell.Cell) ([]cell.Cell, *relayHop, error) {
	msg, err := open(hops, c)
	if err != nil {
		return nil, nil, err
	}
	last := &hops[len(hops)-1]
	data := msg[11 : 11+binary.BigEndian.Uint16(msg[9:11])]

	var newHop *relayHop
	var replyCmd uint8
	var replyData []byte
	switch msg[0] {
	case circuit.RelayExtend2:
		if reply, works := r.extend(hops, c.CircID(), data); !works {
			return reply, nil, nil
		}
		key := r.networkKey
		if key == nil {
			key = r.onionKey()
		}
		reply, hop := ntorReply(key, data[len(data)-84:])
		replyCmd, replyData, newHop = circuit.RelayExtended2, reply, &hop
	case circuit.RelayEstablishRendezvous:
		replyCmd = circuit.RelayRendezvousEstablished
	case circuit.RelayBegin:
		replyCmd = circuit.RelayConnected
	case circuit.RelayBeginDir:
		replyCmd = circuit.RelayConnected
		if last.usedDir && !r.manyRequests {
			return nil, nil, fmt.Errorf("second directory request on a circuit, which directory caches refuse")
		}
		last.usedDir = true
	case circuit.RelayData:
		replyCmd, replyData = circuit.RelayData, data
		if r.serveDir != nil && last.usedDir {
			if replyData = r.answerRequest(hops, data); replyData == nil {
				return nil, nil, nil
			}
		}
	case circuit.RelayEnd:
		return nil, nil, nil
	default:
		return nil, nil, fmt.Errorf("unexpected relay command %d", msg[0])
	}

	return seal(hops, c.CircID(), replyCmd, msg[3:5], replyData), newHop, nil
}

// answerRequest answers a directory request, of which data is another part. It returns nil if
// more is to come.
func (r *loopbackRelay) answerRequest(hops []relayHop, data []byte) []byte {
	last := &hops[len(hops)-1]
	last.request += string(data)
	if !strings.HasSuffix(last.request, "\r\n\r\n") {
		return nil
	}
	if r.onRequest != nil {
		r.onRequest(len(hops), last.request)
	}
	body := r.serveDir(strings.Fields(last.request)[1])
	last.request = ""
	return fmt.Appendf(nil, "HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

// seal returns relay cells from the last hop with the data, at least one.
func seal(hops []relayHop, circID uint32, cmd uint8, streamID, data []byte) (cells []cell.Cell) {
	last := &hops[len(hops)-1]
	for first := true; first || len(data) > 0; first = false {
		n := min(len(data), circuit.MaxRelayDataLen)
		one := cell.NewFixedCell(circID, cell.CmdRelay)
		p := one.Payload()
		p[0] = cmd
		copy(p[3:5], streamID)
		binary.BigEndian.PutUint16(p[9:11], uint16(n))
		copy(p[11:], data[:n])
		data = data[n:]
		_, _ = last.db.Write(p)
		copy(p[5:9], last.db.Sum(nil))
		for i := len(hops) - 1; i >= 0; i-- {
			hops[i].kb.XORKeyStream(p, p)
		}
		cells = append(cells, one)
	}
	return cells
}

type relayHop struct {
	kf, kb cipher.Stream
	df, db hash.Hash

	early   int    // how many RELAY_EARLY cells the circuit has had; only the first hop counts
	usedDir bool   // has had a directory request
	request string // the directory request as far as received
}

// onionKey returns the private onion key of the relay.
func (r *loopbackRelay) onionKey() []byte {
	r.keyMu.Lock()
	defer r.keyMu.Unlock()
	return r.ntorPriv
}

// changeOnionKey gives the relay another onion key. It forgets the old one.
func (r *loopbackRelay) changeOnionKey() {
	r.keyMu.Lock()
	defer r.keyMu.Unlock()
	r.ntorPriv = make([]byte, 32)
	_, _ = rand.Read(r.ntorPriv)
	r.ntorPub, _ = curve25519.X25519(r.ntorPriv, curve25519.Basepoint)
}

// ntorReply does the relay's side of the ntor handshake (tor-spec) with its onion key and
// the client's NODEID | KEYID | X. It returns HLEN | Y | AUTH and the hop's state.
func ntorReply(onionKey, client []byte) ([]byte, relayHop) {
	const protoID = "ntor-curve25519-sha256-1"
	nodeID, keyID, clientPK := client[:20], client[20:52], client[52:84]
	y := make([]byte, 32)
	_, _ = rand.Read(y)
	pk, _ := curve25519.X25519(y, curve25519.Basepoint)
	xy, _ := curve25519.X25519(y, clientPK)
	xb, _ := curve25519.X25519(onionKey, clientPK)

	mac := func(tweak string, msg []byte) []byte {
		h := hmac.New(sha256.New, []byte(protoID+tweak))
		_, _ = h.Write(msg)
		return h.Sum(nil)
	}
	secret := slices.Concat(xy, xb, nodeID, keyID, clientPK, pk, []byte(protoID))
	auth := mac(":mac", slices.Concat(mac(":verify", secret), nodeID, keyID, pk, clientPK, []byte(protoID+"Server")))
	keys, err := hkdf.Key(sha256.New, secret, []byte(protoID+":key_extract"), protoID+":key_expand", 72)
	if err != nil {
		panic(err)
	}

	return slices.Concat([]byte{0, 64}, pk, auth), newRelayHop(keys)
}

// newRelayHop returns the state for the keys Df, Db, Kf and Kb.
func newRelayHop(keys []byte) relayHop {
	stream := func(key []byte) cipher.Stream {
		block, err := aes.NewCipher(key)
		if err != nil {
			panic(err)
		}
		return cipher.NewCTR(block, make([]byte, aes.BlockSize))
	}
	digest := func(seed []byte) hash.Hash {
		h := sha1.New()
		_, _ = h.Write(seed)
		return h
	}
	return relayHop{kf: stream(keys[40:56]), kb: stream(keys[56:72]), df: digest(keys[:20]), db: digest(keys[20:40])}
}

// fastReply does the relay's side of CREATE_FAST with the client's X. It writes the
// payload of the CREATED_FAST cell and returns the hop's state.
func fastReply(x, created []byte) relayHop {
	_, _ = rand.Read(created[:20])
	var keys []byte
	for i := range byte(5) {
		block := sha1.Sum(slices.Concat(x, created[:20], []byte{i}))
		keys = append(keys, block[:]...)
	}
	copy(created[20:40], keys)
	return newRelayHop(keys[20:])
}
