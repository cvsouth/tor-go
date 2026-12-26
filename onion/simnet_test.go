package onion

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/edwards25519"
	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/link"
	"golang.org/x/crypto/curve25519"
)

// This file simulates enough of the Tor network, in memory, to run
// ConnectOnionService against an onion service: simService is the service and
// simNet is every relay the client builds a circuit to.

// simIntro is an introduction point and the service's keys for it.
type simIntro struct {
	ip       string
	onionKey [32]byte
	authKey  ed25519.PublicKey
	encPriv  []byte // curve25519
	encPub   []byte
	encEd    ed25519.PublicKey // encPub as an Ed25519 key, for enc-key-cert
}

func newSimIntro(t testing.TB, ip string) simIntro {
	t.Helper()
	in := simIntro{ip: ip}
	in.authKey, _ = simKey(t)
	encEd, seed := simKey(t)
	scalar := sha512.Sum512(seed.Seed())
	point, err := new(edwards25519.Point).SetBytes(encEd)
	if err != nil {
		t.Fatal(err)
	}
	in.encPriv, in.encPub, in.encEd = scalar[:32], point.BytesMontgomery(), encEd
	_, _ = rand.Read(in.onionKey[:])
	return in
}

func simKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// simService is an onion service during one time period.
type simService struct {
	addr        string
	blinded     [32]byte
	subcred     [32]byte
	blindedPriv *edwards25519.Scalar
	descKey     ed25519.PrivateKey // descriptor signing key
	revision    uint64             // of its descriptor
	intros      []simIntro
	clients     []*ecdh.PublicKey // If not empty, it lets in only these

	identity ed25519.PrivateKey
}

func newSimService(t testing.TB, period int64, introIPs ...string) *simService {
	t.Helper()
	pub, priv := simKey(t)
	checksum := sha3.Sum256(append(append([]byte(".onion checksum"), pub...), 3))
	raw := append(append(slices.Clone(pub), checksum[:2]...), 3)
	s := &simService{
		addr:     strings.ToLower(base32.StdEncoding.EncodeToString(raw)) + ".onion",
		revision: 42,
		identity: priv,
	}
	s.enterPeriod(t, period, defaultTimePeriodLength)

	_, s.descKey = simKey(t)
	for _, ip := range introIPs {
		s.intros = append(s.intros, newSimIntro(t, ip))
	}
	return s
}

// enterPeriod derives the service's keys for a time period of the given length.
func (s *simService) enterPeriod(t testing.TB, period, length int64) {
	t.Helper()
	pub := s.identity.Public().(ed25519.PublicKey)
	id := [32]byte(pub)
	var err error
	if s.blinded, err = BlindPublicKey(id, period, length); err != nil {
		t.Fatal(err)
	}
	s.subcred = Subcredential(id, s.blinded)

	// The blinded private key is h * a, with h as in BlindPublicKey.
	h := sha3.New256()
	for _, b := range [][]byte{blindString, pub, ed25519Basepoint, buildBlindNonce(period, length)} {
		_, _ = h.Write(b)
	}
	hScalar, err := new(edwards25519.Scalar).SetBytesWithClamping(h.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	expanded := sha512.Sum512(s.identity.Seed())
	a, err := new(edwards25519.Scalar).SetBytesWithClamping(expanded[:32])
	if err != nil {
		t.Fatal(err)
	}
	s.blindedPriv = new(edwards25519.Scalar).Multiply(hScalar, a)
}

// signBlinded signs with the blinded private key. That is a bare scalar without
// a seed, so crypto/ed25519 cannot do it.
func (s *simService) signBlinded(msg []byte) []byte {
	var nonce [64]byte
	_, _ = rand.Read(nonce[:])
	r, _ := new(edwards25519.Scalar).SetUniformBytes(nonce[:])
	sig := new(edwards25519.Point).ScalarBaseMult(r).Bytes()
	digest := sha512.Sum512(append(append(slices.Clone(sig), s.blinded[:]...), msg...))
	k, _ := new(edwards25519.Scalar).SetUniformBytes(digest[:])
	return append(sig, new(edwards25519.Scalar).MultiplyAdd(k, s.blindedPriv, r).Bytes()...)
}

// simCert describes a cert-spec certificate.
type simCert struct {
	certType byte
	expires  time.Time
	key      []byte
	exts     []byte // N_EXTENSIONS and the extensions
	sign     func([]byte) []byte
}

func (c simCert) encode() []byte {
	b := binary.BigEndian.AppendUint32([]byte{1, c.certType}, uint32(c.expires.Unix()/3600))
	b = append(append(append(b, 1), c.key...), c.exts...)
	return append(b, c.sign(b)...)
}

// signedWith encodes a single signed-with-ed25519-key extension.
func signedWith(key []byte) []byte {
	return append([]byte{1, 0, 32, 4, 0}, key...)
}

// signingCert returns a valid descriptor-signing-key-cert, for tests to alter.
func (s *simService) signingCert() simCert {
	return simCert{
		certType: 0x08,
		expires:  time.Now().Add(54 * time.Hour),
		key:      s.descKey.Public().(ed25519.PublicKey),
		exts:     signedWith(s.blinded[:]),
		sign:     s.signBlinded,
	}
}

// descriptor returns the service's signed descriptor.
func (s *simService) descriptor(t *testing.T) string {
	t.Helper()
	return s.signDescriptor(s.unsignedDescriptor(t, s.signingCert()))
}

func (s *simService) signDescriptor(text string) string {
	sig := ed25519.Sign(s.descKey, []byte("Tor onion service descriptor sig v3"+text))
	return text + "signature " + base64.RawStdEncoding.EncodeToString(sig) + "\n"
}

func (s *simService) unsignedDescriptor(t *testing.T, cert simCert) string {
	t.Helper()
	lines, cookie := s.authLines(t)
	return s.outerLayer(t, cert, lines+"encrypted\n"+s.encryptLayer(t, s.introText(), "hsdir-encrypted-data", cookie...))
}

// outerLayer returns an unsigned descriptor with the given text in its middle layer.
func (s *simService) outerLayer(t testing.TB, cert simCert, middle string) string {
	t.Helper()
	return "hs-descriptor 3\ndescriptor-lifetime 180\ndescriptor-signing-key-cert\n" + simPEM(cert) +
		fmt.Sprintf("revision-counter %d\nsuperencrypted\n", s.revision) + s.encryptLayer(t, middle, "hsdir-superencrypted-data")
}

// authLines returns what the first layer has about the clients that the service lets in,
// and the descriptor cookie, which is empty if it lets in all.
func (s *simService) authLines(t testing.TB) (lines string, cookie []byte) {
	t.Helper()
	random := func(size int) []byte {
		b := make([]byte, size)
		_, _ = rand.Read(b)
		return b
	}
	b64 := base64.RawStdEncoding.EncodeToString
	ephemeral := simClientKey(t)
	lines = "desc-auth-type x25519\ndesc-auth-ephemeral-key " + base64.StdEncoding.EncodeToString(ephemeral.PublicKey().Bytes()) + "\n"
	if len(s.clients) > 0 {
		cookie = random(cookieLen)
	}
	for i := range 16 { // As in C Tor, there are always so many, some of them random
		id, iv, encrypted := random(clientIDLen), random(aes.BlockSize), random(cookieLen)
		if j := i - 5; j >= 0 && j < len(s.clients) {
			clientID, key, err := cookieKeys(ephemeral, s.clients[j], s.subcred)
			if err != nil {
				t.Fatal(err)
			}
			block, err := aes.NewCipher(key)
			if err != nil {
				t.Fatal(err)
			}
			id = clientID
			cipher.NewCTR(block, iv).XORKeyStream(encrypted, cookie)
		}
		lines += "auth-client " + b64(id) + " " + b64(iv) + " " + b64(encrypted) + "\n"
	}
	return lines, cookie
}

func simClientKey(t testing.TB) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (s *simService) encryptLayer(t testing.TB, text, purpose string, cookie ...byte) string {
	t.Helper()
	blob, err := encryptDescriptorLayer([]byte(text), slices.Concat(s.blinded[:], cookie), s.subcred[:], s.revision, purpose)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "MESSAGE", Bytes: blob}))
}

func (s *simService) introText() string {
	cert := s.signingCert()
	cert.exts = signedWith(cert.key)
	cert.sign = func(msg []byte) []byte { return ed25519.Sign(s.descKey, msg) }
	b64 := base64.StdEncoding.EncodeToString

	text := "create2-formats 2\n"
	for _, in := range s.intros {
		specs := append([]byte{2, 0, 6}, net.ParseIP(in.ip).To4()...)
		specs = append(append(specs, 0x23, 0x29, 2, 20), bytes.Repeat([]byte{7}, 20)...)
		text += "introduction-point " + b64(specs) + "\nonion-key ntor " + b64(in.onionKey[:]) + "\n"
		cert.certType, cert.key = 0x09, in.authKey
		text += "auth-key\n" + simPEM(cert) + "enc-key ntor " + b64(in.encPub) + "\n"
		cert.certType, cert.key = 0x0b, in.encEd
		text += "enc-key-cert\n" + simPEM(cert)
	}
	return text
}

func simPEM(c simCert) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "ED25519 CERT", Bytes: c.encode()}))
}

// openIntroduce does the service's side of INTRODUCE2. It returns the client's
// message and ephemeral key.
func (s *simService) openIntroduce(in simIntro, body []byte) (plain, clientPK []byte, err error) {
	const headerLen = 20 + 1 + 2 + 32 + 1
	if len(body) < headerLen+32+32 {
		return nil, nil, fmt.Errorf("INTRODUCE1 too short: %d bytes", len(body))
	}
	clientPK = body[headerLen : headerLen+32]
	encrypted, mac := body[headerLen+32:len(body)-32], body[len(body)-32:]
	bx, err := curve25519.X25519(in.encPriv, clientPK)
	if err != nil {
		return nil, nil, err
	}
	kdf := sha3.NewSHAKE256()
	for _, b := range [][]byte{buildIntroSecretInput(bx, in.authKey, clientPK, in.encPub), tHsenc, mHsexpand, s.subcred[:]} {
		_, _ = kdf.Write(b)
	}
	keys := make([]byte, 64)
	_, _ = kdf.Read(keys)
	if string(hsMAC(keys[32:], body[:len(body)-32])) != string(mac) {
		return nil, nil, fmt.Errorf("INTRODUCE1 MAC mismatch")
	}
	plain = make([]byte, len(encrypted))
	simCTR(keys[:32]).XORKeyStream(plain, encrypted)
	return plain, clientPK, nil
}

// simRendezvous is the service's answer to an introduction.
type simRendezvous struct {
	body []byte // RENDEZVOUS2
	hop  simHop // the service's end of the new hop
}

func acceptIntroduce(in simIntro, clientPK []byte) simRendezvous {
	y := make([]byte, 32)
	_, _ = rand.Read(y)
	pk, _ := curve25519.X25519(y, curve25519.Basepoint)
	xy, _ := curve25519.X25519(y, clientPK)
	bx, _ := curve25519.X25519(in.encPriv, clientPK)
	secret := buildRendSecretInput(xy, bx, in.authKey, in.encPub, clientPK, pk)
	auth := slices.Concat(hsMAC(secret, tHsverify), in.authKey, in.encPub, pk, clientPK, []byte(hsNtorProtoid), []byte("Server"))

	df, db, kf, kb := HsNtorExpandKeys(hsMAC(secret, tHsenc))
	hdf, hdb := NewRendezvousDigests(df, db)
	return simRendezvous{append(pk, hsMAC(auth, tHsmac)...), simHop{simCTR(kf[:]), simCTR(kb[:]), hdf, hdb}}
}

// simNet builds circuits whose far end it plays itself. A circuit without a
// target ends at a rendezvous point, one to an address of an introduction point
// of svc ends there, and any other ends at an HSDir.
type simNet struct {
	t   *testing.T
	svc *simService
	// hsdir returns what the nth HSDir asked (from 1) serves; "" is a 404,
	// simStall no reply at all, and simTrickle one that never ends. If nil, every
	// HSDir serves the service's descriptor.
	hsdir func(n int) string
	// establish returns whether the nth relay asked (from 1) becomes a rendezvous
	// point. One that does not ends the circuit. If nil, all do.
	establish func(n int) bool
	// introduce returns what becomes of the nth introduction (from 1). If nil,
	// all are delivered.
	introduce func(n int) simDelivery
	// ack returns the bodies of the INTRODUCE_ACKs for the nth introduction (from 1). If
	// nil, there is one that says whether it was refused.
	ack func(n int) [][]byte
	// begin returns the service's reply to the nth BEGIN (from 1): RELAY_CONNECTED,
	// RELAY_END, or 0 for none. If nil, all streams are connected.
	begin func(n int) uint8
	// respond, if not nil, is what the service does with each DATA message
	// instead of echoing it.
	respond func(p *simPeer, m simMessage)
	// build, if not nil, runs before each circuit is built. An error from it
	// fails the build.
	build func(addr string) error

	mu     sync.Mutex
	built  []string // address of each circuit's target, "" for a rendezvous point or none yet
	peers  []*simPeer
	hsdirs int
	rends  map[[20]byte]chan simRendezvous // by cookie
	intros [][]byte                        // decrypted introductions, in order
	begins [][]byte                        // BEGIN messages the service received
}

const (
	simStall   = "stall"
	simTrickle = "trickle"
)

// simDelivery is what becomes of an introduction.
type simDelivery int

const (
	simDelivered simDelivery = iota
	simRefused               // the introduction point replies with a failure
	simLost                  // the service's circuit to the rendezvous point fails
)

// builtTo returns how many circuits were built to addr.
func (n *simNet) builtTo(addr string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	count := 0
	for _, b := range n.built {
		if b == addr {
			count++
		}
	}
	return count
}

// openCircuits returns how many circuits the client has not closed.
func (n *simNet) openCircuits() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	open := 0
	for _, p := range n.peers {
		select {
		case <-p.done:
		default:
			open++
		}
	}
	return open
}

// destroyCircuits has a relay end every circuit that the client has not closed.
func (n *simNet) destroyCircuits() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, p := range n.peers {
		select {
		case <-p.done:
		default:
			p.toClient <- cell.NewFixedCell(p.id, cell.CmdDestroy)
		}
	}
}

// simRendezvousIPv6 is the IPv6 address of the rendezvous points.
var simRendezvousIPv6 = netip.MustParseAddrPort("[2001:db8::9]:9009")

func (n *simNet) BuildCircuit(target *descriptor.RelayInfo) (*BuiltCircuit, error) {
	addr, last := "", &descriptor.RelayInfo{Address: "10.9.9.9", ORPort: 9001, NodeID: [20]byte{9}, NtorOnionKey: [32]byte{9}, Ed25519ID: [32]byte{99}, IPv6: simRendezvousIPv6}
	if target != nil {
		addr, last = target.Address, target
	}
	n.mu.Lock()
	n.built = append(n.built, addr)
	id := uint32(len(n.built)) | 0x80000000
	n.mu.Unlock()
	if n.build != nil {
		if err := n.build(addr); err != nil {
			return nil, err
		}
	}

	keys := make([]byte, 72)
	_, _ = rand.Read(keys)
	hop := func() simHop {
		return simHop{simCTR(keys[:16]), simCTR(keys[16:32]), simSHA1(keys[32:52]), simSHA1(keys[52:])}
	}

	pr, pw := io.Pipe()
	p := &simPeer{
		t: n.t, id: id, addr: addr, pr: pr, r: cell.NewReader(bufio.NewReader(pr)),
		toClient: make(chan cell.Cell, 256), done: make(chan struct{}), hops: []simHop{hop()},
	}
	n.mu.Lock()
	n.peers = append(n.peers, p)
	n.mu.Unlock()
	circ := circuit.NewTestCircuit(id, &link.CircuitReceiver{Cells: p.toClient, Done: p.done})
	circ.Link = &link.Link{Writer: cell.NewWriter(pw)}
	h := hop()
	circ.AddHop(circuit.NewHop(h.kf, h.kb, h.df, h.db))

	go func() {
		if err := n.serve(p); err != nil {
			n.t.Errorf("simulated relay %q: %v", p.addr, err)
		}
		_, _ = io.Copy(io.Discard, pr) // so that the client's writes never block
	}()
	return &BuiltCircuit{Circuit: circ, LinkCloser: p, LastHop: last}, nil
}

func (n *simNet) ExtendCircuit(built *BuiltCircuit, target *descriptor.RelayInfo) (*BuiltCircuit, error) {
	p := built.LinkCloser.(*simPeer)
	n.mu.Lock()
	p.addr = target.Address
	n.built[p.id&^0x80000000-1] = target.Address
	n.mu.Unlock()
	if n.build != nil {
		if err := n.build(target.Address); err != nil {
			_ = p.Close()
			return nil, err
		}
	}
	built.LastHop = target
	return built, nil
}

// serve plays the last hop of a circuit until the client closes it.
func (n *simNet) serve(p *simPeer) error {
	m, ok := p.recv() // The circuit is not extended after that
	if !ok {
		return nil
	}
	if p.addr == "" {
		return n.serveRendezvous(p, m)
	}
	for _, in := range n.svc.intros {
		if in.ip == p.addr {
			return n.serveIntro(p, in, m)
		}
	}
	n.serveHSDir(p, m)
	return nil
}

func (n *simNet) serveHSDir(p *simPeer, begin simMessage) {
	n.mu.Lock()
	n.hsdirs++
	nth := n.hsdirs
	n.mu.Unlock()

	var desc string
	if n.hsdir != nil {
		desc = n.hsdir(nth)
	} else {
		desc = n.svc.descriptor(n.t)
	}
	resp := fmt.Sprintf("HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(desc), desc)
	if desc == "" {
		resp = "HTTP/1.0 404 Not found\r\n\r\n"
	}

	p.send(circuit.RelayConnected, begin.streamID, nil)
	if _, ok := p.recv(); !ok { // the GET request
		return
	}
	if desc == simStall {
		<-p.done
		return
	}
	go func() { _, _ = io.Copy(io.Discard, p.pr) }()
	for desc == simTrickle {
		select {
		case <-p.done:
			return
		case <-time.After(7 * time.Second):
			p.send(circuit.RelayData, begin.streamID, []byte("x"))
		}
	}
	for chunk := range slices.Chunk([]byte(resp), circuit.MaxRelayDataLen) {
		p.send(circuit.RelayData, begin.streamID, chunk)
	}
	p.send(circuit.RelayEnd, begin.streamID, []byte{6})
}

func (n *simNet) serveIntro(p *simPeer, in simIntro, m simMessage) error {
	if m.cmd != circuit.RelayIntroduce1 {
		return fmt.Errorf("got relay command %d, want INTRODUCE1", m.cmd)
	}
	plain, clientPK, err := n.svc.openIntroduce(in, m.data)
	if err != nil {
		return err
	}

	n.mu.Lock()
	// Like C Tor, the service drops an introduction whose cookie it has seen.
	replay := slices.ContainsFunc(n.intros, func(b []byte) bool { return bytes.Equal(b[:20], plain[:20]) })
	n.intros = append(n.intros, plain)
	nth := len(n.intros)
	rend := n.rends[[20]byte(plain[:20])]
	n.mu.Unlock()

	outcome := simDelivered
	if n.introduce != nil {
		outcome = n.introduce(nth)
	}
	acks := [][]byte{{0, 0, 0}}
	if outcome == simRefused {
		acks = [][]byte{{0, 1, 0}}
	}
	if n.ack != nil {
		acks = n.ack(nth)
	}
	for _, body := range acks {
		p.send(circuit.RelayIntroduceAck, 0, body)
	}
	if outcome != simDelivered || replay {
		return nil
	}
	if rend == nil {
		return fmt.Errorf("introduction names an unknown rendezvous cookie")
	}
	rend <- acceptIntroduce(in, clientPK)
	return nil
}

// serveRendezvous plays the rendezvous point and, once the service has answered,
// the service, which echoes what it receives.
func (n *simNet) serveRendezvous(p *simPeer, m simMessage) error {
	if m.cmd != circuit.RelayEstablishRendezvous || len(m.data) != 20 {
		return fmt.Errorf("got relay command %d, want ESTABLISH_RENDEZVOUS", m.cmd)
	}
	answer := make(chan simRendezvous, 1)
	n.mu.Lock()
	if n.rends == nil {
		n.rends = make(map[[20]byte]chan simRendezvous)
	}
	n.rends[[20]byte(m.data)] = answer
	nth := len(n.rends)
	n.mu.Unlock()
	if n.establish != nil && !n.establish(nth) {
		p.toClient <- cell.NewFixedCell(p.id, cell.CmdDestroy)
		return nil
	}
	p.send(circuit.RelayRendezvousEstablished, 0, nil)

	select {
	case r := <-answer:
		p.send(circuit.RelayRendezvous2, 0, r.body)
		p.hops = append(p.hops, r.hop)
	case <-p.done:
		return nil
	}

	for m, ok := p.recv(); ok; m, ok = p.recv() {
		switch m.cmd {
		case circuit.RelayBegin:
			n.mu.Lock()
			n.begins = append(n.begins, m.data)
			nth := len(n.begins)
			n.mu.Unlock()
			reply := uint8(circuit.RelayConnected)
			if n.begin != nil {
				reply = n.begin(nth)
			}
			if reply != 0 {
				p.send(reply, m.streamID, nil)
			}
		case circuit.RelayData:
			if n.respond != nil {
				n.respond(p, m)
			} else {
				p.send(circuit.RelayData, m.streamID, m.data)
			}
		}
	}
	return nil
}

type simHop struct {
	kf, kb cipher.Stream
	df, db hash.Hash
}

func simCTR(key []byte) cipher.Stream {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return cipher.NewCTR(block, make([]byte, aes.BlockSize))
}

func simSHA1(seed []byte) hash.Hash {
	h := sha1.New()
	_, _ = h.Write(seed)
	return h
}

// simPeer is the far end of one circuit. Closing it is how the client closes
// the circuit's link.
type simPeer struct {
	t        *testing.T
	id       uint32
	addr     string // of the last hop, "" for a rendezvous point or none yet; set before the client sends anything
	hops     []simHop
	toClient chan cell.Cell
	pr       *io.PipeReader
	r        *cell.Reader
	done     chan struct{}
	once     sync.Once
}

func (p *simPeer) Close() error {
	p.once.Do(func() {
		close(p.done)
		_ = p.pr.CloseWithError(io.ErrClosedPipe)
	})
	return nil
}

type simMessage struct {
	cmd      uint8
	streamID uint16
	data     []byte
}

// recv returns the next message for the last hop, or false once the client has
// closed the circuit.
func (p *simPeer) recv() (simMessage, bool) {
	c, err := p.r.ReadCell()
	if err != nil || c.Command() == cell.CmdDestroy {
		return simMessage{}, false
	}
	b := slices.Clone(c.Payload())
	for _, h := range p.hops {
		h.kf.XORKeyStream(b, b)
	}
	digest := [4]byte(b[relayDigestOff:])
	clear(b[relayDigestOff : relayDigestOff+4])
	last := p.hops[len(p.hops)-1]
	_, _ = last.df.Write(b)
	if [4]byte(last.df.Sum(nil)) != digest {
		p.t.Errorf("simulated relay: client message has a bad digest")
		return simMessage{}, false
	}
	n := int(binary.BigEndian.Uint16(b[relayLengthOff:]))
	return simMessage{b[relayCommandOff], binary.BigEndian.Uint16(b[relayStreamIDOff:]), b[relayDataOff : relayDataOff+n]}, true
}

// send sends a message from the last hop.
func (p *simPeer) send(cmd uint8, streamID uint16, data []byte) {
	last := len(p.hops) - 1
	c := buildRelayCell(p.id, cmd, streamID, data, p.hops[last].kb, p.hops[last].db)
	for i := last - 1; i >= 0; i-- {
		p.hops[i].kb.XORKeyStream(c.Payload(), c.Payload())
	}
	select {
	case p.toClient <- c:
	case <-p.done:
	}
}

// simConsensus returns a consensus with n HSDirs at 10.1.0.1 and up.
func simConsensus(n int) *directory.Consensus {
	c := &directory.Consensus{
		ValidAfter:              time.Now(),
		SharedRandCurrentValue:  make([]byte, 32),
		SharedRandPreviousValue: make([]byte, 32),
	}
	for i := range n {
		r := makeTestRelay(byte(i+1), true)
		r.Address, r.ORPort, r.HasNtorKey = fmt.Sprintf("10.1.0.%d", i+1), 9001, true
		c.Relays = append(c.Relays, r)
	}
	return c
}

var simLogger = slog.New(slog.DiscardHandler)
