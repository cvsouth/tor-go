package stream_test

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"hash"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/link"
)

// This file is a local fake of the relays behind one link. It speaks real
// CREATE2/EXTEND2 ntor and real relay crypto, so tests can build multi-hop
// circuits through the public API and then make any hop send any cell.

var quiet = slog.New(slog.DiscardHandler)

// relayHop is the relay side of one hop's keys.
type relayHop struct {
	kf, kb cipher.Stream
	df, db hash.Hash
}

func newRelayHop(kf, kb, df, db []byte, newHash func() hash.Hash) *relayHop {
	h := &relayHop{kf: newCTR(kf), kb: newCTR(kb), df: newHash(), db: newHash()}
	h.df.Write(df)
	h.db.Write(db)
	return h
}

func newCTR(key []byte) cipher.Stream {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return cipher.NewCTR(block, make([]byte, aes.BlockSize))
}

// relayMsg is a relay message that a hop received from the client.
type relayMsg struct {
	hop      int
	cmd      uint8
	streamID uint16
	data     []byte
	digest   []byte // the hop's running forward digest after this message
	place    int    // how many cells arrived on the link up to this one
}

// sendMe returns the body of the circuit SENDME that acknowledges m.
func (m relayMsg) sendMe() []byte { return append([]byte{1, 0, 20}, m.digest...) }

// fakeCirc is the relay side of one circuit.
type fakeCirc struct {
	net       *fakeNet
	id        uint32
	sendMu    sync.Mutex // keeps cells in the order they were encrypted in
	mu        sync.Mutex
	hops      []*relayHop
	msgs      chan relayMsg // messages from the client, except EXTEND2
	destroyed chan struct{} // receives a value for each DESTROY from the client
	silent    atomic.Bool   // do not answer BEGIN and BEGIN_DIR with CONNECTED
	early     []bool        // for each cell from the client, whether it was RELAY_EARLY; guarded by mu
}

// fakeNet is the relay side of one link.
type fakeNet struct {
	t        *testing.T
	link     *link.Link
	received int // cells from the client
	toRelay  *clientLink
	toClient *io.PipeWriter
	writeMu  sync.Mutex
	key, pub []byte // onion key shared by all the fake relays
	mu       sync.Mutex
	circs    map[uint32]*fakeCirc
	created  chan *fakeCirc

	// sendExtended, if set, replaces the EXTENDED2 reply from hop.
	sendExtended func(fc *fakeCirc, hop int, reply []byte)
}

// clientLink is what the client writes its cells to.
type clientLink struct {
	w       io.Writer
	waiting atomic.Int32 // how many writes have not been taken yet
	mu      chanMutex    // a test that holds it stalls the link
	writes  []int        // how many cells came with each write
}

// chanMutex is a mutex with which the time in a synctest bubble goes on while somebody
// waits for it.
type chanMutex chan struct{}

func (m chanMutex) Lock()   { m <- struct{}{} }
func (m chanMutex) Unlock() { <-m }

func (l *clientLink) Write(p []byte) (int, error) {
	l.waiting.Add(1)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.waiting.Add(-1)
	l.writes = append(l.writes, len(p)/cell.FixedCellLen)
	return l.w.Write(p)
}

func newFakeNet(t *testing.T) *fakeNet {
	t.Helper()
	toClientR, toClientW := io.Pipe()
	fromClientR, fromClientW := io.Pipe()
	n := &fakeNet{
		t:        t,
		toRelay:  &clientLink{w: fromClientW, mu: make(chanMutex, 1)},
		toClient: toClientW,
		key:      make([]byte, 32),
		circs:    make(map[uint32]*fakeCirc),
		created:  make(chan *fakeCirc, 16),
	}
	_, _ = rand.Read(n.key)
	n.pub = x25519(n.key, curve25519.Basepoint)
	n.link = link.NewTestLink(cell.NewReader(bufio.NewReader(toClientR)), cell.NewWriter(n.toRelay))
	n.link.StartReadLoop()

	// Reading and handling are separate, so that a handler that is blocked on the
	// client never stops the client from writing.
	cells := make(chan cell.Cell, 4096)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer close(cells)
		r := cell.NewReader(bufio.NewReader(fromClientR))
		for {
			c, err := r.ReadCell()
			if err != nil {
				return
			}
			cells <- c
		}
	}()
	go func() {
		defer wg.Done()
		for c := range cells {
			n.handle(c)
		}
	}()
	t.Cleanup(func() {
		_ = toClientW.Close()
		_ = fromClientR.Close()
		wg.Wait()
	})
	return n
}

// send delivers one cell to the client.
func (n *fakeNet) send(c cell.Cell) error {
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	_, err := n.toClient.Write(c)
	return err
}

func (n *fakeNet) relayInfo(tag byte) *descriptor.RelayInfo {
	ri := &descriptor.RelayInfo{Address: "192.0.2.1", ORPort: 9001}
	ri.NodeID[0] = tag
	copy(ri.NtorOnionKey[:], n.pub)
	return ri
}

func (n *fakeNet) handle(c cell.Cell) {
	n.received++
	if c.Command() == cell.CmdCreate2 {
		reply, hop := n.ntorServer(c.Payload()[4:88])
		fc := &fakeCirc{
			net:       n,
			id:        c.CircID(),
			hops:      []*relayHop{hop},
			msgs:      make(chan relayMsg, 4096),
			destroyed: make(chan struct{}, 16),
		}
		n.mu.Lock()
		n.circs[fc.id] = fc
		n.mu.Unlock()
		created := cell.NewFixedCell(fc.id, cell.CmdCreated2)
		binary.BigEndian.PutUint16(created.Payload(), uint16(len(reply)))
		copy(created.Payload()[2:], reply)
		_ = n.send(created)
		n.created <- fc
		return
	}

	n.mu.Lock()
	fc := n.circs[c.CircID()]
	n.mu.Unlock()
	switch {
	case c.Command() == cell.CmdCreateFast: // a test whether the link still works
	case fc == nil:
		n.t.Errorf("client sent command %d on unknown circuit 0x%08x", c.Command(), c.CircID())
	case c.Command() == cell.CmdDestroy:
		fc.destroyed <- struct{}{}
	default:
		if m, ok := fc.decrypt(c); ok {
			fc.noteEarly(c.Command() == cell.CmdRelayEarly, m.cmd)
			m.place = n.received
			fc.handle(m)
		} else {
			n.t.Errorf("no hop recognized the client's cell")
		}
	}
}

// noteEarly checks what every relay does about RELAY_EARLY: it closes a circuit with more
// than 8 of them, or with EXTEND2 in another cell.
func (fc *fakeCirc) noteEarly(early bool, cmd uint8) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	fc.early = append(fc.early, early)
	if cmd == circuit.RelayExtend2 && !early {
		fc.net.t.Error("client sent EXTEND2, but not as RELAY_EARLY")
	}
	if n := fc.earlyCells(); early && n > 8 {
		fc.net.t.Errorf("client sent %d RELAY_EARLY cells on a circuit", n)
	}
}

// earlyCells returns how many RELAY_EARLY cells have arrived. The caller holds mu.
func (fc *fakeCirc) earlyCells() (n int) {
	for _, early := range fc.early {
		if early {
			n++
		}
	}
	return n
}

// decrypt peels the layers of a client cell until a hop recognizes it.
func (fc *fakeCirc) decrypt(c cell.Cell) (relayMsg, bool) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	p := append([]byte(nil), c.Payload()...)
	for i, h := range fc.hops {
		h.kf.XORKeyStream(p, p)
		if !h.recognizes(p) {
			continue
		}
		length := int(binary.BigEndian.Uint16(p[9:]))
		return relayMsg{
			hop:      i,
			cmd:      p[0],
			streamID: binary.BigEndian.Uint16(p[3:]),
			data:     p[11 : 11+length],
			digest:   h.df.Sum(nil)[:20],
		}, true
	}
	return relayMsg{}, false
}

// recognizes reports whether p is a message for this hop, and if so adds it to the
// hop's running digest.
func (h *relayHop) recognizes(p []byte) bool {
	if p[1] != 0 || p[2] != 0 {
		return false
	}
	before, err := h.df.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		panic(err)
	}
	zeroed := append([]byte(nil), p...)
	clear(zeroed[5:9])
	h.df.Write(zeroed)
	if bytes.Equal(h.df.Sum(nil)[:4], p[5:9]) {
		return true
	}
	if err := h.df.(encoding.BinaryUnmarshaler).UnmarshalBinary(before); err != nil {
		panic(err)
	}
	return false
}

func (fc *fakeCirc) handle(m relayMsg) {
	switch m.cmd {
	case circuit.RelayExtend2:
		reply, hop := fc.net.ntorServer(m.data[len(m.data)-84:])
		reply = append([]byte{0, byte(len(reply))}, reply...)
		fc.addHop(hop) // before replying: the client may use the hop at once
		if fc.net.sendExtended != nil {
			fc.net.sendExtended(fc, m.hop, reply)
		} else {
			fc.send(m.hop, circuit.RelayExtended2, 0, reply)
		}
		return
	case circuit.RelayBegin, circuit.RelayBeginDir:
		if !fc.silent.Load() {
			fc.send(m.hop, circuit.RelayConnected, m.streamID, nil)
		}
	}
	fc.msgs <- m
}

func (fc *fakeCirc) addHop(h *relayHop) {
	fc.mu.Lock()
	fc.hops = append(fc.hops, h)
	fc.mu.Unlock()
}

// build makes the cell that the client receives when hop originates a message.
func (fc *fakeCirc) build(hop int, cellCmd, cmd uint8, streamID uint16, data []byte) cell.Cell {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	c := cell.NewFixedCell(fc.id, cellCmd)
	p := c.Payload()
	p[0] = cmd
	binary.BigEndian.PutUint16(p[3:], streamID)
	binary.BigEndian.PutUint16(p[9:], uint16(len(data)))
	copy(p[11:], data)
	fc.hops[hop].db.Write(p)
	copy(p[5:9], fc.hops[hop].db.Sum(nil))
	for i := hop; i >= 0; i-- {
		fc.hops[i].kb.XORKeyStream(p, p)
	}
	return c
}

// send makes hop originate a message. It fails silently once the link is closed.
func (fc *fakeCirc) send(hop int, cmd uint8, streamID uint16, data []byte) {
	fc.sendMu.Lock()
	defer fc.sendMu.Unlock()
	_ = fc.net.send(fc.build(hop, cell.CmdRelay, cmd, streamID, data))
}

// digest returns hop's running backward digest, as carried in a SENDME.
func (fc *fakeCirc) digest(hop int) []byte {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return fc.hops[hop].db.Sum(nil)[:20]
}

// next returns the client's next message with the given command, skipping others.
func (fc *fakeCirc) next(t *testing.T, cmd uint8) relayMsg {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case m := <-fc.msgs:
			if m.cmd == cmd {
				return m
			}
		case <-timeout:
			t.Fatalf("client did not send relay command %d", cmd)
		}
	}
}

// buildCircuit builds a circuit with the given number of hops.
func (n *fakeNet) buildCircuit(t *testing.T, hops int) (*circuit.Circuit, *fakeCirc) {
	t.Helper()
	c, err := circuit.Create(n.link, n.relayInfo(1), quiet)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	fc := <-n.created
	for i := 2; i <= hops; i++ {
		if err := c.Extend(n.relayInfo(byte(i)), quiet); err != nil {
			t.Fatalf("Extend to hop %d: %v", i, err)
		}
	}
	return c, fc
}

// ntorServer is the relay side of the ntor handshake. The client's data is
// ID(20) | B(32) | X(32); the reply is Y(32) | AUTH(32).
func (n *fakeNet) ntorServer(clientData []byte) ([]byte, *relayHop) {
	const protoID = "ntor-curve25519-sha256-1"
	id, clientPub := clientData[:20], clientData[52:84]
	y := make([]byte, 32)
	_, _ = rand.Read(y)
	serverPub := x25519(y, curve25519.Basepoint)

	secret := concat(x25519(y, clientPub), x25519(n.key, clientPub), id, n.pub, clientPub, serverPub, []byte(protoID))
	verify := hmacSHA256(secret, protoID+":verify")
	auth := hmacSHA256(concat(verify, id, n.pub, serverPub, clientPub, []byte(protoID+"Server")), protoID+":mac")

	k := make([]byte, 72) // Df(20) | Db(20) | Kf(16) | Kb(16)
	kdf := hkdf.New(sha256.New, secret, []byte(protoID+":key_extract"), []byte(protoID+":key_expand"))
	_, _ = io.ReadFull(kdf, k)
	return concat(serverPub, auth), newRelayHop(k[40:56], k[56:72], k[:20], k[20:40], sha1.New)
}

func x25519(scalar, point []byte) []byte {
	out, err := curve25519.X25519(scalar, point)
	if err != nil {
		panic(err)
	}
	return out
}

func hmacSHA256(msg []byte, key string) []byte {
	h := hmac.New(sha256.New, []byte(key))
	h.Write(msg)
	return h.Sum(nil)
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// read is one Read on s that fails the test if it blocks.
func read(t *testing.T, s io.Reader) (string, error) {
	t.Helper()
	type result struct {
		data string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		buf := make([]byte, circuit.MaxRelayDataLen)
		n, err := s.Read(buf)
		done <- result{string(buf[:n]), err}
	}()
	select {
	case r := <-done:
		return r.data, r.err
	case <-time.After(5 * time.Second):
		t.Fatal("Read is still blocked")
		return "", nil
	}
}

// waitDone fails the test unless the circuit dies soon.
func waitDone(t *testing.T, c *circuit.Circuit) {
	t.Helper()
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("circuit is still open")
	}
}

// expectDestroy fails the test unless the client tells the relays that the circuit is gone.
func (fc *fakeCirc) expectDestroy(t *testing.T) {
	t.Helper()
	select {
	case <-fc.destroyed:
	case <-time.After(5 * time.Second):
		t.Fatal("client did not send DESTROY")
	}
}
