// Package circuit builds circuits through relays, and encrypts and decrypts what is
// sent through them.
package circuit

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/link"
	"github.com/cvsouth/tor-go/ntor"
)

// Hop holds the encryption state for one circuit hop.
type Hop struct {
	kf cipher.Stream // Forward AES-128-CTR (client→relay)
	kb cipher.Stream // Backward AES-128-CTR (relay→client)
	df hash.Hash     // Forward running SHA-1 digest
	db hash.Hash     // Backward running SHA-1 digest

	addr string // Address and OR port of the relay; empty for an onion service's hop
}

// MaxRelayEarly is the maximum number of RELAY_EARLY cells per circuit (tor-spec §5.6).
const MaxRelayEarly = 8

// Circuit-level flow control constants.
const (
	circSendMeWindow = 100  // Send circuit SENDME every 100 DATA cells received
	initCircWindow   = 1000 // Initial circuit-level receive window
	sendMeVersion    = 1    // SENDME v1 version byte
	sendMeDigestLen  = 20   // onion service hops have longer digests, which are truncated
)

// streamQueueLen is the capacity of a stream's cell queue: CONNECTED, the 500 DATA
// cells of a full stream window and END. Only reading makes the relay's window grow
// again, so a relay that keeps to it can never overflow the queue.
const streamQueueLen = 502

// CellReader abstracts cell reading so the circuit can be tested without real TLS.
type CellReader interface {
	ReadCell() (cell.Cell, error)
}

// RelayCell holds a decrypted relay cell routed to a stream.
type RelayCell struct {
	HopIdx   int
	Cmd      uint8
	StreamID uint16
	Data     []byte
	Digest   []byte // backward digest snapshot after decryption (for SENDME v1)
}

// StreamReceiver receives relay cells for a single stream.
// Cells is never closed, because the read loop may be sending on it at any time.
// Consumers must select on Done, which is closed when no more cells will come: the
// relay sent END, the stream was unregistered or the circuit is gone. Cells queued
// before that, including the END, are still in Cells.
type StreamReceiver struct {
	Cells chan RelayCell
	Done  <-chan struct{}

	// OnSendMe, if set, is called for each stream-level SENDME instead of putting it
	// in Cells. It runs in the read loop, so it must not block, and an error from it
	// closes the circuit.
	OnSendMe func() error

	done     chan struct{} // writable; Done is read-only alias
	doneOnce sync.Once
	hop      int // index of the hop the stream ends at; only its cells are accepted
}

// closeDone closes the done channel (idempotent).
func (sr *StreamReceiver) closeDone() {
	sr.doneOnce.Do(func() {
		close(sr.done)
	})
}

// Circuit represents an established Tor circuit over a link.
type Circuit struct {
	rmu            sync.Mutex // protects reads: Reader, kb, db
	wmu            sync.Mutex // protects writes: Writer, kf, df, RelayEarlySent
	ID             uint32
	Link           *link.Link
	Hops           []*Hop
	RelayEarlySent int // counts RELAY_EARLY cells up to MaxRelayEarly; begins at 0 or 1

	// ExtendByEd25519ID makes Extend name the next relay by its Ed25519 identity too, if
	// that is known, so that the relay before it checks both identities. Set it to what
	// directory.Consensus.ExtendByEd25519ID returns: a client that differs from the
	// others stands out.
	ExtendByEd25519ID bool

	// ExitAllowsIPv6 reports whether the last relay's exit policy allows a port at IPv6
	// addresses. stream.Begin lets the relay use one for a host name only if it does,
	// as C Tor does. Set it to AllowsIPv6Port of the directory.Relay before use. While
	// it is nil the answer is taken to be yes, which is right for most exits.
	ExitAllowsIPv6 func(port uint16) bool

	// Superseded, if it is not nil, reports whether other circuits are to be used for new
	// streams. Set it before use.
	Superseded func() bool

	// Stream dispatch table
	streams         map[uint16]*StreamReceiver
	nextStreamID    uint16 // where OpenStream starts looking for a free ID; guarded by streamsMu
	streamsMu       sync.RWMutex
	done            chan struct{}  // signals circuit death
	readLoopOnce    sync.Once      // ensures read loop starts only once
	readLoopStarted bool           // true after StartReadLoop; guarded by streamsMu
	destroyOnce     sync.Once      // ensures done channel closes only once
	tornDown        atomic.Bool    // set by the first teardown, the only one that detaches from the link
	destroyCallOnce sync.Once      // ensures Destroy() counts only once in idReleases
	idReleases      atomic.Int32   // calls of releaseID
	cellReader      CellReader     // injectable for testing; defaults to Link.Reader
	setupMu         sync.Mutex     // serializes ReceiveRelaySetup with StartReadLoop
	setupWg         sync.WaitGroup // tracks in-flight ReceiveRelaySetup calls

	// Circuit-level flow control (protected by streamsMu)
	circDataReceived int       // DATA cells received since last circuit SENDME
	circWindow       int       // Circuit-level receive window (init 1000)
	windowUsedUp     time.Time // when TryDecrementCircuitWindow last took the end of it

	dataSent      int      // DATA cells encrypted so far; guarded by wmu
	sendMeDigests [][]byte // digests that the next circuit SENDMEs must carry, oldest first; guarded by streamsMu

	// Circuit-level send window signaling
	circWindowSignal chan struct{} // buffered(1), signaled when circuit SENDME received
}

// Create performs a CREATE2/CREATED2 handshake to build a single-hop circuit. The
// link's read loop must be running, or the reply is never seen. Next, call Extend for
// each further hop, and then StartReadLoop, which streams need.
func Create(l *link.Link, relayInfo *descriptor.RelayInfo, logger *slog.Logger) (*Circuit, error) {
	return CreateWithin(CreateTimeout, l, relayInfo, logger)
}

// CreateWithin is Create with a limit on the wait for the relay's reply.
func CreateWithin(timeout time.Duration, l *link.Link, relayInfo *descriptor.RelayInfo, logger *slog.Logger) (*Circuit, error) {
	hs, err := ntor.NewHandshake(relayInfo.NodeID, relayInfo.NtorOnionKey)
	if err != nil {
		return nil, fmt.Errorf("ntor handshake init: %w", err)
	}
	defer hs.Close() // Zero ephemeral private key on all exit paths

	create2 := cell.NewFixedCell(0, cell.CmdCreate2)
	p := create2.Payload()
	clientData := hs.ClientData()
	binary.BigEndian.PutUint16(p[0:2], 0x0002) // HTYPE = ntor
	binary.BigEndian.PutUint16(p[2:4], 84)     // HLEN = 84
	copy(p[4:88], clientData[:])

	return create(l, orAddr(relayInfo), create2, func(linkRecv *link.CircuitReceiver) (*ntor.KeyMaterial, error) {
		serverData, err := receiveCreated2(linkRecv, timeout)
		if err != nil {
			return nil, err
		}
		km, err := hs.Complete(serverData)
		if err != nil {
			return nil, fmt.Errorf("ntor complete: %w", err)
		}
		return km, nil
	}, logger)
}

// create performs a handshake to build a circuit with one hop, a relay at addr. It gives
// first, the cell that begins the handshake, a circuit ID and sends it. finish has to wait
// for the reply and return the keys.
func create(
	l *link.Link, addr string, first cell.Cell,
	finish func(*link.CircuitReceiver) (*ntor.KeyMaterial, error), logger *slog.Logger,
) (*Circuit, error) {
	if logger == nil {
		logger = slog.Default()
	}

	// Allocate circuit ID with MSB=1, ensuring uniqueness on this link
	var circID uint32
	for attempts := 0; attempts < 16; attempts++ {
		id, err := allocateCircID()
		if err != nil {
			return nil, fmt.Errorf("allocate circuit ID: %w", err)
		}
		if l.ClaimCircID(id) {
			circID = id
			break
		}
	}
	if circID == 0 {
		return nil, fmt.Errorf("failed to allocate unique circuit ID after 16 attempts")
	}
	logger.Debug("circuit ID allocated", "circID", fmt.Sprintf("0x%08x", circID))
	binary.BigEndian.PutUint32(first, circID)

	// Register with the link's circuit dispatch table so the link read loop
	// routes cells for this circuit to our channel.
	linkRecv, err := l.RegisterCircuit(circID)
	if err != nil {
		l.ReleaseCircID(circID)
		return nil, fmt.Errorf("register circuit: %w", err)
	}

	// abandon releases circuit resources on error paths. Other circuits may use
	// the link, so it stays open and the relay has to be told. That write can
	// block, and until it is done the ID must not be used again.
	abandon := func(notifyRelay bool) {
		l.UnregisterCircuit(circID)
		go func() {
			if notifyRelay {
				_ = sendDestroy(l, circID)
			}
			l.ReleaseCircID(circID)
		}()
	}

	logger.Debug("sending CREATE", "circID", fmt.Sprintf("0x%08x", circID), "cmd", first.Command())
	if err := request(l, func() error { return l.Writer.WriteCell(first) }); err != nil {
		abandon(true) // It may still be sent
		return nil, fmt.Errorf("send CREATE: %w", err)
	}

	km, err := finish(linkRecv)
	if err != nil {
		abandon(!errors.Is(err, errDestroyedByRelay))
		return nil, err
	}

	logger.Debug("circuit handshake complete")

	// Initialize AES-128-CTR ciphers with zero IV
	hop, err := initHop(km)
	clear(km.Kf[:])
	clear(km.Kb[:])
	clear(km.Df[:])
	clear(km.Db[:])
	if err != nil {
		abandon(true)
		return nil, fmt.Errorf("init hop: %w", err)
	}
	hop.addr = addr

	return &Circuit{
		ID:               circID,
		Link:             l,
		Hops:             []*Hop{hop},
		RelayEarlySent:   mathrand.IntN(2), // C Tor too sends 8 or 7 on a circuit
		streams:          make(map[uint16]*StreamReceiver),
		done:             make(chan struct{}),
		circWindow:       initCircWindow,
		nextStreamID:     randomStreamID(),
		circWindowSignal: make(chan struct{}, 1),
		cellReader:       linkRecv,
	}, nil
}

var errSilent = errors.New("nothing arrives from the guard")

// request sends a cell that has to be answered, by calling write. While an upload is
// waiting for a connection that has died, that would block for minutes. So this returns
// once the link is silent, as it does for those who wait for an answer. The cell may still
// be sent after that.
func request(l *link.Link, write func() error) error {
	l.ExpectAnswer()
	done := make(chan error, 1)
	go func() { done <- write() }()
	for {
		select {
		case err := <-done:
			return err
		case <-l.Silent():
			return errSilent
		case <-time.After(time.Second):
			// The link takes any cell that arrives for the answer, also one that was on its
			// way when the connection died.
			l.ExpectAnswer()
		}
	}
}

// notifyTimeout is how long notify waits.
const notifyTimeout = time.Second

// notify sends a cell that is not answered, by calling write. If the connection takes no
// cells, nobody should have to wait for that, so then this returns before the cell has been
// sent. It is sent as soon as the connection takes cells again.
func notify(l *link.Link, write func() error) error {
	done := make(chan error, 1)
	go func() { done <- write() }()
	select {
	case err := <-done:
		return err
	case <-l.Silent():
	case <-time.After(notifyTimeout):
	}
	return nil
}

// SendRelay encrypts and sends a relay cell through the circuit. While the connection to
// the guard is blocked, DATA waits, however long that lasts. A cell that has to be answered
// fails once the link is silent. END and a stream's SENDME are sent later, and SendRelay
// returns without waiting for that.
func (c *Circuit) SendRelay(relayCmd uint8, streamID uint16, data []byte) error {
	if relayCmd != RelayData {
		data = slices.Clone(data) // The caller can use it again before the cell has been sent
	}
	send := func() error { return c.sendRelay(relayCmd, streamID, data) }
	switch relayCmd {
	case RelayBegin, RelayBeginDir, RelayResolve, RelayEstablishRendezvous, RelayIntroduce1:
		return request(c.Link, send)
	case RelayEnd, RelaySendMe:
		if streamID != 0 { // The relay checks that the circuit's SENDMEs arrive in order
			return notify(c.Link, send)
		}
	}
	return send()
}

// sendRelay does the encrypting and writing. They are atomic to prevent interleaving of
// cipher stream state.
func (c *Circuit) sendRelay(relayCmd uint8, streamID uint16, data []byte) error {
	c.wmu.Lock()
	select {
	case <-c.done:
		c.wmu.Unlock()
		return fmt.Errorf("circuit is destroyed")
	default:
	}
	relayCell, err := c.encryptRelayLocked(relayCmd, streamID, data)
	if err != nil {
		c.wmu.Unlock()
		return fmt.Errorf("encrypt relay: %w", err)
	}
	err = c.Link.Writer.WriteCell(relayCell)
	c.wmu.Unlock()
	return err
}

// SendData sends data on a stream, in as many DATA cells as it needs. They are written at
// once, with no other cell of the link between them, so there should not be many. The
// caller must have taken them all from the send windows.
func (c *Circuit) SendData(streamID uint16, data []byte) error {
	if len(data) <= MaxRelayDataLen {
		return c.SendRelay(RelayData, streamID, data)
	}
	// This comes first, as the circuit's other streams need wmu.
	c.Link.Writer.Bulk.Lock()
	defer c.Link.Writer.Bulk.Unlock()
	c.wmu.Lock()
	defer c.wmu.Unlock()
	select {
	case <-c.done:
		return fmt.Errorf("circuit is destroyed")
	default:
	}
	cells := make([]byte, 0, (len(data)/MaxRelayDataLen+1)*cell.FixedCellLen)
	for chunk := range slices.Chunk(data, MaxRelayDataLen) {
		relayCell, err := c.encryptRelayLocked(RelayData, streamID, chunk)
		if err != nil {
			return fmt.Errorf("encrypt relay: %w", err)
		}
		cells = append(cells, relayCell...)
	}
	return c.Link.Writer.WriteCells(cells)
}

// ReceiveRelaySetup reads and decrypts a relay cell from the circuit, bounded
// by timeout. A zero or negative timeout disables the deadline (caller is
// responsible for unblocking). It is intended ONLY for use during circuit
// setup, before StartReadLoop is called. Once the read loop is running, use
// RegisterStream + channel reads instead. Returns an error if the read loop
// has already been started. Any receive error other than a timeout, including a
// cell from a hop other than the last, closes the circuit.
//
// setupMu serializes this with StartReadLoop: if ReceiveRelaySetup is in-flight,
// StartReadLoop blocks until it completes, preventing a TOCTOU race on cell reads.
func (c *Circuit) ReceiveRelaySetup(timeout time.Duration) (hopIdx int, relayCmd uint8, streamID uint16, data []byte, err error) {
	c.setupMu.Lock()
	c.streamsMu.RLock()
	started := c.readLoopStarted
	c.streamsMu.RUnlock()
	if started {
		c.setupMu.Unlock()
		return 0, 0, 0, nil, fmt.Errorf("ReceiveRelaySetup called after StartReadLoop; use RegisterStream + channel reads instead")
	}
	c.setupWg.Add(1)
	c.setupMu.Unlock()
	defer c.setupWg.Done()
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	return c.receiveSetupRelay(deadline)
}

// errReadTimeout and errDestroyedByRelay tell apart the two receive errors that
// need special handling: a timeout leaves the circuit usable, and a DESTROY from
// the relay is not answered with another DESTROY.
var (
	errReadTimeout      = errors.New("timeout reading cell")
	errDestroyedByRelay = errors.New("circuit destroyed by relay")
)

// ErrNoAnswer is in the errors of Extend if nothing came back on the circuit. This need not
// be the relay's fault: the link to the guard may have failed.
var ErrNoAnswer = errors.New("no cell received")

// destroyedFurtherOn is the reason with which a relay passes on that the next one has ended
// the circuit (END_CIRC_REASON_DESTROYED in C Tor).
const destroyedFurtherOn = 11

var errFurtherOn = fmt.Errorf("%w, as the next one did (reason=%d)", errDestroyedByRelay, destroyedFurtherOn)

// EndedByFirstRelay reports whether err is that the first relay has ended the circuit, and
// not because the next one did.
func EndedByFirstRelay(err error) bool {
	return errors.Is(err, errDestroyedByRelay) && !errors.Is(err, errFurtherOn)
}

// receiveSetupRelay reads the next answer of a relay while the circuit is being set up.
// Every one that setup waits for is sent by the hop that is the last one at that moment,
// so one from another hop is a protocol violation. As in the read loop, any error other
// than a timeout tears the circuit down.
func (c *Circuit) receiveSetupRelay(deadline time.Time) (hopIdx int, relayCmd uint8, streamID uint16, data []byte, err error) {
	for {
		hopIdx, relayCmd, streamID, data, _, err = c.receiveRelayBefore(deadline)
		if err != nil || isSetupAnswer(relayCmd) {
			break
		}
		// Relays can send padding, and messages that this client does not know. They must be
		// ignored (tor-spec, "Relay cells").
		slog.Debug("ignoring relay command", "cmd", relayCmd)
	}
	if last := c.lastHop(); err == nil && hopIdx != last {
		err = fmt.Errorf("relay command %d came from hop %d, expected hop %d", relayCmd, hopIdx, last)
	}
	if err != nil {
		if !errors.Is(err, errReadTimeout) {
			_ = c.teardown(!errors.Is(err, errDestroyedByRelay))
		}
		return 0, 0, 0, nil, err
	}
	return hopIdx, relayCmd, streamID, data, nil
}

// isSetupAnswer reports whether setup waits for a relay command, or whether C Tor closes a
// circuit too if this comes at the wrong time.
func isSetupAnswer(relayCmd uint8) bool {
	switch relayCmd {
	case RelayExtended2, RelayRendezvousEstablished, RelayIntroduceAck, RelayRendezvous2, RelaySendMe:
		return true
	}
	return false
}

// receiveRelay reads and decrypts a relay cell from the circuit.
// It skips PADDING cells and returns an error on anything that ends the circuit:
// DESTROY, TRUNCATED, an inbound RELAY_EARLY or a cell no hop recognizes.
// ReadCell is called without holding rmu (it may block on a channel);
// rmu is only acquired for the decrypt + digest capture on RELAY/RELAY_EARLY cells.
// The returned digest is the backward digest snapshot of the hop that sent the cell,
// captured under rmu after decryption, for use in SENDME v1 flow control.
func (c *Circuit) receiveRelay() (hopIdx int, relayCmd uint8, streamID uint16, data []byte, digest []byte, err error) {
	return c.receiveRelayBefore(time.Time{})
}

// receiveRelayBefore behaves like receiveRelay but enforces a deadline on each
// underlying cell read when the cell reader is a *link.CircuitReceiver. A zero
// deadline disables the timeout. Test readers that aren't CircuitReceivers
// ignore the deadline.
func (c *Circuit) receiveRelayBefore(deadline time.Time) (hopIdx int, relayCmd uint8, streamID uint16, data []byte, digest []byte, err error) {
	reader := c.getCellReader()
	for {
		incoming, rerr := readCellBefore(reader, deadline)
		if rerr != nil {
			return 0, 0, 0, nil, nil, fmt.Errorf("%w: %w", ErrNoAnswer, rerr)
		}

		cmd := incoming.Command()
		switch cmd {
		case cell.CmdPadding:
			continue
		case cell.CmdDestroy:
			reason := incoming.Payload()[0]
			if reason == destroyedFurtherOn {
				return 0, 0, 0, nil, nil, errFurtherOn
			}
			return 0, 0, 0, nil, nil, fmt.Errorf("%w (reason=%d)", errDestroyedByRelay, reason)
		case cell.CmdRelayEarly:
			// Only clients send RELAY_EARLY, so an inbound one is a relay marking
			// the circuit for another relay to see (tor-spec §5.6).
			return 0, 0, 0, nil, nil, fmt.Errorf("inbound RELAY_EARLY cell")
		case cell.CmdRelay:
			c.rmu.Lock()
			h, rc, sid, d, derr := c.decryptRelayLocked(incoming)
			if derr != nil {
				c.rmu.Unlock()
				return 0, 0, 0, nil, nil, derr
			}
			// Capture backward digest under rmu to avoid race with concurrent cells.
			bwDigest := c.Hops[h].db.Sum(nil)
			c.rmu.Unlock()
			if rc == RelayTruncated {
				// The part of the circuit behind hop h is gone (tor-spec §5.4).
				return 0, 0, 0, nil, nil, fmt.Errorf("circuit truncated at hop %d", h)
			}
			return h, rc, sid, d, bwDigest, nil
		default:
			return 0, 0, 0, nil, nil, fmt.Errorf("unexpected cell command %d on circuit", cmd)
		}
	}
}

// readCellBefore reads a cell from reader, enforcing deadline when reader is a
// *link.CircuitReceiver. A zero deadline disables the timeout. Cells that were
// queued before the link closed are still returned.
func readCellBefore(reader CellReader, deadline time.Time) (cell.Cell, error) {
	if deadline.IsZero() {
		return reader.ReadCell()
	}
	cr, ok := reader.(*link.CircuitReceiver)
	if !ok {
		return reader.ReadCell()
	}
	if cl, err := queuedCell(cr); cl != nil || err != nil {
		return cl, err
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, errReadTimeout
	}
	select {
	case cl, open := <-cr.Cells:
		if !open {
			return nil, errReceiverClosed
		}
		return cl, nil
	case <-cr.Done:
		if cl, err := queuedCell(cr); cl != nil || err != nil {
			return cl, err
		}
		return nil, fmt.Errorf("circuit receiver done")
	case <-cr.Silent:
		return nil, errSilent
	case <-time.After(remaining):
		return nil, errReadTimeout
	}
}

var errReceiverClosed = errors.New("circuit receiver channel closed")

// queuedCell returns the next cell already in cr's queue, or nil if there is none.
func queuedCell(cr *link.CircuitReceiver) (cell.Cell, error) {
	select {
	case cl, open := <-cr.Cells:
		if !open {
			return nil, errReceiverClosed
		}
		return cl, nil
	default:
		return nil, nil
	}
}

// getCellReader returns the cell reader to use. If cellReader is set (for testing),
// it is used; otherwise falls back to Link.Reader.
func (c *Circuit) getCellReader() CellReader {
	if c.cellReader != nil {
		return c.cellReader
	}
	return c.Link.Reader
}

// lastHop returns the index of the circuit's last hop, which is where SendRelay
// addresses every cell, or -1 if the circuit has no hops.
func (c *Circuit) lastHop() int {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return len(c.Hops) - 1
}

// LastRelay returns the number of hops, and the address and OR port of the last.
func (c *Circuit) LastRelay() (hops int, addr string) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.Hops) == 0 {
		return 0, ""
	}
	return len(c.Hops), c.Hops[len(c.Hops)-1].addr
}

func orAddr(relay *descriptor.RelayInfo) string {
	return net.JoinHostPort(relay.Address, strconv.Itoa(int(relay.ORPort)))
}

// randomStreamID picks where a circuit's stream IDs start. A fixed start, or one
// counter for all circuits, would let relays recognize circuits of the same client.
func randomStreamID() uint16 {
	var buf [2]byte
	_, _ = rand.Read(buf[:]) // never fails (see crypto/rand)
	return binary.BigEndian.Uint16(buf[:])
}

// OpenStream registers a stream under an ID that is not in use on this circuit.
// See StreamReceiver for onSendMe.
func (c *Circuit) OpenStream(onSendMe func() error) (uint16, *StreamReceiver, error) {
	sr := c.newStreamReceiver()
	sr.OnSendMe = onSendMe

	c.streamsMu.Lock()
	defer c.streamsMu.Unlock()

	for range 1 << 16 {
		id := c.nextStreamID
		c.nextStreamID++
		if _, exists := c.streams[id]; id == 0 || exists {
			continue
		}
		if err := c.addStreamLocked(id, sr); err != nil {
			return 0, nil, err
		}
		return id, sr, nil
	}
	return 0, nil, fmt.Errorf("all stream IDs are in use")
}

// RegisterStream creates and stores a StreamReceiver for the given stream ID.
// Returns an error if the ID is already registered or the circuit is destroyed.
func (c *Circuit) RegisterStream(id uint16) (*StreamReceiver, error) {
	sr := c.newStreamReceiver()

	c.streamsMu.Lock()
	defer c.streamsMu.Unlock()

	if err := c.addStreamLocked(id, sr); err != nil {
		return nil, err
	}
	return sr, nil
}

// newStreamReceiver returns a receiver for a stream that ends at the current last
// hop. Only that hop may send cells on it.
func (c *Circuit) newStreamReceiver() *StreamReceiver {
	doneCh := make(chan struct{})
	return &StreamReceiver{
		Cells: make(chan RelayCell, streamQueueLen),
		Done:  doneCh,
		done:  doneCh,
		hop:   c.lastHop(),
	}
}

// addStreamLocked puts sr in the dispatch table. Caller must hold c.streamsMu.
func (c *Circuit) addStreamLocked(id uint16, sr *StreamReceiver) error {
	// Check circuit death under the lock to prevent TOCTOU race with destroy().
	select {
	case <-c.done:
		return fmt.Errorf("circuit is destroyed")
	case <-c.LinkSilent():
		return errSilent
	default:
	}

	if _, exists := c.streams[id]; exists {
		return fmt.Errorf("stream ID %d already registered", id)
	}
	c.streams[id] = sr
	return nil
}

// UnregisterStream removes a stream from the dispatch table and signals Done.
// Consumers should select on sr.Done to detect unregistration/circuit death.
func (c *Circuit) UnregisterStream(id uint16) {
	c.streamsMu.Lock()
	sr := c.streams[id]
	delete(c.streams, id)
	c.streamsMu.Unlock()

	if sr != nil {
		sr.closeDone()
	}
}

// StartReadLoop starts the background read loop goroutine (idempotent via sync.Once).
// It acquires setupMu to serialize with ReceiveRelaySetup, then waits for any
// in-flight setup reads to complete before starting the goroutine.
func (c *Circuit) StartReadLoop() {
	c.readLoopOnce.Do(func() {
		c.setupMu.Lock()
		c.streamsMu.Lock()
		c.readLoopStarted = true
		c.streamsMu.Unlock()
		c.setupMu.Unlock()
		// Wait for any in-flight ReceiveRelaySetup calls to drain.
		c.setupWg.Wait()
		go c.runReadLoop()
	})
}

// runReadLoop is the background goroutine that reads cells and routes them to streams.
// However it ends, it tears the circuit down: nobody reads the circuit's cells any
// more, and left registered they would fill its queue and block the whole link.
func (c *Circuit) runReadLoop() {
	for {
		hopIdx, relayCmd, streamID, data, digest, err := c.receiveRelay()
		if err != nil {
			// Circuit died (DESTROY, read error, etc.)
			slog.Debug("read loop exiting", "circID", fmt.Sprintf("0x%08x", c.ID), "err", err)
			_ = c.teardown(!errors.Is(err, errDestroyedByRelay))
			return
		}

		select {
		case <-c.done:
			return // Destroy was called; drop what is still queued
		default:
		}

		err = c.handleRelayCell(RelayCell{
			HopIdx:   hopIdx,
			Cmd:      relayCmd,
			StreamID: streamID,
			Data:     data,
			Digest:   digest,
		})
		if err != nil {
			slog.Warn("closing circuit", "circID", fmt.Sprintf("0x%08x", c.ID), "err", err)
			_ = c.teardown(true)
			return
		}
	}
}

// handleRelayCell processes one relay cell in the read loop. An error means that
// the circuit must be closed.
func (c *Circuit) handleRelayCell(rc RelayCell) error {
	if rc.StreamID == 0 {
		return c.handleCircuitCell(rc)
	}
	return c.handleStreamCell(rc)
}

// handleStreamCell routes a cell with a non-zero stream ID to its stream.
//
// Every hop shares keys with us, so any of them can build a cell that decrypts
// correctly. Only the hop that a stream ends at has any business sending cells on
// it; a cell from another hop is an attempt to inject data and closes the circuit.
func (c *Circuit) handleStreamCell(rc RelayCell) error {
	c.streamsMu.RLock()
	sr, exists := c.streams[rc.StreamID]
	c.streamsMu.RUnlock()

	wantHop := c.lastHop()
	if exists {
		wantHop = sr.hop
	}
	if rc.HopIdx != wantHop {
		return fmt.Errorf("relay command %d on stream %d came from hop %d, expected hop %d", rc.Cmd, rc.StreamID, rc.HopIdx, wantHop)
	}

	// Count DATA cells for circuit-level flow control
	if rc.Cmd == RelayData {
		if err := c.handleCircuitDataReceived(rc.Digest); err != nil {
			return err
		}
	}

	if !exists {
		// Expected for a while after we close a stream: cells in flight still arrive.
		slog.Debug("discarding cell for unknown stream", "streamID", rc.StreamID, "cmd", rc.Cmd)
		return nil
	}

	select {
	case <-sr.Done:
		// Stream closed; discard the cell.
		slog.Debug("discarding cell for closed stream", "streamID", rc.StreamID, "cmd", rc.Cmd)
		return nil
	default:
	}
	return sr.deliver(rc)
}

// deliver hands a cell to the stream. It never blocks, because the read loop
// serves every stream on the circuit. An error means that the circuit must be closed.
func (sr *StreamReceiver) deliver(rc RelayCell) error {
	switch rc.Cmd {
	case RelayData, RelayConnected, RelayEnd, RelayResolved:
	case RelaySendMe:
		if sr.OnSendMe == nil {
			break
		}
		if err := sr.OnSendMe(); err != nil {
			return fmt.Errorf("stream %d: %w", rc.StreamID, err)
		}
		return nil
	default:
		// A command that we do not understand must be ignored (tor-spec §6.1).
		slog.Debug("ignoring relay command", "streamID", rc.StreamID, "cmd", rc.Cmd)
		return nil
	}
	select {
	case sr.Cells <- rc:
	default:
		return fmt.Errorf("stream %d: relay sent more than the stream window allows", rc.StreamID)
	}
	if rc.Cmd == RelayEnd || rc.Cmd == RelayResolved { // No stream is open after either
		sr.closeDone()
	}
	return nil
}

// handleCircuitCell handles circuit-level relay cells (streamID=0) such as SENDME.
// An error means that the circuit must be closed.
func (c *Circuit) handleCircuitCell(rc RelayCell) error {
	switch rc.Cmd {
	case RelaySendMe:
		// All our DATA goes to the last hop, so only that hop can acknowledge it.
		if last := c.lastHop(); rc.HopIdx != last {
			return fmt.Errorf("circuit SENDME came from hop %d, expected hop %d", rc.HopIdx, last)
		}
		newWindow, err := c.acceptSendMe(rc.Data)
		if err != nil {
			return err
		}
		// Signal any writers waiting on circuit window (non-blocking)
		select {
		case c.circWindowSignal <- struct{}{}:
		default:
		}
		slog.Debug("circuit-level SENDME received", "circID", fmt.Sprintf("0x%08x", c.ID), "newWindow", newWindow)
	default:
		slog.Debug("circuit-level cell", "circID", fmt.Sprintf("0x%08x", c.ID), "cmd", rc.Cmd)
	}
	return nil
}

// noteDataSentLocked counts a DATA cell that was just encrypted. The relay
// acknowledges every 100th with a SENDME that carries the digest of that cell, so
// remember those. Caller must hold c.wmu since before the cell was encrypted:
// otherwise another cell may come in between, and the digest is the wrong one.
func (c *Circuit) noteDataSentLocked(digest []byte) {
	c.dataSent++
	if c.dataSent%circSendMeWindow != 0 {
		return
	}
	c.streamsMu.Lock()
	c.sendMeDigests = append(c.sendMeDigests, digest[:sendMeDigestLen])
	c.streamsMu.Unlock()
}

// acceptSendMe checks the body of a circuit SENDME and returns the send window that
// results from it. The digest proves that the relay has received the DATA that it
// acknowledges (tor-spec §7.3). Without it, a relay could make us send without limit.
//
// Only version 1 is accepted, like in Arti. Version 0 has no digest, all relays are
// required to support version 1 (FlowCtrl=1), and the consensus has clients refuse
// version 0 (sendme_accept_min_version=1).
func (c *Circuit) acceptSendMe(body []byte) (window int, err error) {
	digest, err := parseSendMeV1(body)
	if err != nil {
		return 0, err
	}
	c.streamsMu.Lock()
	defer c.streamsMu.Unlock()
	if len(c.sendMeDigests) == 0 {
		return 0, fmt.Errorf("circuit SENDME for DATA that was not sent")
	}
	if subtle.ConstantTimeCompare(digest, c.sendMeDigests[0]) != 1 {
		return 0, fmt.Errorf("circuit SENDME with the wrong digest")
	}
	c.sendMeDigests = c.sendMeDigests[1:]
	c.circWindow += circSendMeWindow
	return c.circWindow, nil
}

// parseSendMeV1 returns the digest in the body of a circuit SENDME.
func parseSendMeV1(body []byte) ([]byte, error) {
	if len(body) < 1 || body[0] != sendMeVersion {
		return nil, fmt.Errorf("circuit SENDME is not version %d", sendMeVersion)
	}
	// VERSION(1), DATA_LEN(2), DATA(DATA_LEN)
	if len(body) < 3 {
		return nil, fmt.Errorf("circuit SENDME is too short")
	}
	data := body[3:]
	if n := int(binary.BigEndian.Uint16(body[1:3])); n < sendMeDigestLen || n > len(data) {
		return nil, fmt.Errorf("circuit SENDME has a bad length")
	}
	return data[:sendMeDigestLen], nil
}

// CircuitWindow returns the current circuit-level send window.
func (c *Circuit) CircuitWindow() int {
	c.streamsMu.RLock()
	defer c.streamsMu.RUnlock()
	return c.circWindow
}

// WaitCircuitWindow blocks until circWindow > 0 or the circuit/stream dies.
// closed is closed when we close the stream, and ended when the relay ends it.
// There is no time limit, because the receiver may just be slow.
func (c *Circuit) WaitCircuitWindow(closed, ended <-chan struct{}) error {
	for {
		c.streamsMu.RLock()
		w := c.circWindow
		c.streamsMu.RUnlock()
		if w > 0 {
			// Re-signal in case other writers are also waiting
			select {
			case c.circWindowSignal <- struct{}{}:
			default:
			}
			return nil
		}
		select {
		case <-c.circWindowSignal:
			// Circuit window may have been replenished - re-check
			continue
		case <-c.done:
			return fmt.Errorf("circuit died while waiting for circuit window")
		case <-closed:
			return fmt.Errorf("stream closed while waiting for circuit window")
		case <-ended:
			return fmt.Errorf("stream ended while waiting for circuit window")
		}
	}
}

// DecrementCircuitWindow decrements the circuit-level send window by 1.
func (c *Circuit) DecrementCircuitWindow() {
	c.streamsMu.Lock()
	c.circWindow--
	c.streamsMu.Unlock()
}

// TryDecrementCircuitWindow atomically checks and decrements the circuit-level
// send window. Returns true if the decrement succeeded (window was > 0),
// false if the window was already 0 (caller should retry the wait).
func (c *Circuit) TryDecrementCircuitWindow() bool {
	c.streamsMu.Lock()
	defer c.streamsMu.Unlock()
	if c.circWindow <= 0 {
		return false
	}
	if c.circWindow--; c.circWindow == 0 {
		c.windowUsedUp = time.Now()
	}
	return true
}

// RestoreCircuitWindow increments the circuit-level send window by 1.
// Used to restore credit when a send fails after the window was already decremented.
func (c *Circuit) RestoreCircuitWindow() {
	c.streamsMu.Lock()
	c.circWindow++
	c.streamsMu.Unlock()
}

// windowStall is how long the last relay can leave all DATA that the send window allows
// without a SENDME, until the circuit gets no new streams. They could send nothing. A relay
// that works sends one for each 50 kB, so this only is too short for an uplink that takes
// minutes for that.
const windowStall = 2 * time.Minute

// AcceptsStreams reports whether new streams can be opened on the circuit. When it
// is not done yet but its link has gone silent, or the last relay has stopped
// acknowledging DATA, only the streams it has go on. So it is if it is superseded.
func (c *Circuit) AcceptsStreams() bool {
	if c.Superseded != nil && c.Superseded() {
		return false
	}
	var linkDone <-chan struct{}
	if c.Link != nil { // It is nil in tests
		linkDone = c.Link.LinkDone()
	}
	select {
	case <-c.done:
		return false
	case <-linkDone: // The circuits hear of it one after the other
		return false
	case <-c.LinkSilent():
		return false
	default:
	}
	c.streamsMu.RLock()
	defer c.streamsMu.RUnlock()
	return c.circWindow > 0 || time.Since(c.windowUsedUp) < windowStall
}

// LinkSilent returns a channel that is closed when the link of the circuit goes
// silent. See link.Link.Silent.
func (c *Circuit) LinkSilent() <-chan struct{} {
	if c.Link == nil { // In tests
		return nil
	}
	return c.Link.Silent()
}

// Done returns the circuit's done channel for external consumers to detect circuit death.
func (c *Circuit) Done() <-chan struct{} {
	return c.done
}

// SetNextStreamIDForTest sets the ID that OpenStream tries next (for testing only).
func (c *Circuit) SetNextStreamIDForTest(id uint16) {
	c.streamsMu.Lock()
	c.nextStreamID = id
	c.streamsMu.Unlock()
}

// SetCircuitWindowForTest sets the circuit window to a specific value (for testing only).
func (c *Circuit) SetCircuitWindowForTest(w int) {
	c.streamsMu.Lock()
	c.circWindow = w
	c.streamsMu.Unlock()
}

// destroy signals circuit death by closing the done channel (idempotent via sync.Once).
func (c *Circuit) destroy() {
	c.destroyOnce.Do(func() {
		close(c.done)
	})
}

// cleanupAllStreams closes all stream done channels so consumers unblock.
// Holds streamsMu for the entire operation to prevent concurrent registrations
// (safe because destroy() has already closed c.done, so RegisterStream will reject
// under the lock, and the channel closes are fast).
func (c *Circuit) cleanupAllStreams() {
	c.streamsMu.Lock()
	defer c.streamsMu.Unlock()

	for _, sr := range c.streams {
		sr.closeDone()
	}
}

// SendMeV1 builds a SENDME v1 payload with the given digest.
// Returns an error if the digest is nil or shorter than 20 bytes.
func SendMeV1(digest []byte) ([]byte, error) {
	if len(digest) < 20 {
		return nil, fmt.Errorf("SendMeV1: digest too short (%d bytes, need 20)", len(digest))
	}
	// Version(1) + DataLen(2) + Data(20)
	payload := make([]byte, 23)
	payload[0] = sendMeVersion
	binary.BigEndian.PutUint16(payload[1:3], 20)
	copy(payload[3:23], digest[:20])
	return payload, nil
}

// handleCircuitDataReceived tracks circuit-level DATA cell counting and sends
// circuit-level SENDME when the threshold is reached.
// The digest parameter is the backward digest snapshot captured after decryption.
//
// If SendRelay fails after the counter has been reset to 0, the lost SENDME is
// acceptable because the error causes the read loop to tear the circuit down.
func (c *Circuit) handleCircuitDataReceived(digest []byte) error {
	c.streamsMu.Lock()
	c.circDataReceived++
	count := c.circDataReceived
	if count >= circSendMeWindow {
		c.circDataReceived = 0
	}
	c.streamsMu.Unlock()

	if count >= circSendMeWindow {
		payload, err := SendMeV1(digest)
		if err != nil {
			return fmt.Errorf("circuit SENDME digest: %w", err)
		}
		if err := c.SendRelay(RelaySendMe, 0, payload); err != nil {
			return fmt.Errorf("send circuit SENDME: %w", err)
		}
	}
	return nil
}

// SetCellReader sets an injectable cell reader (for testing).
func (c *Circuit) SetCellReader(cr CellReader) {
	c.cellReader = cr
}

// NewTestCircuit creates a Circuit suitable for testing with the given cell reader.
// It includes a Link with a discard writer so SendRelay works without a real TLS connection.
// The circuit has no crypto hops - callers that need decryption should add hops via AddHop.
func NewTestCircuit(id uint32, cr CellReader) *Circuit {
	return &Circuit{
		ID:               id,
		cellReader:       cr,
		Link:             &link.Link{Writer: cell.NewWriter(io.Discard)},
		streams:          make(map[uint16]*StreamReceiver),
		done:             make(chan struct{}),
		circWindow:       initCircWindow,
		nextStreamID:     randomStreamID(),
		circWindowSignal: make(chan struct{}, 1),
	}
}

// StreamCount returns the number of currently registered streams.
func (c *Circuit) StreamCount() int {
	c.streamsMu.RLock()
	defer c.streamsMu.RUnlock()
	return len(c.streams)
}

// StreamIDs returns the IDs of all currently registered streams.
func (c *Circuit) StreamIDs() []uint16 {
	c.streamsMu.RLock()
	defer c.streamsMu.RUnlock()
	ids := make([]uint16, 0, len(c.streams))
	for id := range c.streams {
		ids = append(ids, id)
	}
	return ids
}

// BackwardDigest returns the current backward digest state (for SENDME v1).
// NOTE: This must be called while the circuit mutex is NOT held (it acquires it).
// For use in flow control after receiving a relay cell.
func (c *Circuit) BackwardDigest() []byte {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.Hops) == 0 {
		return nil
	}
	return c.Hops[len(c.Hops)-1].db.Sum(nil)
}

// SendRelayEarly sends a RELAY_EARLY cell, enforcing the per-circuit budget of 8.
// Caller must NOT hold c.wmu.
func (c *Circuit) SendRelayEarly(payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.RelayEarlySent >= MaxRelayEarly {
		return fmt.Errorf("RELAY_EARLY budget exhausted (%d/%d)", c.RelayEarlySent, MaxRelayEarly)
	}
	c.RelayEarlySent++

	earlyCell := cell.NewFixedCell(c.ID, cell.CmdRelayEarly)
	copy(earlyCell.Payload(), payload)
	return c.Link.Writer.WriteCell(earlyCell)
}

// Destroy tears down the circuit: signals circuit death, closes all streams, sends
// a DESTROY cell and releases the circuit ID. Idempotent - second call returns nil.
// If the connection to the guard is blocked, DESTROY is sent later.
func (c *Circuit) Destroy() error {
	err := c.teardown(true)
	if c.Link != nil {
		c.destroyCallOnce.Do(c.releaseID)
	}
	return err
}

// teardown ends the circuit on our side and, if notifyRelay is set, sends DESTROY.
// The write comes last: a relay that has stopped reading can block it, and that
// must not keep streams, or the link's read loop, waiting on a dead circuit.
// The circuit ID stays claimed until that write is done and the owner has called
// Destroy, as cells that use it can still be sent before.
func (c *Circuit) teardown(notifyRelay bool) error {
	c.destroy()
	c.cleanupAllStreams()

	if c.Link == nil || !c.tornDown.CompareAndSwap(false, true) {
		return nil
	}
	c.Link.UnregisterCircuit(c.ID)
	if !notifyRelay {
		c.releaseID()
		return nil
	}
	return notify(c.Link, func() error {
		defer c.releaseID()
		return sendDestroy(c.Link, c.ID)
	})
}

// releaseID is called once by the first teardown and once by Destroy. The second
// of the two calls makes the circuit ID available again.
func (c *Circuit) releaseID() {
	if c.idReleases.Add(1) == 2 {
		c.Link.ReleaseCircID(c.ID)
	}
}

func sendDestroy(l *link.Link, circID uint32) error {
	destroy := cell.NewFixedCell(circID, cell.CmdDestroy)
	destroy.Payload()[0] = 0 // reason = NONE
	return l.Writer.WriteCell(destroy)
}

// NewHop creates a Hop with caller-provided cipher streams and digest hashes.
// This allows onion service circuits to use SHA3-256/AES-256-CTR instead of SHA1/AES-128-CTR.
func NewHop(kf, kb cipher.Stream, df, db hash.Hash) *Hop {
	return &Hop{kf: kf, kb: kb, df: df, db: db}
}

// AddHop appends a hop to the circuit (e.g., the virtual onion-service hop after RENDEZVOUS2).
func (c *Circuit) AddHop(hop *Hop) {
	c.wmu.Lock()
	c.rmu.Lock()
	c.Hops = append(c.Hops, hop)
	c.rmu.Unlock()
	c.wmu.Unlock()
}

// CreateTimeout bounds the wait of Create for a CREATED2 reply from the first relay.
const CreateTimeout = 30 * time.Second

// receiveCreated2 reads a CREATED2 response from the link circuit receiver and
// returns the 64-byte server handshake data. It returns an error if the link
// dies, times out, or sends an unexpected response.
func receiveCreated2(linkRecv *link.CircuitReceiver, timeout time.Duration) ([64]byte, error) {
	var serverData [64]byte

	rp, err := receiveCreated(linkRecv, timeout, cell.CmdCreated2, "CREATED2")
	if err != nil {
		return serverData, err
	}
	hlen := binary.BigEndian.Uint16(rp[0:2])
	if hlen != 64 {
		return serverData, fmt.Errorf("CREATED2 HLEN=%d, expected 64", hlen)
	}

	copy(serverData[:], rp[2:66])
	return serverData, nil
}

// receiveCreated reads the reply to a CREATE cell and returns its payload. The timeout is
// a select instead of SetDeadline, because SetDeadline on the TLS connection would
// interrupt the link read loop's in-progress reads.
func receiveCreated(linkRecv *link.CircuitReceiver, timeout time.Duration, want uint8, name string) ([]byte, error) {
	resp, err := readCellBefore(linkRecv, time.Now().Add(timeout))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	switch cmd := resp.Command(); cmd {
	case want:
		return resp.Payload(), nil
	case cell.CmdDestroy:
		reason := resp.Payload()[0]
		return nil, fmt.Errorf("relay sent DESTROY (reason=%d) instead of %s: %w", reason, name, errDestroyedByRelay)
	default:
		return nil, fmt.Errorf("expected %s (%d), got command %d", name, want, cmd)
	}
}

func allocateCircID() (uint32, error) {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, err
	}
	circID := binary.BigEndian.Uint32(buf[:])
	circID |= 0x80000000 // Set MSB (client-initiated)
	return circID, nil
}

func initHop(km *ntor.KeyMaterial) (*Hop, error) {
	// AES-128-CTR with zero IV (stream state persists across cells)
	zeroIV := make([]byte, aes.BlockSize)

	fwdBlock, err := aes.NewCipher(km.Kf[:])
	if err != nil {
		return nil, fmt.Errorf("AES-CTR forward: %w", err)
	}
	bwdBlock, err := aes.NewCipher(km.Kb[:])
	if err != nil {
		return nil, fmt.Errorf("AES-CTR backward: %w", err)
	}

	// SHA-1 running digests seeded with Df/Db
	df := sha1.New()
	df.Write(km.Df[:])
	db := sha1.New()
	db.Write(km.Db[:])

	return &Hop{
		kf: cipher.NewCTR(fwdBlock, zeroIV),
		kb: cipher.NewCTR(bwdBlock, zeroIV),
		df: df,
		db: db,
	}, nil
}
