// Package link makes TLS connections to relays and carries the cells of circuits over
// them. Use Links for connections to entry guards: it makes sure of the relay's identity
// and shares the connection between circuits.
package link

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/internal/outgoing"
)

// circuitQueueLen is how many cells can wait for a circuit to read them. A relay may
// send 1000 DATA cells before it needs a circuit-level SENDME, which the circuit
// only sends as it reads. The rest is room for the other cells of its streams. So
// a relay that keeps to the protocol never fills the queue.
const circuitQueueLen = 1500

// CircuitReceiver receives raw cells routed to a circuit by the link read loop.
type CircuitReceiver struct {
	Cells     chan cell.Cell
	Done      <-chan struct{}
	Silent    <-chan struct{} // See Link.Silent
	done      chan struct{}   // writable; Done is read-only alias
	doneOnce  sync.Once
	cellsOnce sync.Once

	unregistered atomic.Bool // set by UnregisterCircuit
}

// closeDone closes the done channel (idempotent).
func (cr *CircuitReceiver) closeDone() {
	cr.doneOnce.Do(func() {
		close(cr.done)
	})
}

// closeCells closes the Cells channel (idempotent).
func (cr *CircuitReceiver) closeCells() {
	cr.cellsOnce.Do(func() {
		close(cr.Cells)
	})
}

// ReadCell reads a cell from the circuit's channel. Cells that were queued when
// the link died are still returned, before the error. After UnregisterCircuit
// they are not: the circuit is gone.
// This satisfies the circuit.CellReader interface.
func (cr *CircuitReceiver) ReadCell() (cell.Cell, error) {
	if cr.unregistered.Load() {
		return nil, fmt.Errorf("circuit receiver done")
	}
	select {
	case c, ok := <-cr.Cells:
		if !ok {
			return nil, fmt.Errorf("circuit receiver channel closed")
		}
		return c, nil
	case <-cr.Done:
		// Both cases may have been ready. The link closes Done only after it
		// has queued its last cell, so hand out what is left first.
		select {
		case c, ok := <-cr.Cells:
			if ok {
				return c, nil
			}
		default:
		}
		return nil, fmt.Errorf("circuit receiver done")
	}
}

// Link represents an established Tor link connection.
type Link struct {
	conn    *tls.Conn
	Version uint16
	Reader  *cell.Reader
	Writer  *cell.Writer
	// RelayIdentityEd25519 is the relay's Ed25519 identity key from CERTS validation.
	RelayIdentityEd25519 []byte
	// RelayIdentityRSA is the SHA-1 of the relay's RSA identity key. It is zero if the
	// relay has not proved that it has one.
	RelayIdentityRSA [20]byte
	// RelayAddr is the relay's IP:port we connected to.
	RelayAddr string
	// CircIDs tracks allocated circuit IDs on this link to prevent collisions.
	// Guarded by circuitsMu; use ClaimCircID and ReleaseCircID.
	CircIDs map[uint32]bool

	// Circuit dispatch table for the link read loop.
	circuits        map[uint32]*CircuitReceiver
	circuitsMu      sync.RWMutex
	done            chan struct{} // signals link death
	readLoopOnce    sync.Once
	readLoopStarted bool // true after StartReadLoop; guarded by circuitsMu
	destroyOnce     sync.Once
	lost            atomic.Bool // the link ended, or went silent, without the relay being told

	watch  *watch  // nil unless Watch was called
	padder *padder // nil for a test link
}

// ClaimCircID registers a circuit ID on this link. Returns false if already in use.
func (l *Link) ClaimCircID(id uint32) bool {
	l.circuitsMu.Lock()
	defer l.circuitsMu.Unlock()
	if l.CircIDs == nil {
		l.CircIDs = make(map[uint32]bool)
	}
	if l.CircIDs[id] {
		return false
	}
	l.CircIDs[id] = true
	return true
}

// ReleaseCircID removes a circuit ID from this link's tracking.
func (l *Link) ReleaseCircID(id uint32) {
	l.circuitsMu.Lock()
	defer l.circuitsMu.Unlock()
	delete(l.CircIDs, id)
}

// SetDeadline sets a deadline on the underlying connection. Until it is
// cleared, it replaces the deadline that each write has by default.
func (l *Link) SetDeadline(t time.Time) error {
	return l.conn.SetDeadline(t)
}

// Close closes the underlying TLS connection and stops the read loop.
func (l *Link) Close() error {
	l.destroy()
	return l.conn.Close()
}

// RegisterCircuit creates and stores a CircuitReceiver for the given circuit ID.
// Returns an error if the ID is already registered or the link is dead.
func (l *Link) RegisterCircuit(circID uint32) (*CircuitReceiver, error) {
	doneCh := make(chan struct{})
	cr := &CircuitReceiver{
		Cells:  make(chan cell.Cell, circuitQueueLen),
		Done:   doneCh,
		Silent: l.Silent(),
		done:   doneCh,
	}

	l.circuitsMu.Lock()
	defer l.circuitsMu.Unlock()

	// Check link death under the lock.
	if l.done != nil {
		select {
		case <-l.done:
			return nil, fmt.Errorf("link is dead")
		default:
		}
	}

	if l.circuits == nil {
		l.circuits = make(map[uint32]*CircuitReceiver)
	}
	if _, exists := l.circuits[circID]; exists {
		return nil, fmt.Errorf("circuit ID 0x%08x already registered", circID)
	}
	l.circuits[circID] = cr
	return cr, nil
}

// UnregisterCircuit removes a circuit from the dispatch table and signals Done.
// It does NOT close cr.Cells - the cells channel is only closed in cleanupAllCircuits
// (on link death) to avoid a race with runReadLoop sending to the channel.
func (l *Link) UnregisterCircuit(circID uint32) {
	l.circuitsMu.Lock()
	var cr *CircuitReceiver
	if l.circuits != nil {
		cr = l.circuits[circID]
		delete(l.circuits, circID)
	}
	l.circuitsMu.Unlock()

	if cr != nil {
		cr.unregistered.Store(true)
		cr.closeDone()
	}
}

// StartReadLoop starts the background read loop goroutine (idempotent via sync.Once).
func (l *Link) StartReadLoop() {
	l.readLoopOnce.Do(func() {
		l.circuitsMu.Lock()
		l.readLoopStarted = true
		l.circuitsMu.Unlock()
		go l.runReadLoop()
	})
}

// runReadLoop reads cells from the TLS connection and routes them by circuit ID. It
// never waits for a circuit, because that would hold up all others on the link.
func (l *Link) runReadLoop() {
	defer l.cleanupAllCircuits()
	defer l.destroy()

	for {
		c, err := l.Reader.ReadCell()
		if err != nil {
			slog.Debug("link read loop exiting", "addr", l.RelayAddr, "err", err)
			l.noteError(err)
			return
		}
		l.heard()

		cmd := c.Command()
		l.padder.received(cmd)

		// Discard PADDING/VPADDING at the link level.
		if cmd == cell.CmdPadding || cmd == cell.CmdVPadding {
			continue
		}

		circID := c.CircID()

		l.circuitsMu.RLock()
		cr, exists := l.circuits[circID]
		l.circuitsMu.RUnlock()

		if !exists {
			slog.Debug("discarding cell for unknown circuit", "circID", fmt.Sprintf("0x%08x", circID), "cmd", cmd)
			continue
		}

		select {
		case cr.Cells <- c:
		default:
			slog.Warn("closing circuit: relay sent more than the circuit window allows", "circID", fmt.Sprintf("0x%08x", circID))
			l.UnregisterCircuit(circID)
		}
	}
}

// cleanupAllCircuits closes all circuit done and cells channels so consumers unblock.
func (l *Link) cleanupAllCircuits() {
	l.circuitsMu.Lock()
	defer l.circuitsMu.Unlock()

	for _, cr := range l.circuits {
		cr.closeDone()
		cr.closeCells()
	}
}

// destroy signals link death by closing the done channel (idempotent via sync.Once).
func (l *Link) destroy() {
	l.destroyOnce.Do(func() {
		if l.done != nil {
			close(l.done)
		}
	})
}

// LinkDone returns the link's done channel for detecting link death.
// Returns nil if the link has no done channel (e.g., test links).
func (l *Link) LinkDone() <-chan struct{} {
	return l.done
}

// NewTestLink creates a Link suitable for testing with the given cell reader
// and writer. It initializes the circuits map and done channel so that
// RegisterCircuit, StartReadLoop, etc. work correctly.
func NewTestLink(reader *cell.Reader, writer *cell.Writer) *Link {
	return &Link{
		Reader:   reader,
		Writer:   writer,
		circuits: make(map[uint32]*CircuitReceiver),
		done:     make(chan struct{}),
	}
}

// Handshake connects to a Tor relay and performs the full link handshake. It accepts any
// relay, whatever its identity: use HandshakeWithPinning or Links to reach a certain one.
// Call StartReadLoop on the link before creating circuits.
func Handshake(addr string, logger *slog.Logger) (*Link, error) {
	return HandshakeWithPinning(addr, nil, logger)
}

// HandshakeWithPinning connects to a Tor relay and performs the full link handshake.
// If expectedEd25519 is non-nil, the relay's Ed25519 identity key from the CERTS
// cell is compared using constant-time comparison; a mismatch returns an error.
func HandshakeWithPinning(addr string, expectedEd25519 []byte, logger *slog.Logger) (*Link, error) {
	if expectedEd25519 == nil {
		return handshake(dialTCP, addr, nil, 0, logger)
	}
	return handshake(dialTCP, addr, func(proved identities) error {
		return checkPinning(proved.ed25519, expectedEd25519)
	}, 0, logger)
}

// HandshakeWithRelay connects to the relay and performs the full link handshake. It
// returns an error if another relay answers. If the Ed25519 identity is not known (all
// zero), the RSA identity decides.
func HandshakeWithRelay(relay Relay, logger *slog.Logger) (*Link, error) {
	return handshakeWithRelay(dialTCP, relay, logger)
}

func handshakeWithRelay(dial func(addr string) (net.Conn, error), relay Relay, logger *slog.Logger) (*Link, error) {
	if !relay.identified() {
		return nil, relay.check(identities{}) // without telling anybody that we are there
	}
	return handshake(dial, relay.Addr, relay.check, relay.HandshakeTimeout, logger)
}

func dialTCP(addr string) (net.Conn, error) {
	return outgoing.TCP(&net.Dialer{Timeout: 10 * time.Second, Control: limitUnsent}, addr)
}

// handshake connects with dial and performs the full link handshake. Unless check is nil,
// it decides whether the relay with the identities that this one proves is the right one.
// limit is Relay.HandshakeTimeout.
func handshake(dial func(addr string) (net.Conn, error), addr string, check func(identities) error, limit time.Duration, logger *slog.Logger) (*Link, error) {
	if logger == nil {
		logger = slog.Default()
	}

	// Step 1: TLS connection
	tlsConn, tcpConn, peerCertHash, err := dialTLS(dial, addr, limit, logger)
	if err != nil {
		return nil, err
	}

	br := bufio.NewReader(tlsConn)
	cr := cell.NewReader(br)
	padding := newPadder(tlsConn)
	cw := cell.NewWriter(padding)

	// Step 2: VERSIONS exchange
	versionsCell := cell.NewVersionsCell([]uint16{4, 5})
	logger.Debug("sending VERSIONS", "versions", []uint16{4, 5})
	if err := cw.WriteCell(versionsCell); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("send VERSIONS: %w", err)
	}

	serverVersions, err := cr.ReadVersionsCell()
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("read VERSIONS: %w", err)
	}
	versions := cell.ParseVersions(serverVersions)
	logger.Debug("received VERSIONS", "versions", versions)

	negotiated := negotiateVersion(versions)
	if negotiated == 0 {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("no common link protocol version >= 4 (server offered %v)", versions)
	}
	logger.Debug("version negotiated", "version", negotiated)

	// Step 3: Read CERTS cell
	certsCell, err := readExpectedCell(cr, cell.CmdCerts, logger)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("read CERTS: %w", err)
	}

	proved, err := provedIdentities(certsCell.Payload(), peerCertHash[:], logger)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("validate CERTS: %w", err)
	}
	logger.Debug("certs validated") // Who it is is not logged: it can be a bridge, which is a secret

	if check != nil {
		if err := check(proved); err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		logger.Debug("identity pinning verified")
	}

	// Step 4: Read AUTH_CHALLENGE (discard)
	_, err = readExpectedCell(cr, cell.CmdAuthChallenge, logger)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("read AUTH_CHALLENGE: %w", err)
	}
	logger.Debug("auth_challenge received and discarded")

	// Step 5: Read relay's NETINFO
	if _, err := readExpectedCell(cr, cell.CmdNetInfo, logger); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("read NETINFO: %w", err)
	}
	logger.Debug("received relay NETINFO") // Its content is not logged: it has our own address

	// Step 6: Send our NETINFO
	relayAddr, err := netip.ParseAddrPort(addr)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("parse relay addr: %w", err)
	}

	ourNetinfo := buildNetInfo(relayAddr.Addr())
	logger.Debug("sending NETINFO")
	if err := cw.WriteCell(ourNetinfo); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("send NETINFO: %w", err)
	}

	l := &Link{
		conn:                 tlsConn,
		Version:              negotiated,
		Reader:               cr,
		Writer:               cw,
		RelayIdentityEd25519: proved.ed25519,
		RelayIdentityRSA:     proved.rsa,
		RelayAddr:            addr,
		circuits:             make(map[uint32]*CircuitReceiver),
		done:                 make(chan struct{}),
		padder:               padding,
	}

	// From here on, only writes have deadlines.
	tcpConn.onError = func(err error) {
		l.noteError(err)
		l.destroy() // before the sender hears of it, who may look for another link at once
	}
	tcpConn.endHandshake()
	logger.Debug("handshake complete")

	return l, nil
}

// randomServerName returns a name in the form that C Tor sends, which is made up
// for each connection: 4 to 25 base32 characters between "www." and ".com". A
// connection without a server name would stand out.
func randomServerName() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(25-4+1)) // crypto/rand never fails
	return "www." + strings.ToLower(rand.Text()[:4+n.Int64()]) + ".com"
}

// dialTLS establishes a TLS connection to the given address and returns the
// connection, the TCP connection underneath it, and the SHA-256 hash of the
// peer's TLS certificate.
func dialTLS(dial func(addr string) (net.Conn, error), addr string, limit time.Duration, logger *slog.Logger) (*tls.Conn, *deadlineConn, [32]byte, error) {
	logger.Debug("connecting", "addr", addr)
	began := time.Now()
	rawConn, err := dial(addr)
	if err != nil {
		return nil, nil, [32]byte{}, fmt.Errorf("tcp dial: %w", err)
	}
	tcpConn := &deadlineConn{Conn: rawConn, timeout: writeTimeout}
	tcpConn.startHandshake(time.Since(began), limit)

	tlsConfig := &tls.Config{
		ServerName: randomServerName(),
		// Tor relays use self-signed certificates. Authentication is performed
		// post-TLS via the CERTS cell Ed25519 identity chain (tor-spec §4.2),
		// not through the TLS PKI. InsecureSkipVerify is required by the Tor
		// protocol. VerifyConnection is set to a no-op to satisfy static
		// analysis tools; the real verification happens in verifyCerts().
		InsecureSkipVerify: true, //nolint:gosec // Tor protocol: identity verified via CERTS cell, not TLS PKI
		VerifyConnection: func(tls.ConnectionState) error {
			return nil // Authentication is done post-TLS via CERTS cell (tor-spec §4.2)
		},
		SessionTicketsDisabled: true,
		ClientSessionCache:     nil,
		MinVersion:             tls.VersionTLS12,
		// Use Go's default cipher suites and curve preferences to avoid a distinctive TLS fingerprint.
	}

	tlsConn := tls.Client(tcpConn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		_ = tcpConn.Close()
		return nil, nil, [32]byte{}, fmt.Errorf("tls handshake: %w", err)
	}
	logger.Debug("tls established", "version", tlsConn.ConnectionState().Version)

	// Get peer TLS cert for CERTS validation
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		_ = tlsConn.Close()
		return nil, nil, [32]byte{}, fmt.Errorf("no peer TLS certificate")
	}
	peerCertDER := state.PeerCertificates[0].Raw
	peerCertHash := sha256.Sum256(peerCertDER)

	return tlsConn, tcpConn, peerCertHash, nil
}

// checkPinning verifies that actualKey matches expectedKey using constant-time
// comparison. If expectedKey is nil, the check is skipped (no pinning requested).
func checkPinning(actualKey, expectedKey []byte) error {
	if expectedKey == nil {
		return nil
	}
	if subtle.ConstantTimeCompare(actualKey, expectedKey) != 1 {
		return fmt.Errorf("identity pinning failed: expected %x, got %x", expectedKey, actualKey)
	}
	return nil
}

func negotiateVersion(serverVersions []uint16) uint16 {
	clientVersions := map[uint16]bool{4: true, 5: true}
	var best uint16
	for _, v := range serverVersions {
		if clientVersions[v] && v > best {
			best = v
		}
	}
	return best
}

// readExpectedCell reads cells, skipping PADDING/VPADDING, until it gets the expected command.
func readExpectedCell(cr *cell.Reader, expected uint8, logger *slog.Logger) (cell.Cell, error) {
	for i := 0; i < 100; i++ {
		c, err := cr.ReadCell()
		if err != nil {
			return nil, err
		}
		cmd := c.Command()
		if cmd == cell.CmdPadding || cmd == cell.CmdVPadding {
			logger.Debug("skipping padding cell", "cmd", cmd)
			continue
		}
		if cmd != expected {
			return nil, fmt.Errorf("expected command %d, got %d", expected, cmd)
		}
		return c, nil
	}
	return nil, fmt.Errorf("too many padding cells before command %d", expected)
}

// buildNetInfo creates a client NETINFO cell.
func buildNetInfo(relayIP netip.Addr) cell.Cell {
	c := cell.NewFixedCell(0, cell.CmdNetInfo)
	p := c.Payload()
	// Timestamp = 0 (avoid fingerprinting)
	p[0] = 0
	p[1] = 0
	p[2] = 0
	p[3] = 0
	// OTHERADDR = relay's address, as far as we know. NMYADDR after it stays 0.
	ip := relayIP.Unmap().AsSlice()
	p[4] = 0x04 // ATYPE IPv4
	if len(ip) == 16 {
		p[4] = 0x06 // ATYPE IPv6
	}
	p[5] = byte(len(ip)) // ALEN
	copy(p[6:], ip)
	return c
}
