// Package stream opens connections through a circuit, to destinations on the internet or
// to the directory server of the circuit's last relay.
package stream

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

var _ io.ReadWriteCloser = (*Stream)(nil)

const (
	// EndReasonMisc is the RELAY_END reason that relays give when they have no
	// better one, and the only one that clients give (tor-spec §6.3).
	EndReasonMisc = 1

	relayEndReasonDone = 6
)

// errStreamClosed is what Read and Write return after Close.
var errStreamClosed = fmt.Errorf("stream closed: %w", net.ErrClosed)

// EndError is returned by Begin when the relay did not open the stream, and by Read
// when it ended the stream for any reason other than a normal close by the
// destination. Data may be missing then, so it unwraps to io.ErrUnexpectedEOF.
type EndError struct {
	Reason uint8 // the reason in RELAY_END (tor-spec §6.3)
}

func (e *EndError) Error() string {
	name := "unknown"
	if int(e.Reason) < len(endReasonNames) {
		name = endReasonNames[e.Reason]
	}
	return fmt.Sprintf("stream ended early: RELAY_END reason=%d (%s)", e.Reason, name)
}

// endReasonNames has the names of the reasons in RELAY_END (tor-spec §6.3).
var endReasonNames = [...]string{
	0:  "none",
	1:  "MISC",
	2:  "RESOLVEFAILED",
	3:  "CONNECTREFUSED",
	4:  "EXITPOLICY",
	5:  "DESTROY",
	6:  "DONE",
	7:  "TIMEOUT",
	8:  "NOROUTE",
	9:  "HIBERNATING",
	10: "INTERNAL",
	11: "RESOURCELIMIT",
	12: "CONNRESET",
	13: "TORPROTOCOL",
	14: "NOTDIRECTORY",
}

func (e *EndError) Unwrap() error { return io.ErrUnexpectedEOF }

// beginTimeout is how long Begin waits for RELAY_CONNECTED before giving up.
// It is a variable so that tests can shorten it.
var beginTimeout = 30 * time.Second

// Stream represents a Tor stream over a circuit.
type Stream struct {
	ID      uint16
	Circuit *circuit.Circuit
	buf     []byte
	closed  atomic.Bool
	endErr  error                   // what Read returns once the relay has ended the stream
	recv    *circuit.StreamReceiver // per-stream cell channel from circuit dispatch
	doneCh  chan struct{}           // stream-level done signaling

	closeOnce sync.Once // ensures doneCh is closed exactly once

	// Flow control (protected by windowMu)
	windowMu           sync.Mutex
	streamWindow       int           // Stream-level send package window (init 500)
	streamWindowSignal chan struct{} // buffered(1), signaled when stream SENDME received

	streamDataReceived int  // only accessed from Read goroutine, no mutex needed
	early              bool // Read has yet to wait for RELAY_CONNECTED; likewise
}

// Begin opens a new stream to the given target (host:port) through the circuit.
// It sends RELAY_BEGIN and waits for RELAY_CONNECTED. The circuit's read loop must be
// running, or the answer is never seen.
//
// The circuit's last relay learns the target. Begin refuses .onion names, which no
// relay must learn: use onion.ConnectOnionService for those. Other targets go to the
// relay as they are, also names and addresses of a local network.
//
// The relay may use an IPv6 address of a host name if circ.ExitAllowsIPv6 allows it.
func Begin(circ *circuit.Circuit, target string) (*Stream, error) {
	ctx, cancel := context.WithTimeout(context.Background(), beginTimeout)
	defer cancel()
	return BeginContext(ctx, circ, target)
}

// BeginContext is Begin, but waits for the answer until ctx is done, instead of for 30
// seconds. The error wraps ctx.Err() then. Once the stream is open, ctx has no effect.
func BeginContext(ctx context.Context, circ *circuit.Circuit, target string) (*Stream, error) {
	if strings.ContainsRune(target, 0) { // the relay would only read up to it
		return nil, fmt.Errorf("target contains a NUL")
	}
	if namesOnionService(target) {
		return nil, fmt.Errorf("target is a .onion name, which an exit relay must not learn")
	}
	// "host:port\0", then the flags in 4 bytes if any is set
	payload := append([]byte(target), 0)
	if flags := beginFlags(circ, target); flags != 0 {
		payload = binary.BigEndian.AppendUint32(payload, flags)
	}
	return beginCommon(ctx, circ, circuit.RelayBegin, payload)
}

// Flags in RELAY_BEGIN (tor-spec, "Opening streams").
const (
	// flagIPv6OK lets the exit use an IPv6 address if the target is a host name.
	// Without it, names that have no other address do not work.
	flagIPv6OK    = 1
	flagIPv4NotOK = 2
)

// beginFlags returns the flags for RELAY_BEGIN. Every exit sees them, so they are the
// ones that C Tor sends with its default settings.
func beginFlags(circ *circuit.Circuit, target string) uint32 {
	colon := strings.LastIndexByte(target, ':')
	if colon <= 0 {
		return 0 // an onion service, which only gets the port
	}
	addr, err := netip.ParseAddr(strings.Trim(target[:colon], "[]"))
	if err == nil && addr.Is4() {
		return 0
	}
	var flags uint32
	if err == nil {
		flags = flagIPv4NotOK
	}
	port, err := strconv.ParseUint(target[colon+1:], 10, 16)
	if err == nil && (circ == nil || circ.ExitAllowsIPv6 == nil || circ.ExitAllowsIPv6(uint16(port))) {
		flags |= flagIPv6OK
	}
	return flags
}

// namesOnionService reports whether there is a .onion name in target. An exit may stop
// reading at any character that cannot be in a host name, so what follows a .onion
// name does not hide it.
func namesOnionService(target string) bool {
	names := strings.FieldsFunc(target, func(r rune) bool {
		letterOrDigit := 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9'
		return !letterOrDigit && r != '-' && r != '_' && r != '.'
	})
	return slices.ContainsFunc(names, func(name string) bool {
		return strings.HasSuffix(strings.ToLower(strings.TrimRight(name, ".")), ".onion")
	})
}

// BeginDir opens a new directory stream through the circuit.
// It sends RELAY_BEGIN_DIR (with no payload) and waits for RELAY_CONNECTED.
func BeginDir(circ *circuit.Circuit) (*Stream, error) {
	ctx, cancel := context.WithTimeout(context.Background(), beginTimeout)
	defer cancel()
	return beginCommon(ctx, circ, circuit.RelayBeginDir, nil)
}

// BeginDirEarly is like BeginDir, but does not wait for RELAY_CONNECTED: the first Read
// does. So the request can go out right behind RELAY_BEGIN_DIR, which saves a round trip.
// C Tor does the same for its directory requests.
func BeginDirEarly(circ *circuit.Circuit) (*Stream, error) {
	s, err := request(circ, circuit.RelayBeginDir, nil)
	if err == nil {
		s.early = true
	}
	return s, err
}

// beginCommon contains the shared logic for BeginContext and BeginDir.
func beginCommon(ctx context.Context, circ *circuit.Circuit, cmd uint8, payload []byte) (*Stream, error) {
	s, err := request(circ, cmd, payload)
	if err != nil {
		return nil, err
	}
	if err := s.waitConnected(ctx); err != nil {
		// Unless the relay has ended the stream itself, this tells it to: it may
		// still be connecting, and would keep the stream open for nobody.
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// request sends the relay a command with a new stream ID. The answer arrives on the
// stream that it returns.
func request(circ *circuit.Circuit, cmd uint8, payload []byte) (*Stream, error) {
	s := &Stream{
		Circuit:            circ,
		streamWindow:       initStreamWindow,
		streamWindowSignal: make(chan struct{}, 1),
		doneCh:             make(chan struct{}),
	}

	// Register with circuit dispatch BEFORE sending the relay command
	var err error
	s.ID, s.recv, err = circ.OpenStream(s.handleSendMe)
	if err != nil {
		return nil, fmt.Errorf("register stream: %w", err)
	}

	if err := circ.SendRelay(cmd, s.ID, payload); err != nil {
		circ.UnregisterStream(s.ID)
		return nil, fmt.Errorf("send relay cmd %d: %w", cmd, err)
	}
	return s, nil
}

// waitConnected waits for RELAY_CONNECTED (or RELAY_END on failure).
func (s *Stream) waitConnected(ctx context.Context) error {
	rc, err := s.nextCell(ctx, s.Circuit.LinkSilent())
	if err != nil {
		return fmt.Errorf("waiting for CONNECTED: %w", err)
	}
	switch rc.Cmd {
	case circuit.RelayConnected:
		return nil
	case circuit.RelayEnd:
		return fmt.Errorf("stream rejected: %w", &EndError{Reason: endReason(rc)})
	default:
		return fmt.Errorf("unexpected relay command %d while waiting for CONNECTED", rc.Cmd)
	}
}

// endReason returns the reason in a RELAY_END cell. One without a reason counts as
// REASON_MISC (tor-spec §6.3).
func endReason(rc circuit.RelayCell) uint8 {
	if len(rc.Data) == 0 {
		return EndReasonMisc
	}
	return rc.Data[0]
}

// nextCell waits for the stream's next cell, but no longer than until ctx is done or
// silent, which can be nil, is closed.
func (s *Stream) nextCell(ctx context.Context, silent <-chan struct{}) (circuit.RelayCell, error) {
	rc, err := s.receive(ctx, silent)
	if err == nil && (rc.Cmd == circuit.RelayEnd || rc.Cmd == circuit.RelayResolved) {
		// The read loop closes Done right after it queues one of these. Wait for that,
		// so that the stream counts as ended from here on and Close sends nothing.
		<-s.recv.Done
	}
	return rc, err
}

// receive takes a cell from the queue. Cells that are already queued come first, so
// that nothing the relay sent before the stream or circuit ended is lost.
func (s *Stream) receive(ctx context.Context, silent <-chan struct{}) (circuit.RelayCell, error) {
	select {
	case rc := <-s.recv.Cells:
		return rc, nil
	default:
	}
	select {
	case rc := <-s.recv.Cells:
		return rc, nil
	case <-s.recv.Done:
		select {
		case rc := <-s.recv.Cells:
			return rc, nil
		default:
		}
		if s.closed.Load() {
			return circuit.RelayCell{}, fmt.Errorf("stream closed during read: %w", net.ErrClosed)
		}
		return circuit.RelayCell{}, fmt.Errorf("circuit closed before the stream ended: %w", io.ErrUnexpectedEOF)
	case <-s.doneCh:
		return circuit.RelayCell{}, fmt.Errorf("stream closed during read: %w", net.ErrClosed)
	case <-ctx.Done():
		return circuit.RelayCell{}, fmt.Errorf("no answer: %w", ctx.Err())
	case <-silent:
		return circuit.RelayCell{}, fmt.Errorf("nothing arrives from the guard")
	}
}

// Write sends data through the stream as RELAY_DATA cells.
// Data is split into chunks of up to 498 bytes (MaxRelayDataLen).
// Respects send-side flow control windows. Blocks when either the stream-level
// or circuit-level window is exhausted, waiting for SENDMEs from the relay.
// There is no time limit on that, because the receiver may just be slow. Close
// ends a Write that is blocked.
//
// Write can be called at the same time as Read. If several goroutines call Write at the
// same time, their data can get mixed.
//
// Once the relay has ended the stream or the circuit is gone, Write returns an error
// that wraps io.ErrClosedPipe. Data that arrived before that can still be read. After
// Close, also during a Write, the error wraps net.ErrClosed.
func (s *Stream) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, errStreamClosed
	}

	total := 0
	for len(p) > 0 {
		if err := s.writeErr(nil); err != nil {
			return total, err
		}

		// Wait for stream-level window, then atomically check-and-decrement
		// to avoid TOCTOU: another writer could consume the window between
		// waitStreamWindow returning and the decrement.
		for {
			if err := s.waitStreamWindow(); err != nil {
				return total, s.writeErr(err)
			}
			s.windowMu.Lock()
			if s.streamWindow <= 0 {
				s.windowMu.Unlock()
				continue // retry the wait
			}
			s.streamWindow--
			s.windowMu.Unlock()
			break
		}

		// Wait for circuit-level window, then atomically check-and-decrement
		for {
			if err := s.Circuit.WaitCircuitWindow(s.doneCh, s.recv.Done); err != nil {
				// Restore stream window credit since we already decremented it
				s.windowMu.Lock()
				s.streamWindow++
				s.windowMu.Unlock()
				return total, s.writeErr(err)
			}
			if s.Circuit.TryDecrementCircuitWindow() {
				break
			}
			// Window was consumed by another writer - retry
		}

		chunk := p
		if len(chunk) > circuit.MaxRelayDataLen {
			chunk = p[:circuit.MaxRelayDataLen]
		}
		if err := s.Circuit.SendRelay(circuit.RelayData, s.ID, chunk); err != nil {
			// Restore both window credits since send failed after both were decremented
			s.windowMu.Lock()
			s.streamWindow++
			s.windowMu.Unlock()
			s.Circuit.RestoreCircuitWindow()
			return total, s.writeErr(fmt.Errorf("send RELAY_DATA: %w", err))
		}

		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

// ended returns an error if the relay has ended the stream or the circuit is gone, so
// that nobody would receive what we send.
func (s *Stream) ended() error {
	select {
	case <-s.Circuit.Done():
		return fmt.Errorf("circuit closed: %w", io.ErrClosedPipe)
	default:
	}
	select {
	case <-s.recv.Done:
		return fmt.Errorf("stream ended by the relay: %w", io.ErrClosedPipe)
	default:
		return nil
	}
}

// writeErr returns the reason why nothing can be written to the stream any more, or
// err if there is none.
func (s *Stream) writeErr(err error) error {
	if s.closed.Load() {
		return errStreamClosed
	}
	if ended := s.ended(); ended != nil {
		return ended
	}
	return err
}

// waitStreamWindow blocks until streamWindow > 0 or the stream/circuit dies.
func (s *Stream) waitStreamWindow() error {
	for {
		s.windowMu.Lock()
		w := s.streamWindow
		s.windowMu.Unlock()
		if w > 0 {
			// Re-signal in case other writers are also waiting
			select {
			case s.streamWindowSignal <- struct{}{}:
			default:
			}
			return nil
		}
		select {
		case <-s.streamWindowSignal:
			// Stream window may have been replenished - re-check
			continue
		case <-s.recv.Done:
			return fmt.Errorf("stream ended while waiting for stream window")
		case <-s.doneCh:
			return fmt.Errorf("stream closed while waiting for stream window")
		}
	}
}

// Read receives data from the stream.
// It reads RELAY_DATA cells from the per-stream channel and buffers their contents.
//
// Read returns io.EOF only if the relay reported that the destination closed the
// stream normally. If the stream or its circuit ended in any other way, it returns
// an error that wraps io.ErrUnexpectedEOF, because data may be missing. That is an
// *EndError if the relay gave another reason. After Close, also during a Read, the
// error wraps net.ErrClosed.
//
// Read is NOT safe for concurrent use from multiple goroutines. The internal
// buffer (s.buf) and other read state are not synchronized. Callers must
// serialize access externally if needed. This is standard for io.Reader.
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil // there is no room for data, so do not take any
	}
	if s.endErr != nil {
		return 0, s.endErr
	}
	if s.closed.Load() {
		return 0, errStreamClosed
	}
	if s.early {
		s.early = false
		ctx, cancel := context.WithTimeout(context.Background(), beginTimeout)
		defer cancel()
		if s.endErr = s.waitConnected(ctx); s.endErr != nil {
			return 0, s.endErr
		}
	}

	// Return buffered data first
	if len(s.buf) > 0 {
		n := copy(p, s.buf)
		s.buf = s.buf[n:]
		return n, nil
	}

	for {
		rc, err := s.nextCell(context.Background(), nil)
		if err != nil {
			return 0, err
		}
		// An empty DATA cell carries nothing to return, so go on to the next cell.
		if n, err := s.handleRelayCell(p, rc); n > 0 || err != nil {
			return n, err
		}
	}
}

// handleRelayCell processes a single relay cell received during Read.
// Returns (n, nil) for data cells or (0, err) when the stream is over.
func (s *Stream) handleRelayCell(p []byte, rc circuit.RelayCell) (int, error) {
	switch rc.Cmd {
	case circuit.RelayData:
		if err := s.handleDataReceived(rc.Digest); err != nil {
			return 0, err
		}
		n := copy(p, rc.Data)
		if n < len(rc.Data) {
			s.buf = append(s.buf, rc.Data[n:]...)
		}
		return n, nil
	case circuit.RelayEnd:
		if reason := endReason(rc); reason != relayEndReasonDone {
			s.endErr = &EndError{Reason: reason}
		} else {
			s.endErr = io.EOF
		}
		return 0, s.endErr
	default:
		return 0, fmt.Errorf("unexpected relay command %d on stream", rc.Cmd)
	}
}

// StreamWindow returns the current stream-level send window (for testing/diagnostics).
func (s *Stream) StreamWindow() int {
	s.windowMu.Lock()
	defer s.windowMu.Unlock()
	return s.streamWindow
}

// Close closes the stream, and sends RELAY_END unless the relay has already ended it
// or the circuit is gone.
func (s *Stream) Close() error {
	if s.closed.Swap(true) {
		return nil // already closed
	}

	// Signal stream-level done (idempotent via sync.Once)
	s.closeOnce.Do(func() {
		close(s.doneCh)
	})

	defer s.Circuit.UnregisterStream(s.ID)
	if s.ended() != nil {
		return nil
	}
	return s.Circuit.SendRelay(circuit.RelayEnd, s.ID, []byte{EndReasonMisc})
}
