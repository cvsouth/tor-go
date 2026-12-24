package circuit

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/ntor"
)

// extendTimeout bounds the wait for an EXTENDED2 reply from the relay.
// Matches the CreateTimeout used for CREATED2 in circuit.go.
const extendTimeout = 30 * time.Second

// LinkSpecType constants for EXTEND2 link specifiers.
const (
	LinkSpecIPv4    = 0x00 // 6 bytes: 4 IP + 2 port
	LinkSpecIPv6    = 0x01 // 18 bytes: 16 IP + 2 port
	LinkSpecRSAID   = 0x02 // 20 bytes: RSA identity fingerprint
	LinkSpecEd25519 = 0x03 // 32 bytes: Ed25519 identity
)

// Extend extends the circuit through an additional relay using EXTEND2/EXTENDED2.
// Set ExtendByEd25519ID first.
// The EXTEND2 is sent as a RELAY_EARLY cell (encrypted to the last hop). Relays accept only
// MaxRelayEarly of these, and the first cells of a circuit use them up. So extend a circuit
// before you send anything else. Without one left, Extend fails and leaves the circuit as
// it was.
// Extend must NOT be called after StartReadLoop - the read loop owns cell reading.
func (c *Circuit) Extend(relayInfo *descriptor.RelayInfo, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}

	// Guard: Extend calls receiveRelay directly, which conflicts with the read loop.
	c.streamsMu.RLock()
	started := c.readLoopStarted
	c.streamsMu.RUnlock()
	if started {
		return fmt.Errorf("cannot Extend after StartReadLoop has been called")
	}

	// Validate address before building payload
	ip := net.ParseIP(relayInfo.Address)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("invalid IPv4 address for relay: %s", relayInfo.Address)
	}

	// Build ntor handshake for the new hop
	hs, err := ntor.NewHandshake(relayInfo.NodeID, relayInfo.NtorOnionKey)
	if err != nil {
		return fmt.Errorf("ntor handshake init: %w", err)
	}
	defer hs.Close()

	clientData := hs.ClientData()

	// Build EXTEND2 payload
	extend2Payload := buildExtend2Payload(relayInfo, c.ExtendByEd25519ID, clientData)

	c.Link.StartPadding()
	if err := request(c.Link, func() error { return c.sendExtend2(extend2Payload) }); err != nil {
		return fmt.Errorf("send EXTEND2: %w: %w", ErrNoAnswer, err)
	}

	logger.Debug("sent EXTEND2", "to", relayInfo.Address)

	// Wait for EXTENDED2 and parse the server handshake data.
	serverData, err := c.receiveExtended2()
	if err != nil {
		return fmt.Errorf("receive EXTENDED2: %w", err)
	}

	// Complete ntor handshake for the new hop
	km, err := hs.Complete(serverData)
	if err != nil {
		return fmt.Errorf("ntor complete for new hop: %w", err)
	}

	// Initialize the new hop
	hop, err := initHop(km)
	clear(km.Kf[:])
	clear(km.Kb[:])
	clear(km.Df[:])
	clear(km.Db[:])
	if err != nil {
		return fmt.Errorf("init new hop: %w", err)
	}
	hop.addr = orAddr(relayInfo)

	c.wmu.Lock()
	c.rmu.Lock()
	c.Hops = append(c.Hops, hop)
	c.rmu.Unlock()
	c.wmu.Unlock()

	logger.Debug("circuit extended", "hops", len(c.Hops))
	return nil
}

// sendExtend2 sends EXTEND2, which relays accept only as RELAY_EARLY. Encrypting and
// writing are atomic, to prevent another goroutine from interleaving between them.
func (c *Circuit) sendExtend2(payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.RelayEarlySent >= MaxRelayEarly {
		return fmt.Errorf("RELAY_EARLY budget exhausted (%d/%d)", c.RelayEarlySent, MaxRelayEarly)
	}
	relayCell, err := c.encryptRelayLocked(RelayExtend2, 0, payload)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	return c.Link.Writer.WriteCell(relayCell)
}

// receiveExtended2 waits for an EXTENDED2 relay cell and returns the 64-byte
// server handshake data, or an error if the response is invalid or unexpected.
// The wait is bounded by extendTimeout so a silent relay cannot stall circuit
// build indefinitely.
func (c *Circuit) receiveExtended2() ([64]byte, error) {
	var serverData [64]byte

	_, relayCmd, _, data, err := c.receiveSetupRelay(time.Now().Add(extendTimeout))
	if err != nil {
		return serverData, fmt.Errorf("receive: %w", err)
	}
	if relayCmd != RelayExtended2 {
		return serverData, fmt.Errorf("expected EXTENDED2 (15), got relay command %d", relayCmd)
	}
	if len(data) < 2 {
		return serverData, fmt.Errorf("EXTENDED2 too short: %d bytes", len(data))
	}
	hlen := binary.BigEndian.Uint16(data[0:2])
	if hlen != 64 {
		return serverData, fmt.Errorf("EXTENDED2 HLEN=%d, expected 64", hlen)
	}
	if len(data) < 2+int(hlen) {
		return serverData, fmt.Errorf("EXTENDED2 truncated: %d bytes, need %d", len(data), 2+hlen)
	}
	copy(serverData[:], data[2:66])
	return serverData, nil
}

// buildExtend2Payload returns the body of an EXTEND2 message. The link specifiers and
// their order are those of a C Tor client. That includes no IPv6 address: only relays
// send one.
func buildExtend2Payload(relayInfo *descriptor.RelayInfo, byEd25519ID bool, clientData [84]byte) []byte {
	var specs [][]byte

	// IPv4 link specifier (type 0x00, 6 bytes)
	ip := net.ParseIP(relayInfo.Address)
	if ip4 := ip.To4(); ip4 != nil {
		spec := make([]byte, 8) // type(1) + len(1) + ip(4) + port(2)
		spec[0] = LinkSpecIPv4
		spec[1] = 6
		copy(spec[2:6], ip4)
		binary.BigEndian.PutUint16(spec[6:8], relayInfo.ORPort)
		specs = append(specs, spec)
	}

	// RSA identity (type 0x02, 20 bytes)
	rsaSpec := make([]byte, 22) // type(1) + len(1) + id(20)
	rsaSpec[0] = LinkSpecRSAID
	rsaSpec[1] = 20
	copy(rsaSpec[2:22], relayInfo.NodeID[:])
	specs = append(specs, rsaSpec)

	// Ed25519 identity (type 0x03, 32 bytes)
	if byEd25519ID && relayInfo.Ed25519ID != [32]byte{} {
		specs = append(specs, append([]byte{LinkSpecEd25519, 32}, relayInfo.Ed25519ID[:]...))
	}

	// Build payload: NSPEC(1) + link_specifiers + HTYPE(2) + HLEN(2) + HDATA(84)
	totalSpecLen := 0
	for _, s := range specs {
		totalSpecLen += len(s)
	}
	payload := make([]byte, 1+totalSpecLen+2+2+84)

	off := 0
	payload[off] = byte(len(specs))
	off++
	for _, s := range specs {
		copy(payload[off:], s)
		off += len(s)
	}
	binary.BigEndian.PutUint16(payload[off:], 0x0002) // HTYPE = ntor
	off += 2
	binary.BigEndian.PutUint16(payload[off:], 84) // HLEN
	off += 2
	copy(payload[off:], clientData[:])

	return payload
}
