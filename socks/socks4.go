package socks

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// Replies of SOCKS4. There is only one for all failures, so the reason is in the log.
const (
	socks4Granted  = 90
	socks4Rejected = 91
)

// maxSOCKS4String is how long the user ID and the name in a request can be. C Tor takes
// no longer request than that.
const maxSOCKS4String = 512

// readSOCKS4 reads a request of SOCKS4, or of SOCKS4a, which can also have a name in it.
// As in C Tor, requests with different user IDs do not share a circuit.
func (s *Server) readSOCKS4(conn *appConn) (cmd byte, target, isolation string, err error) {
	conn.encode = encodeSOCKS4
	cmd, target, isolation, err = s.parseSOCKS4(conn.in)
	if refused := refusal(""); errors.As(err, &refused) {
		sendReply(conn, replyFailure)
	}
	return cmd, target, isolation, err
}

func (s *Server) parseSOCKS4(in *bufio.Reader) (cmd byte, target, isolation string, err error) {
	// Read: VER(1) CMD(1) PORT(2) IP(4) USERID NUL, and in SOCKS4a also NAME NUL
	var hdr [8]byte
	if _, err := io.ReadFull(in, hdr[:]); err != nil {
		return 0, "", "", fmt.Errorf("read SOCKS4 request: %w", err)
	}
	userID, err := readTerminated(in)
	if err != nil {
		return 0, "", "", fmt.Errorf("read user ID: %w", err)
	}
	// 0.0.0.x is no address that anybody can connect to. It announces a name.
	addr := netip.AddrFrom4([4]byte(hdr[4:]))
	hasName := hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] != 0
	host := addr.String()
	if hasName {
		if host, err = readTerminated(in); err != nil {
			return 0, "", "", fmt.Errorf("read name: %w", err)
		}
	}

	if cmd = hdr[1]; cmd != cmdConnect && cmd != cmdResolve {
		return 0, "", "", fmt.Errorf("command %d: %w", cmd, errCommand)
	}
	if host, err = checkHost(host); err != nil {
		return 0, "", "", err
	}
	if !hasName && cmd == cmdConnect {
		s.warnAboutAddress(addr)
	}
	if s.Assigner != nil && userID != "" {
		isolation = fmt.Sprintf("socks4 %q", userID)
	}
	return cmd, fmt.Sprintf("%s:%d", host, uint16(hdr[2])<<8|uint16(hdr[3])), isolation, nil
}

// readTerminated reads a string that ends with a NUL.
func readTerminated(in *bufio.Reader) (string, error) {
	b, err := in.ReadSlice(0)
	if errors.Is(err, bufio.ErrBufferFull) || len(b) > maxSOCKS4String {
		return "", errProtocol
	}
	if err != nil {
		return "", err
	}
	return string(b[:len(b)-1]), nil
}

func encodeSOCKS4(reply byte, addr netip.Addr) []byte {
	code := byte(socks4Granted)
	if reply != replySuccess || addr.Is6() { // The answer has no room for an IPv6 address
		code = socks4Rejected
	}
	if !addr.Is4() {
		addr = netip.IPv4Unspecified()
	}
	// VER(1) CODE(1) PORT(2) IP(4). The version is that of the answer, not of SOCKS.
	return append([]byte{0, code, 0, 0}, addr.AsSlice()...)
}
