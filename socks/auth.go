package socks

import (
	"fmt"
	"io"
	"net"
	"strings"
)

// SOCKS5 authentication methods (RFC 1928).
const (
	methodNone         = 0x00
	methodUserPass     = 0x02
	methodUnacceptable = 0xFF
)

// extensionMagic starts a username that uses Tor's extensions to SOCKS5
// authentication. The byte after it is the format type.
// See https://spec.torproject.org/socks-extensions.html
const extensionMagic = "<torS0X>"

// readCredentials reads and answers a username/password request (RFC 1929), and
// returns the isolation token for it. Any username and password is accepted:
// they are only there to keep streams apart.
func readCredentials(conn net.Conn) (string, error) {
	// Read: VER(1) ULEN(1) UNAME(ULEN) PLEN(1) PASSWD(PLEN)
	var ver [1]byte
	if _, err := io.ReadFull(conn, ver[:]); err != nil {
		return "", fmt.Errorf("read auth version: %w", err)
	}
	if ver[0] != 0x01 {
		return "", fmt.Errorf("unsupported auth version: %d", ver[0])
	}
	username, err := readString(conn)
	if err != nil {
		return "", fmt.Errorf("read username: %w", err)
	}
	password, err := readString(conn)
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}

	// Send: VER(1) STATUS(1)
	isolation, err := isolationToken(username, password)
	if err != nil {
		_, _ = conn.Write([]byte{0x01, 0x01}) // Failure
		return "", err
	}
	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
		return "", err
	}
	return isolation, nil
}

// readString reads a string that is preceded by its length in one byte.
func readString(conn net.Conn) (string, error) {
	var length [1]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return "", err
	}
	buf := make([]byte, length[0])
	if _, err := io.ReadFull(conn, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

// isolationToken returns a string that is the same for two pairs of credentials
// if and only if their streams may share a circuit. It is never empty.
func isolationToken(username, password string) (string, error) {
	format, extended := strings.CutPrefix(username, extensionMagic)
	if !extended {
		return fmt.Sprintf("legacy %q %q", username, password), nil
	}
	if format != "0" {
		return "", fmt.Errorf("unsupported format of extended SOCKS credentials")
	}
	return fmt.Sprintf("extended 0 %q", password), nil
}
