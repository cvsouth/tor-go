package socks

import (
	"bufio"
	"errors"
	"net"
	"net/netip"
	"sync"
)

// appConn is the connection of an application, which can speak one of several
// protocols. Everything after the request and its answer is the same for all of them.
type appConn struct {
	net.Conn
	mu sync.Mutex // guards in: like any connection, this one can be read from by two goroutines
	in *bufio.Reader
	// encode returns the answer to a request, given the reply that it would have in
	// SOCKS5 and, for a lookup, the address.
	encode func(reply byte, addr netip.Addr) []byte
}

func newAppConn(conn net.Conn) *appConn {
	return &appConn{Conn: conn, in: bufio.NewReader(conn), encode: encodeSOCKS5}
}

func (c *appConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.in.Read(p)
}

func (c *appConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return errors.ErrUnsupported
}

// receive reads a request in any of the protocols, which differ in their first byte. If
// it is refused, the application has been told as far as its protocol allows.
func (s *Server) receive(conn *appConn) (cmd byte, target, isolation string, err error) {
	first, err := conn.in.Peek(1)
	switch {
	case err != nil:
		return 0, "", "", err
	case first[0] == 0x04:
		cmd, target, isolation, err = s.readSOCKS4(conn)
	default:
		if isolation, err = s.doHandshake(conn); err != nil {
			return 0, "", "", err
		}
		cmd, target, err = s.readRequest(conn)
	}
	if err != nil {
		return 0, "", "", err
	}
	if _, port := splitHostPort(target); port == 0 && cmd == cmdConnect {
		sendReply(conn, replyFailure)
		return 0, "", "", errNoPort
	}
	return cmd, target, isolation, nil
}

// answer sends the answer to a request. A connection that is no appConn speaks SOCKS5.
func answer(conn net.Conn, reply byte, addr netip.Addr) {
	encode := encodeSOCKS5
	if c, ok := conn.(*appConn); ok {
		encode = c.encode
	}
	_, _ = conn.Write(encode(reply, addr))
}

func encodeSOCKS5(reply byte, addr netip.Addr) []byte {
	kind := byte(addrIPv4)
	switch {
	case !addr.IsValid():
		addr = netip.IPv4Unspecified()
	case addr.Is6():
		kind = addrIPv6
	}
	// VER(1) REP(1) RSV(1) ATYP(1) BND.ADDR(4 or 16) BND.PORT(2)
	b := append([]byte{0x05, reply, 0x00, kind}, addr.AsSlice()...)
	return append(b, 0, 0) // The port has no meaning
}
