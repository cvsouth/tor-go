package pt

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"
)

// connectTimeout is how long the program may take to connect to a bridge. With some
// transports, it says that it has done so before it begins.
const connectTimeout = 20 * time.Second

// noticeTimeout is how long it can take until it is known that the program has ended.
const noticeTimeout = killDelay + time.Second

// errNoAnswer means that the program did not say whether it can connect to the bridge,
// because it does not take connections, or has ended this one.
var errNoAnswer = errors.New("no answer from the program")

// maxField is the length limit of the username and of the password in SOCKS5.
const maxField = 255

// Dial connects to a bridge with the transport. args is what the transport needs to know,
// as bridge.Line.EncodedArgs returns it. An error does not say which bridge it is. d makes
// the connection to the program, with the socket options for a link.
func (p *Program) Dial(d *net.Dialer, transport string, addr netip.AddrPort, args string) (net.Conn, error) {
	conn, changed, err := p.dial(d, transport, addr, args)
	if errors.Is(err, errNoAnswer) {
		// When the program dies, its connections often end before it is known here. The next one
		// comes at once, and the bridge must not be blamed if that fails: it waits for the restart.
		select {
		case <-changed:
			conn, _, err = p.dial(d, transport, addr, args)
		case <-time.After(noticeTimeout):
		}
	}
	if err != nil {
		return nil, fmt.Errorf("pluggable transport %s: %w", transport, err)
	}
	return conn, nil
}

// dial makes one attempt. changed is closed when the program has ended.
func (p *Program) dial(d *net.Dialer, transport string, addr netip.AddrPort, args string) (_ net.Conn, changed <-chan struct{}, err error) {
	proxy, changed, err := p.proxyFor(transport)
	if err != nil {
		return nil, nil, err
	}
	conn, err := d.Dial("tcp", proxy.String())
	if err != nil {
		return nil, changed, fmt.Errorf("%w: %w", errNoAnswer, err)
	}
	if err := connect(conn, addr, args); err != nil {
		_ = conn.Close()
		return nil, changed, err
	}
	return conn, changed, nil
}

// connect has the SOCKS5 proxy at the other end of conn connect to addr. It sends the same
// as C Tor does (see connection_read_proxy_handshake there).
func connect(conn net.Conn, addr netip.AddrPort, args string) error {
	_ = conn.SetDeadline(time.Now().Add(connectTimeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	const noAuth, userPass = 0, 2
	methods := []byte{5, 1, noAuth}
	if args != "" {
		methods = []byte{5, 2, noAuth, userPass}
	}
	method, err := ask(conn, methods, 5)
	if err != nil {
		return err
	}
	switch {
	case method == userPass && args != "":
		// If the arguments fit into the username, the password is a zero byte, since it may
		// not be empty.
		user, pass := args, "\x00"
		if len(args) > maxField {
			user, pass = args[:maxField], args[maxField:]
		}
		if len(pass) > maxField {
			return errors.New("the arguments are too long")
		}
		auth := slices.Concat([]byte{1, byte(len(user))}, []byte(user), []byte{byte(len(pass))}, []byte(pass))
		if status, err := ask(conn, auth, 1); err != nil {
			return err
		} else if status != 0 {
			return errors.New("the program refuses the arguments")
		}
	case method != noAuth:
		return errors.New("the program does not take connections without a password")
	}

	kind := byte(1) // IPv4
	if addr.Addr().Is6() {
		kind = 4
	}
	request := slices.Concat([]byte{5, 1, 0, kind}, addr.Addr().AsSlice(), []byte{byte(addr.Port() >> 8), byte(addr.Port())})
	status, err := ask(conn, request, 5)
	if err != nil {
		return err
	}
	if status != 0 {
		return fmt.Errorf("could not connect to the bridge: %s", replyText(status))
	}
	return skipAddress(conn)
}

// ask sends a message and returns the second byte of the answer, which says what the proxy
// makes of it. The first byte is the version.
func ask(conn net.Conn, msg []byte, version byte) (byte, error) {
	if _, err := conn.Write(msg); err != nil {
		return 0, fmt.Errorf("%w: %w", errNoAnswer, err)
	}
	var answer [2]byte
	if err := read(conn, answer[:]); err != nil {
		return 0, err
	}
	if answer[0] != version {
		return 0, errors.New("the answer of the program is not SOCKS5")
	}
	return answer[1], nil
}

// read reads a part of an answer, which fills b.
func read(conn net.Conn, b []byte) error {
	_, err := io.ReadFull(conn, b)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("no answer from the program in %v", connectTimeout) // but it still runs
	} else if err != nil {
		return fmt.Errorf("%w: %w", errNoAnswer, err)
	}
	return nil
}

// skipAddress reads the rest of the answer to a request, and nothing after it: a zero, the
// kind of an address, the address, and a port. They say nothing of interest.
func skipAddress(conn net.Conn) error {
	var kind [2]byte
	if err := read(conn, kind[:]); err != nil {
		return err
	}
	size := 0
	switch kind[1] {
	case 1:
		size = 4
	case 3:
		var length [1]byte
		if err := read(conn, length[:]); err != nil {
			return err
		}
		size = int(length[0])
	case 4:
		size = 16
	default:
		return errors.New("the answer of the program is not SOCKS5")
	}
	return read(conn, make([]byte, size+2))
}

// replyText returns the meaning of a status in the answer to a request (RFC 1928).
func replyText(status byte) string {
	texts := []string{1: "general failure", "not allowed", "network unreachable", "host unreachable",
		"connection refused", "no answer", "command not supported", "address type not supported"}
	if int(status) < len(texts) {
		return texts[status]
	}
	return fmt.Sprintf("SOCKS5 status %d", status)
}
