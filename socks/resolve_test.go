package socks

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/circpool"
)

// resolved returns the body of a RESOLVED message with the given addresses, or with an
// error if there are none.
func resolved(addrs ...string) []byte {
	if len(addrs) == 0 {
		return []byte{0xF1, 0, 0, 0, 0, 0}
	}
	var body []byte
	for _, addr := range addrs {
		b := netip.MustParseAddr(addr).AsSlice()
		body = slices.Concat(body, []byte{map[int]byte{4: 4, 16: 6}[len(b)], byte(len(b))}, b, []byte{0, 0, 0, 60})
	}
	return body
}

// ask sends the proxy a request with any command, and returns all that it answers. The
// address is given with its type.
func ask(t *testing.T, proxy string, auth *login, cmd byte, address string) []byte {
	t.Helper()
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	handshake, answer := []byte{5, 1, 0}, 2
	if auth != nil {
		handshake, answer = append([]byte{5, 1, 2}, authRequest(auth.username, auth.password)...), 4
	}
	_, _ = conn.Write(slices.Concat(handshake, []byte{5, cmd, 0}, []byte(address), []byte{0, 0}))
	reply, err := io.ReadAll(conn)
	if err != nil || len(reply) < answer {
		t.Fatalf("proxy answered % x, %v", reply, err)
	}
	return reply[answer:]
}

func name(host string) string { return "\x03" + string(rune(len(host))) + host }

func TestResolve(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	n.resolve = func(exit int, name string) []byte {
		switch name {
		case "v4.example":
			return resolved("192.0.2.1", "2001:db8::1")
		case "v6.example":
			return resolved("2001:db8::1")
		case "partly-internal.example":
			return resolved("10.0.0.1", "192.0.2.1")
		case "internal.example":
			return resolved("127.0.0.1", "::1", "::ffff:192.168.0.1")
		case "one-exit-fails.example":
			if len(n.begins) == 1 { // the first that is asked
				return resolved()
			}
			return resolved("192.0.2.2")
		}
		return resolved()
	}
	const failed, address4, address6 = "\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00", "\x05\x00\x00\x01", "\x05\x00\x00\x04"
	v6 := string(netip.MustParseAddr("2001:db8::1").AsSlice())
	for _, tt := range []struct {
		what    string
		address string
		want    string
		asked   int // how many exits
	}{
		{"IPv4", name("v4.example"), address4 + "\xc0\x00\x02\x01\x00\x00", 1},
		{"IPv6", name("v6.example"), address6 + v6 + "\x00\x00", 1},
		{"unknown name", name("missing.example"), failed, maxAttempts},
		{"exit without a resolver", name("one-exit-fails.example"), address4 + "\xc0\x00\x02\x02\x00\x00", 2},
		{"internal address among others", name("partly-internal.example"), address4 + "\xc0\x00\x02\x01\x00\x00", 1},
		{"internal addresses only", name("internal.example"), failed, maxAttempts},

		{"address as a name", name("192.0.2.9"), address4 + "\xc0\x00\x02\x09\x00\x00", 0},
		{"IPv4 address", "\x01\xc0\x00\x02\x09", address4 + "\xc0\x00\x02\x09\x00\x00", 0},
		{"IPv6 address", "\x04" + v6, address6 + v6 + "\x00\x00", 0},
		{".onion name", name("Name.Onion."), failed, 0},
		{".onion name before a NUL", name("name.onion\x00.example"), "\x05\x01" + failed[2:], 0},
		{"local name", name("printer.local"), "\x05\x01" + failed[2:], 0},
	} {
		t.Run(tt.what, func(t *testing.T) {
			n.mu.Lock()
			n.begins = nil
			n.mu.Unlock()
			proxy := startProxy(t, n, circpool.PoolConfig{Size: 2})
			if got := ask(t, proxy, nil, cmdResolve, tt.address); string(got) != tt.want {
				t.Errorf("reply % x, want % x", got, tt.want)
			}
			n.mu.Lock()
			defer n.mu.Unlock()
			if len(n.begins) != tt.asked {
				t.Errorf("exits were asked %v, want %d", n.begins, tt.asked)
			}
		})
	}
}

// The exit that looks up a name must be the one for the credentials, or it could link
// connections that the application wants to keep apart.
func TestResolveIsIsolated(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	n.resolve = func(int, string) []byte { return resolved("192.0.2.1") }
	proxy := startProxy(t, n, circpool.PoolConfig{Size: 1})
	alice, bob := &login{"alice", "1"}, &login{"bob", "1"}
	for _, auth := range []*login{alice, bob, nil} {
		host := "nobody.example"
		if auth != nil {
			host = auth.username + ".example"
		}
		if got := ask(t, proxy, auth, cmdResolve, name(host)); got[1] != replySuccess {
			t.Fatalf("%s: reply %d", host, got[1])
		}
	}
	if _, reply := connect(t, proxy, alice, "192.0.2.1", 80); reply != replySuccess {
		t.Fatalf("connect: reply %d", reply)
	}
	a, b, none := n.exits("alice.example")[0], n.exits("bob.example")[0], n.exits("nobody.example")[0]
	if a == b || a == none || b == none {
		t.Errorf("exits %d, %d and %d looked up names for different credentials", a, b, none)
	}
	if exits := n.exits("192.0.2.1:80"); exits[0] != a {
		t.Errorf("connection went through exit %d, but exit %d looked up the name for it", exits[0], a)
	}
}

func TestResolveLogsNoName(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	n.resolve = func(int, string) []byte { return resolved() }
	var log syncBuffer
	pool := circpool.NewPool(n, circpool.PoolConfig{Size: 1, Logger: slog.New(slog.DiscardHandler)})
	defer pool.Close()
	s := &Server{
		Assigner: circpool.NewAssigner(pool),
		Logger:   slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	proxy, _ := serve(t, s, nil)
	for _, host := range []string{"secret.example", "secret.onion", "secret.local"} {
		if got := ask(t, proxy, nil, cmdResolve, name(host)); got[1] == replySuccess {
			t.Errorf("%s: resolved", host)
		}
	}
	if got := log.String(); strings.Contains(got, "secret") || !strings.Contains(got, "resolve failed") {
		t.Errorf("logged:\n%s", got)
	}
}

// Tor has no UDP and no incoming connections, and only DNS questions can be about the name
// of an address. Applications have to be told, whatever address they give.
func TestUnsupportedCommands(t *testing.T) {
	proxy := startProxy(t, newFakeNetwork(acceptAll), circpool.PoolConfig{Size: 1})
	for name, cmd := range map[string]byte{"BIND": 2, "UDP ASSOCIATE": 3, "RESOLVE_PTR": 0xF1} {
		for _, address := range []string{"\x01\x00\x00\x00\x00", "\x01\xc0\x00\x02\x01"} {
			if got := ask(t, proxy, nil, cmd, address); !bytes.HasPrefix(got, []byte{5, replyBadCommand}) {
				t.Errorf("%s: reply % x, want command not supported", name, got)
			}
		}
	}
}
