package socks

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/circpool"
)

// socks4 returns a SOCKS4 request to port 80. For a name, address is 0.0.0.1 and the name.
func socks4(cmd byte, address, userID string) string {
	ip, name := address[:4], address[4:]
	if name != "" {
		name += "\x00"
	}
	return "\x04" + string([]byte{cmd}) + "\x00\x50" + ip + userID + "\x00" + name
}

// send opens a connection to the proxy and sends it a request, whatever the protocol. It
// returns the connection, and the start of the answer.
func send(t *testing.T, proxy, request string, answerLen int) (net.Conn, string) {
	t.Helper()
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("write: %v", err)
	}
	answer := make([]byte, answerLen)
	n, _ := io.ReadFull(conn, answer)
	return conn, string(answer[:n])
}

func TestSOCKS4(t *testing.T) {
	const (
		granted  = "\x00\x5a\x00\x00\x00\x00\x00\x00"
		rejected = "\x00\x5b\x00\x00\x00\x00\x00\x00"
		noName   = "\x00\x00\x00\x01"
	)
	for _, tt := range []struct {
		what    string
		request string
		answer  string
		asked   string // what the last exit was asked for
	}{
		{"address", socks4(cmdConnect, "\xc0\x00\x02\x01", ""), granted, "192.0.2.1:80"},
		{"address, user ID", socks4(cmdConnect, "\xc0\x00\x02\x01", "colin"), granted, "192.0.2.1:80"},
		{"name", socks4(cmdConnect, noName+"A.example", ""), granted, "a.example:80"},
		{"name, user ID", socks4(cmdConnect, noName+"a.example", "colin"), granted, "a.example:80"},
		{"name after another address like that", socks4(cmdConnect, "\x00\x00\x00\xffa.example", ""), granted, "a.example:80"},
		{"IPv6 address as a name", socks4(cmdConnect, noName+"2001:db8::1", ""), granted, "[2001:db8::1]:80"},
		{"connection is refused", socks4(cmdConnect, noName+"refuses.example", ""), rejected, "refuses.example:80"},

		{"onion service", socks4(cmdConnect, noName+"name.onion", ""), granted, ""},
		{"unspecified address", socks4(cmdConnect, "\x00\x00\x00\x00", ""), rejected, ""},
		{"local address", socks4(cmdConnect, "\x7f\x00\x00\x01", ""), rejected, ""},
		{"local name", socks4(cmdConnect, noName+"localhost", ""), rejected, ""},
		{"bad name", socks4(cmdConnect, noName+"a b.example", ""), rejected, ""},
		{"empty name", "\x04\x01\x00\x50" + noName + "\x00\x00", rejected, ""},
		{"longest name", socks4(cmdConnect, noName+strings.Repeat("a.", 127)+"a", ""), granted, strings.Repeat("a.", 127) + "a:80"},
		{"name that is too long", socks4(cmdConnect, noName+strings.Repeat("a.", 128)+"a", ""), rejected, ""},
		{"user ID that is too long", socks4(cmdConnect, noName+"a.example", strings.Repeat("a", 512)), rejected, ""},
		{"user ID without an end", "\x04\x01\x00\x50" + noName + strings.Repeat("a", 4096), rejected, ""},
		{"port 0", "\x04\x01\x00\x00\xc0\x00\x02\x01\x00", rejected, ""},
		{"incoming connection", socks4(2, "\xc0\x00\x02\x01", ""), rejected, ""},

		{"lookup", socks4(cmdResolve, noName+"v4.example", ""), "\x00\x5a\x00\x00\xc0\x00\x02\x07", "v4.example"},
		{"lookup that finds only IPv6", socks4(cmdResolve, noName+"v6.example", ""), rejected, "v6.example"},
		{"lookup that finds nothing", socks4(cmdResolve, noName+"none.example", ""), rejected, "none.example"},
		{"lookup of an onion service", socks4(cmdResolve, noName+"name.onion", ""), rejected, ""},
	} {
		t.Run(tt.what, func(t *testing.T) {
			n := newFakeNetwork(func(_ int, target string) int {
				if target == "refuses.example:80" {
					return endReasonRefused
				}
				return 0
			})
			n.resolve = func(_ int, name string) []byte {
				switch name {
				case "v4.example":
					return resolved("192.0.2.7", "2001:db8::7")
				case "v6.example":
					return resolved("2001:db8::7")
				}
				return resolved()
			}
			proxy := startServer(t, n, circpool.PoolConfig{Size: 1}, &Server{OnionHandler: echo})
			conn, answer := send(t, proxy, tt.request, len(granted))
			if answer != tt.answer {
				t.Errorf("answer % x, want % x", answer, tt.answer)
			}
			if tt.answer == rejected {
				if rest, err := io.ReadAll(conn); len(rest) > 0 || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("after the answer: % x, %v", rest, err)
				}
			}
			n.mu.Lock()
			defer n.mu.Unlock()
			asked := ""
			if len(n.begins) > 0 {
				asked = n.begins[len(n.begins)-1].target
			}
			if asked != tt.asked {
				t.Errorf("an exit was asked for %q, want %q", asked, tt.asked)
			}
		})
	}
}

// What the application sends together with its request must not get lost.
func TestSOCKS4PassesDataOn(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	proxy := startProxy(t, n, circpool.PoolConfig{Size: 1})
	for _, address := range []string{"\xc0\x00\x02\x01", "\x00\x00\x00\x01a.example"} {
		conn, _ := send(t, proxy, socks4(cmdConnect, address, "")+"GET\n", 8)
		if response, err := io.ReadAll(conn); string(response) != "the response" || err != nil {
			t.Errorf("response %q, %v", response, err)
		}
	}
	if got := string(n.received); got != "GET\nGET\n" {
		t.Errorf("the exit received %q", got)
	}
}

func TestSOCKS4UserIDsIsolateStreams(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	proxy := startProxy(t, n, circpool.PoolConfig{Size: 1})
	exitFor := func(host string, open func()) int {
		t.Helper()
		open()
		exits := n.exits(host + ":80")
		if len(exits) == 0 {
			t.Fatalf("no exit was asked for %s", host)
		}
		return exits[len(exits)-1]
	}
	as := func(userID, host string) int {
		t.Helper()
		return exitFor(host, func() { send(t, proxy, socks4(cmdConnect, "\x00\x00\x00\x01"+host, userID), 8) })
	}
	v5 := func(auth *login) int {
		t.Helper()
		return exitFor("a.example", func() { connect(t, proxy, auth, "a.example", 80) })
	}

	alice, bob, none := as("alice", "a.example"), as("bob", "a.example"), as("", "a.example")
	exits := []int{alice, bob, none, v5(&login{"alice", ""})}
	slices.Sort(exits)
	if len(slices.Compact(exits)) != 4 {
		t.Errorf("alice has exit %d, bob %d, and those without a user ID %d", alice, bob, none)
	}
	if again := as("alice", "b.example"); again != alice {
		t.Errorf("alice has exits %d and %d", alice, again)
	}
	if other := v5(nil); other != none {
		t.Errorf("exits %d and %d for SOCKS4 and SOCKS5 without credentials", none, other)
	}
}

// An application that looks names up itself tells the DNS server. The user should know, but
// not be warned about one that is all right.
func TestWarnsAboutAddresses(t *testing.T) {
	v5 := func(cmd byte, address string) string {
		return "\x05\x01\x00\x05" + string([]byte{cmd}) + "\x00" + address + "\x00\x50"
	}
	for _, tt := range []struct {
		what     string
		requests []string
		warns    bool
	}{
		{"SOCKS4", []string{socks4(cmdConnect, "\xc0\x00\x02\x63", "")}, true},
		{"SOCKS5", []string{v5(cmdConnect, "\x01\xc0\x00\x02\x63")}, true},
		{"SOCKS5 with IPv6", []string{v5(cmdConnect, "\x04\x20\x01\x0d\xb8"+strings.Repeat("\x00", 11)+"\x63")}, true},
		{"after the lookup of another name", []string{v5(cmdResolve, name("a.example")), v5(cmdConnect, "\x01\xc0\x00\x02\x63")}, true},
		{"SOCKS4a", []string{socks4(cmdConnect, "\x00\x00\x00\x01a.example", "")}, false},
		{"SOCKS5 with a name", []string{v5(cmdConnect, name("a.example"))}, false},
		{"SOCKS5 with an address as a name", []string{v5(cmdConnect, name("192.0.2.99"))}, false},
		{"after a lookup", []string{v5(cmdResolve, name("a.example")), v5(cmdConnect, "\x01\xc0\x00\x02\x07")}, false},
		{"lookup of an address", []string{v5(cmdResolve, "\x01\xc0\x00\x02\x63"), v5(cmdConnect, "\x01\xc0\x00\x02\x63")}, false},
	} {
		t.Run(tt.what, func(t *testing.T) {
			n := newFakeNetwork(acceptAll)
			n.resolve = func(int, string) []byte { return resolved("192.0.2.7") }
			pool := circpool.NewPool(n, circpool.PoolConfig{Size: 1, Logger: slog.New(slog.DiscardHandler)})
			defer pool.Close()
			var log syncBuffer
			s := &Server{Assigner: circpool.NewAssigner(pool), Logger: slog.New(slog.NewTextHandler(&log, nil))}
			proxy, _ := serve(t, s, nil)
			for _, request := range slices.Concat(tt.requests, tt.requests) {
				send(t, proxy, request, 8)
			}
			got := log.String()
			if want := map[bool]int{true: 1}[tt.warns]; strings.Count(got, "gives an IP address") != want {
				t.Errorf("logged:\n%s\nwant %d warnings", got, want)
			}
			if strings.Contains(got, "192.0.2") || strings.Contains(got, "2001:") {
				t.Errorf("the log shows where an application connects to:\n%s", got)
			}
		})
	}
}

func TestLookedUpForgets(t *testing.T) {
	var l lookedUp
	addr := [4]byte{192, 0, 2, 1}
	for i := range 3 * maxLookedUp {
		addr[2], addr[3] = byte(i>>8), byte(i)
		l.add(netip.AddrFrom4(addr))
		if !l.has(netip.AddrFrom4(addr)) {
			t.Fatalf("address %d is not known", i)
		}
	}
	if len(l.addrs) > maxLookedUp {
		t.Errorf("remembers %d addresses", len(l.addrs))
	}
}

func TestEncodeSOCKS4(t *testing.T) {
	// The reasons that SOCKS5 has are all the same here.
	for reply := byte(1); reply < 9; reply++ {
		if got := encodeSOCKS4(reply, netip.AddrFrom4([4]byte{})); !bytes.Equal(got, []byte{0, 91, 0, 0, 0, 0, 0, 0}) {
			t.Errorf("reply %d: % x", reply, got)
		}
	}
}
