package socks

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/onion"
)

// fuzzConn is a connection on which in arrives and then nothing more. It does not end,
// because the server would not ask for a circuit if the application were gone.
type fuzzConn struct {
	net.Conn
	in io.Reader
}

func (c fuzzConn) Read(p []byte) (int, error) {
	n, err := c.in.Read(p)
	if err == io.EOF {
		err = os.ErrDeadlineExceeded
	}
	return n, err
}

func (c fuzzConn) Write(p []byte) (int, error)        { return len(p), nil }
func (c fuzzConn) SetDeadline(_ time.Time) error      { return nil }
func (c fuzzConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c fuzzConn) SetWriteDeadline(_ time.Time) error { return nil }
func (c fuzzConn) Close() error                       { return nil }

func FuzzHandleConn(f *testing.F) {
	request := func(address string) []byte { return []byte("\x05\x01\x00\x05\x01\x00" + address + "\x00\x50") }

	// Seeds: IPv4 and IPv6 addresses
	f.Add(request("\x01\xc0\x00\x02\x01"))
	f.Add(request("\x04" + strings.Repeat("\x00", 16)))

	// Seeds: names
	f.Add(request("\x03\x0bexample.com"))
	f.Add(request("\x03\x0cname.Onion.\x00"))

	// Seeds: .onion names that do not look like one at the end
	f.Add(request("\x03\x0fname.onion\x00.com"))
	f.Add(request("\x03\x0dname.onion:99"))
	f.Add(request("\x03\x0e::1%name.onion"))

	// Seeds: RESOLVE
	f.Add([]byte("\x05\x01\x00\x05\xf0\x00\x03\x0bexample.com\x00\x00"))
	f.Add([]byte("\x05\x01\x00\x05\xf0\x00\x03\x0aname.onion\x00\x00"))

	// Seed: no acceptable authentication method
	f.Add([]byte("\x05\x01\x02"))

	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > 0 && in[0] != 5 {
			return // see the other targets
		}
		checkHandling(t, in, func() string {
			address := in[2+int(in[1])+3:]
			if address[0] != 3 {
				return "" // an IP address
			}
			return string(address[2 : 2+int(address[1])])
		})
	})
}

func FuzzDNS(f *testing.F) {
	f.Add([]byte(dnsMessage(1, encoded("wWw.example"), typeA)), "")
	f.Add([]byte(dnsMessage(1, encoded("www.Name.Onion"), typeAAAA)), "")
	f.Add([]byte(dnsMessage(1, "\x0aname.onion\x00", typeA)), "")
	f.Add([]byte(dnsMessage(1, encoded("name.onion\x00"), typeA)), "")
	f.Add([]byte(dnsMessage(1, encoded("name.example\x00"), typeA)), "")
	f.Add([]byte(dnsMessage(1, encoded(strings.Repeat("a", 56)+".onion.example"), typeA)), "")
	f.Add([]byte(dnsMessage(1, encoded("a.0.8.e.f.ip6.arpa"), typePTR)), "")
	f.Add([]byte(dnsMessage(1, encoded("1.2.0.192.in-addr.arpa"), typePTR)), "host.example.")
	f.Add([]byte(dnsMessage(1, encoded(strings.Repeat("1.", 32)+"ip6.arpa"), typePTR)), "Name.Onion")

	f.Fuzz(func(t *testing.T, msg []byte, name string) {
		q, ok := parseQuestion(msg)
		if !ok {
			return // the message is ignored
		}
		l, err := q.lookup()
		if err == nil {
			checkLookup(t, q, l)
		}
		name, _ = checkName(name)
		checkAnswer(t, q, name, q.answer(result{
			addrs: []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")},
			name:  name,
		}))
	})
}

// checkLookup checks that an exit can be asked for l to answer q.
func checkLookup(t *testing.T, q question, l lookup) {
	if l.addr.IsValid() {
		if _, err := checkAddr(l.addr); err != nil || q.kind != typePTR || l.name != "" {
			t.Errorf("%+v: exit is asked for the name of %v", q, l.addr)
		}
		return
	}
	if !strings.EqualFold(l.name, q.name) || strings.HasSuffix(l.name, ".onion") || onionInside.MatchString(l.name) || strings.ContainsAny(l.name, "\x00\\ ") ||
		q.kind != typeA && q.kind != typeAAAA {
		t.Errorf("%+v: exit is asked for %q", q, l.name)
	}
}

// checkAnswer checks an answer to q. If q is about the name of an address, that is name.
func checkAnswer(t *testing.T, q question, name string, answer []byte) {
	if len(answer) > 512 || answer[2]&0x80 == 0 {
		t.Errorf("%+v: %d bytes in the answer %q", q, len(answer), answer)
	}
	// Without the flag of an answer, it has to be the same question.
	answer[2] &^= 0x80
	if back, ok := parseQuestion(answer); !ok || back.id != q.id || back.text != q.text {
		t.Errorf("%+v: answer %q", q, answer)
	}
	record := answer[12+len(q.text):]
	if len(record) == 0 && answer[7] == 0 {
		return
	}
	if answer[7] != 1 || int(binary.BigEndian.Uint16(record[10:])) != len(record)-12 {
		t.Fatalf("%+v: record %q", q, record)
	}
	back, size, _ := decodeName(record[12:])
	if q.kind == typePTR && (back != name || size != len(record)-12 || onion.IsOnionAddress(back)) {
		t.Errorf("%+v: name %q, want %q", q, back, name)
	}
}

func FuzzHandleSOCKS4(f *testing.F) {
	f.Add([]byte("\x01\x00\x50\xc0\x00\x02\x01user\x00"))
	f.Add([]byte("\x01\x00\x50\x00\x00\x00\x01\x00example.com\x00GET /"))
	f.Add([]byte("\x01\x00\x50\x00\x00\x00\x01user\x00Name.Onion.\x00"))
	f.Add([]byte("\x01\x00\x50\x00\x00\x00\xff\x00name.onion:99\x00"))
	f.Add([]byte("\xf0\x00\x00\x00\x00\x00\x01\x00name.onion\x00"))

	f.Fuzz(func(t *testing.T, in []byte) {
		checkHandling(t, append([]byte{4}, in...), func() string {
			if !bytes.HasPrefix(in[3:], []byte{0, 0, 0}) {
				return "" // an IP address
			}
			return strings.SplitN(string(in[7:]), "\x00", 3)[1]
		})
	})
}

// checkHandling checks which host the server asks an exit or an onion service for when it
// receives in. If it does, requested returns the name in the request, if there is one.
func checkHandling(t *testing.T, in []byte, requested func() string) {
	refused := errors.New("refused")
	var exitHost, onionHost string
	s := &Server{
		Logger: slog.New(slog.DiscardHandler),
		GetCirc: func(host string) (*circuit.Circuit, error) {
			exitHost = host
			return nil, refused
		},
		OnionHandler: func(host string, _ uint16) (io.ReadWriteCloser, error) {
			onionHost = host
			return nil, refused
		},
	}
	s.handleConn(fuzzConn{in: bytes.NewReader(in)})
	if exitHost == "" && onionHost == "" {
		return // the request was refused
	}

	name := requested()
	if onionHost != "" {
		if !strings.HasPrefix(strings.ToLower(name), onionHost) {
			t.Fatalf("asked for onion service %q, request was for %q", onionHost, name)
		}
		return
	}
	if containsOnionName(name) {
		t.Fatalf("asked an exit for %q, request was for %q", exitHost, name)
	}
	if _, err := netip.ParseAddr(strings.Trim(exitHost, "[]")); err != nil && strings.ContainsFunc(exitHost, notInName) {
		t.Fatalf("asked an exit for %q, which is no host name", exitHost)
	}
}

// containsOnionName reports whether host has a .onion name in it for an exit that
// stops reading, or starts, at any character that cannot be in a name.
func containsOnionName(host string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(host, notInName), func(name string) bool {
		return strings.HasSuffix(strings.ToLower(strings.TrimRight(name, ".")), ".onion")
	})
}

func notInName(r rune) bool {
	return !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_.", r)
}

// httpHost returns the host that a request to an HTTP proxy is for.
func httpHost(in []byte) string {
	first, _, _ := strings.Cut(string(in), "\n")
	address := strings.Split(first, " ")[1]
	if _, rest, ok := strings.Cut(address, "://"); ok {
		address = rest[:strings.IndexAny(rest+"/", "/?#")]
		address = address[strings.LastIndexByte(address, '@')+1:] // without user name and password
	}
	if i := strings.LastIndexByte(address, ':'); i > strings.LastIndexByte(address, ']') {
		address = address[:i]
	}
	return address
}

// FuzzHandleHTTP also checks that what a site gets is one request for it, as another
// program understands it, and nothing that is meant for the proxy.
func FuzzHandleHTTP(f *testing.F) {
	f.Add([]byte("CONNECT a.example:443 HTTP/1.1\r\nHost: a.example\r\n\r\nGET /"))
	f.Add([]byte("CONNECT Name.Onion.:80 HTTP/1.0\r\nProxy-Authorization: Basic YTpi\r\n\r\n"))
	f.Add([]byte("GET http://a.example/a?b HTTP/1.1\r\nHost: b\r\nProxy-Connection: keep-alive\r\n\r\nGET http://b.example/ HTTP/1.1\r\n\r\n"))
	f.Add([]byte("POST http://name.onion:81 HTTP/1.1\r\nContent-Length: 4\r\nConnection: a, content-length\r\nA: b\r\n\r\nbodyGET"))
	f.Add([]byte("PUT http://a.example/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"))
	f.Add([]byte("GET http://[2001:db8::1]:80/ HTTP/1.0\nA: b\n c\n\n"))
	f.Add([]byte("GET http://name.onion@a.example/ HTTP/1.1\r\n\r\n"))
	f.Add([]byte("GET http://a.example#@name.onion/ HTTP/1.1\r\n\r\n"))

	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) == 0 || !isLetter(in[0]) {
			return
		}
		checkHandling(t, in, func() string { return httpHost(in) })

		conn := newAppConn(fuzzConn{in: bytes.NewReader(in)})
		s := &Server{Logger: slog.New(slog.DiscardHandler)}
		_, target, _, err := s.receive(conn)
		if err != nil || conn.fromSite == nil {
			return
		}
		sent, _ := io.ReadAll(conn)
		checkSent(t, target, sent)
	})
}

// checkSent checks what the site that target names receives for a request.
func checkSent(t *testing.T, target string, sent []byte) {
	atSite := bufio.NewReader(bytes.NewReader(sent))
	req, err := http.ReadRequest(atSite)
	if err != nil {
		return // refused by the site
	}
	host, port := splitHostPort(target)
	if req.Host != host && req.Host != fmt.Sprintf("%s:%d", host, port) || !req.Close || !strings.HasPrefix(req.RequestURI, "/") {
		t.Fatalf("the site of %s receives %q", target, sent)
	}
	for name := range req.Header {
		if strings.HasPrefix(name, "Proxy-") || strings.HasPrefix(name, "Tor-") || strings.HasPrefix(name, "X-Tor-") {
			t.Fatalf("the site receives %q", sent)
		}
	}
	if _, err := io.Copy(io.Discard, req.Body); err == nil && atSite.Buffered() > 0 {
		t.Fatalf("the site receives more than a request: %q", sent)
	}
}

// FuzzHTTPAnswer checks that no site can make the application use its connection to the
// proxy again.
func FuzzHTTPAnswer(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 4\r\n\r\nbody"))
	f.Add([]byte("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\nA: b\n c\n\n"))
	f.Add([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nProxy-Authenticate: Basic\r\n\r\n0\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 101 Switching Protocols\r\n\r\n"))

	f.Fuzz(func(t *testing.T, in []byte) {
		answer, _ := io.ReadAll(&httpAnswer{in: bufio.NewReader(bytes.NewReader(in))})
		r := bufio.NewReader(bytes.NewReader(answer))
		for {
			resp, err := http.ReadResponse(r, nil)
			if err != nil {
				return // the application refuses it, for example because of a bad length
			}
			if resp.Header.Get("Proxy-Authenticate") != "" || resp.StatusCode == http.StatusSwitchingProtocols {
				t.Fatalf("the application receives %q", answer)
			}
			if resp.StatusCode >= 200 {
				if !resp.Close {
					t.Fatalf("the application uses the connection again after %q", answer)
				}
				return
			}
		}
	})
}
