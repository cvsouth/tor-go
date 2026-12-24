package socks

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/circpool"
)

// TestWebPagesGetNoAnswer has the requests that a web page can make a browser send to the
// proxy. The page must not get anything through it, nor see any difference to a program
// that knows no HTTP.
func TestWebPagesGetNoAnswer(t *testing.T) {
	const local, rebound = "Host: 127.0.0.1:9050\r\n", "Host: page.example:9050\r\n"
	smuggled := "CONNECT a.example:80 HTTP/1.1\r\n\r\n" + "GET http://a.example/ HTTP/1.1\r\n\r\n"
	for what, request := range map[string]string{
		"image or script":            "GET / HTTP/1.1\r\n" + local + "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: no-cors\r\n\r\n",
		"address in the path":        "GET /http://a.example/ HTTP/1.1\r\n" + local + "\r\n",
		"path with two slashes":      "GET //a.example/ HTTP/1.1\r\n" + local + "\r\n",
		"address in the query":       "GET /?http://a.example/ HTTP/1.1\r\n" + local + "\r\n",
		"space in the path":          "GET / http://a.example/ HTTP/1.1\r\n" + local + "\r\n",
		"form":                       "POST / HTTP/1.1\r\n" + local + "Origin: http://page.example\r\nContent-Type: text/plain\r\nContent-Length: 73\r\n\r\n" + smuggled,
		"preflight":                  "OPTIONS / HTTP/1.1\r\n" + local + "Origin: http://page.example\r\nAccess-Control-Request-Method: PUT\r\n\r\n",
		"preflight without a path":   "OPTIONS * HTTP/1.1\r\n" + local + "\r\n",
		"WebSocket":                  "GET /chat HTTP/1.1\r\n" + local + "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n",
		"rebinding":                  "GET / HTTP/1.1\r\n" + rebound + "\r\n",
		"rebinding, any method":      "CONNECTX / HTTP/1.1\r\n" + rebound + "\r\n",
		"rebinding, headers for Tor": "GET / HTTP/1.1\r\n" + rebound + "X-Tor-Stream-Isolation: a\r\nTor-RPC-Target: a\r\n\r\n",
		"rebinding, long request":    "PUT /" + strings.Repeat("a", 2*maxHTTPHead) + " HTTP/1.1\r\n" + rebound + "\r\n",
		"rebinding, long headers":    "GET / HTTP/1.1\r\n" + rebound + "A: " + strings.Repeat("a", 2*maxHTTPHead) + "\r\n\r\n",
		"no Host":                    "GET / HTTP/1.0\r\n\r\n",
		"HTTP/2":                     "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"method of another kind":     "5 http://a.example/ HTTP/1.1\r\n" + local + "\r\n",
		"TLS":                        "\x16\x03\x01\x00\x05http:",
		"STUN":                       "\x00\x01\x00\x00\x21\x12\xa4\x42aaaaaaaaaaaa",
	} {
		t.Run(what, func(t *testing.T) {
			n := newFakeNetwork(acceptAll)
			proxy := startServer(t, n, circpool.PoolConfig{Size: 1}, &Server{OnionHandler: echo})
			conn, err := net.Dial("tcp", proxy)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
			_, _ = io.WriteString(conn, request) // fails if the proxy has closed the connection by then
			answer, err := io.ReadAll(conn)
			if len(answer) > 0 || errors.Is(err, os.ErrDeadlineExceeded) { // a reset connection is fine
				t.Errorf("answer %q, %v", answer, err)
			}
			n.mu.Lock()
			defer n.mu.Unlock()
			if len(n.begins) > 0 {
				t.Errorf("an exit was asked for %+v", n.begins)
			}
		})
	}
}

func TestHTTPConnect(t *testing.T) {
	for _, tt := range []struct {
		what, address, fields string
		status                string // of the answer, empty for success
		asked                 string // what the last exit was asked for
	}{
		{"name", "A.example:443", "", "", "a.example:443"},
		{"usual headers", "a.example:443", "Host: b.example:80\r\nUser-Agent: test\r\nProxy-Connection: Keep-Alive\r\n", "", "a.example:443"},
		{"IPv4", "192.0.2.1:443", "", "", "192.0.2.1:443"},
		{"IPv6", "[2001:DB8::1]:443", "", "", "[2001:db8::1]:443"},
		{"onion service", "name.onion:443", "", "", ""},

		{"refused by the site", "refuses.example:443", "", "403 Forbidden (connection refused)", "refuses.example:443"},
		{"refused by the exits", "policy.example:443", "", "403 Forbidden (not allowed)", "policy.example:443"},
		{"unknown name", "unknown.example:443", "", "503 Service Unavailable (host unreachable)", "unknown.example:443"},
		{"timeout", "slow.example:443", "", "504 Gateway Timeout", "slow.example:443"},
		{"other failure", "fails.example:443", "", "502 Bad Gateway", "fails.example:443"},

		{"local address", "127.0.0.1:443", "", "403 Forbidden (private address)", ""},
		{"local name", "localhost:443", "", "403 Forbidden (private address)", ""},
		{"IPv6 without brackets", "2001:db8::1:443", "", "400 Bad Request", ""},
		{"no port", "a.example", "", "400 Bad Request", ""},
		{"empty port", "a.example:", "", "400 Bad Request", ""},
		{"port 0", "a.example:0", "", "400 Bad Request", ""},
		{"port that is too large", "a.example:65536", "", "400 Bad Request", ""},
		{"whole address", "http://a.example/", "", "400 Bad Request", ""},
		{"user", "user@a.example:443", "", "400 Bad Request", ""},
		{"header without a name", "a.example:443", ": a\r\n", "400 Bad Request", ""},
		{"credentials twice", "a.example:443", "Proxy-Authorization: a\r\nproxy-authorization: b\r\n", "400 Bad Request", ""},
		{"body", "a.example:443", "Content-Length: 1\r\n", "400 Bad Request", ""},
		{"long headers", "a.example:443", "A: " + strings.Repeat("a", 2*maxHTTPHead) + "\r\n", "431 Request Header Fields Too Large", ""},
		{"RPC", "a.example:443", "Tor-RPC-Target: a\r\n", "501 Not Implemented", ""},
	} {
		t.Run(tt.what, func(t *testing.T) {
			n := newFakeNetwork(func(_ int, target string) int {
				return map[string]int{
					"refuses.example:443": endReasonRefused,
					"policy.example:443":  endReasonExitPolicy,
					"unknown.example:443": endReasonResolveFailed,
					"slow.example:443":    endReasonTimeout,
					"fails.example:443":   endReasonResourceLimit,
				}[target]
			})
			proxy := startServer(t, n, circpool.PoolConfig{Size: 1}, &Server{OnionHandler: echo})
			want := "HTTP/1.0 200 OK\r\n\r\n" + map[bool]string{true: "GET\n", false: "the response"}[tt.asked == ""]
			if tt.status != "" {
				want = "HTTP/1.0 " + tt.status + "\r\n"
			}
			conn, answer := send(t, proxy, "CONNECT "+tt.address+" HTTP/1.1\r\n"+tt.fields+"\r\nGET\n", len(want))
			if answer != want {
				t.Errorf("answer %q, want %q", answer, want)
			}
			if tt.status != "" {
				if rest, err := io.ReadAll(conn); err != nil || !strings.HasSuffix(string(rest), "\r\n\r\nError from the proxy: "+tt.status+"\n") {
					t.Errorf("the rest of the answer: %q, %v", rest, err)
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

// visit sends the proxy a request for an onion service, which gives an answer once it has
// received the first bytes that it should. It returns all that the service and the
// application receive. If the service does not close the connection, the application does.
func visit(t *testing.T, request, wantRequest, answer, wantAnswer string, siteCloses bool) (atSite, atApp string) {
	t.Helper()
	received := make(chan string, 1)
	proxy := startServer(t, newFakeNetwork(acceptAll), circpool.PoolConfig{Size: 1}, &Server{
		OnionHandler: func(string, uint16) (io.ReadWriteCloser, error) {
			site, stream := net.Pipe()
			_ = site.SetDeadline(time.Now().Add(10 * time.Second))
			go func() {
				first := make([]byte, len(wantRequest))
				n, _ := io.ReadFull(site, first)
				_, _ = io.WriteString(site, answer)
				if siteCloses {
					_ = site.Close()
				}
				rest, _ := io.ReadAll(site)
				received <- string(first[:n]) + string(rest)
			}()
			return stream, nil
		},
	})
	conn, atApp := send(t, proxy, request, len(wantAnswer))
	if !siteCloses {
		_ = conn.(*net.TCPConn).CloseWrite()
	}
	rest, err := io.ReadAll(conn)
	if err != nil {
		t.Errorf("the connection of the application: %v", err)
	}
	return <-received, atApp + string(rest)
}

func TestHTTPRequest(t *testing.T) {
	const answer = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"
	for _, tt := range []struct{ what, request, atSite string }{
		{"curl", "GET http://name.onion/a?b=c HTTP/1.1\r\nHost: name.onion\r\nUser-Agent: curl/8\r\nAccept: */*\r\nProxy-Connection: Keep-Alive\r\n\r\n",
			"GET /a?b=c HTTP/1.1\r\nHost: name.onion\r\nUser-Agent: curl/8\r\nAccept: */*\r\nConnection: close\r\n\r\n"},
		{"order and spelling of the headers", "GET http://name.onion/ HTTP/1.1\r\nuser-agent:a \r\nX_y: \xff\r\nHost: name.onion\r\nACCEPT:\t*/*\r\nCookie: a\r\ncookie: b\r\n\r\n",
			"GET / HTTP/1.1\r\nuser-agent:a \r\nX_y: \xff\r\nHost: name.onion\r\nACCEPT:\t*/*\r\nCookie: a\r\ncookie: b\r\nConnection: close\r\n\r\n"},
		{"credentials", "GET http://name.onion/ HTTP/1.1\r\nHost: name.onion\r\nProxy-Authorization: Basic c2VjcmV0\r\nAuthorization: Basic YQ==\r\nproxy-foo: secret\r\n\r\n",
			"GET / HTTP/1.1\r\nHost: name.onion\r\nAuthorization: Basic YQ==\r\nConnection: close\r\n\r\n"},
		{"headers for the proxy", "GET http://name.onion/ HTTP/1.1\r\nHost: name.onion\r\nConnection: Upgrade, X-One\r\nX-One: 1\r\nX-Two: 2\r\nX-Three: 3\r\nUpgrade: h2c\r\nTE: trailers\r\nKeep-Alive: 5\r\nProxy-Connection: x-two\r\n\r\n",
			"GET / HTTP/1.1\r\nHost: name.onion\r\nX-Three: 3\r\nConnection: close\r\n\r\n"},
		{"another Host", "GET http://Name.onion:8080/ HTTP/1.1\r\nHost: other.example\r\n\r\n",
			"GET / HTTP/1.1\r\nHost: name.onion:8080\r\nConnection: close\r\n\r\n"},
		{"no Host, no path", "GET HTTP://name.onion:80?a HTTP/1.0\r\nA: b\r\n\r\n",
			"GET /?a HTTP/1.0\r\nHost: name.onion\r\nA: b\r\nConnection: close\r\n\r\n"},
		{"fragment", "GET http://name.onion/a?b#secret HTTP/1.0\r\n\r\n",
			"GET /a?b HTTP/1.0\r\nHost: name.onion\r\nConnection: close\r\n\r\n"},
		{"fragment that looks like a host", "GET http://name.onion#@other.onion/ HTTP/1.0\r\n\r\n",
			"GET / HTTP/1.0\r\nHost: name.onion\r\nConnection: close\r\n\r\n"},
		{"user name and password in the address", "GET http://us@er:secret@Name.onion:81/@a HTTP/1.1\r\nHost: name.onion:81\r\n\r\n",
			"GET /@a HTTP/1.1\r\nHost: name.onion:81\r\nConnection: close\r\n\r\n"},
		{"lines that end in LF", "GET http://name.onion/ HTTP/1.0\nA: b\n\n",
			"GET / HTTP/1.0\r\nHost: name.onion\r\nA: b\r\nConnection: close\r\n\r\n"},
		{"body", "POST http://name.onion/ HTTP/1.1\r\nHost: name.onion\r\nContent-Length: 4\r\n\r\nbody",
			"POST / HTTP/1.1\r\nHost: name.onion\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"},
		{"length that is said to be for the proxy", "POST http://name.onion/ HTTP/1.1\r\nHost: name.onion\r\nConnection: content-length, host\r\nContent-Length: 4\r\n\r\nbody",
			"POST / HTTP/1.1\r\nHost: name.onion\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"},
		{"another request", "GET http://name.onion/ HTTP/1.1\r\nHost: name.onion\r\n\r\nGET http://other.onion/ HTTP/1.1\r\nCookie: secret\r\n\r\n",
			"GET / HTTP/1.1\r\nHost: name.onion\r\nConnection: close\r\n\r\n"},
		{"another request after a body", "POST http://name.onion/ HTTP/1.1\r\nHost: name.onion\r\nContent-Length: 4\r\n\r\nbodyGET http://other.onion/ HTTP/1.1\r\nCookie: secret\r\n\r\n",
			"POST / HTTP/1.1\r\nHost: name.onion\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"},
	} {
		t.Run(tt.what, func(t *testing.T) {
			atSite, atApp := visit(t, tt.request, tt.atSite, answer, answer, false)
			if atSite != tt.atSite {
				t.Errorf("the site received\n%q, want\n%q", atSite, tt.atSite)
			}
			if atApp != answer {
				t.Errorf("the application received %q", atApp)
			}
		})
	}
}

// Everything that a site could take for something else than the proxy does is refused.
func TestHTTPRequestIsRefused(t *testing.T) {
	const line = "POST http://a.example/ HTTP/1.1\r\n"
	for what, tt := range map[string]struct{ request, status string }{
		"chunked body":             {line + "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "411 Length Required"},
		"chunked body and length":  {line + "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "411 Length Required"},
		"two lengths":              {line + "Content-Length: 4\r\nContent-Length: 5\r\n\r\nbody!", "400 Bad Request"},
		"list of lengths":          {line + "Content-Length: 4, 4\r\n\r\nbody", "400 Bad Request"},
		"length with a sign":       {line + "Content-Length: +4\r\n\r\nbody", "400 Bad Request"},
		"length that is too large": {line + "Content-Length: 9223372036854775808\r\n\r\n", "400 Bad Request"},
		"no length":                {line + "Content-Length:\r\n\r\nbody", "400 Bad Request"},
		"space before the colon":   {line + "Content-Length : 4\r\n\r\nbody", "400 Bad Request"},
		"folded line":              {line + "A: b\r\n Content-Length: 4\r\n\r\nbody", "400 Bad Request"},
		"line without a colon":     {line + "Content-Length\r\n\r\n", "400 Bad Request"},
		"CR in a line":             {line + "A: b\rContent-Length: 4\r\n\r\nbody", "400 Bad Request"},
		"NUL in a line":            {line + "A: b\x00\r\n\r\n", "400 Bad Request"},
		"two hosts":                {line + "Host: a.example\r\nHost: b.example\r\n\r\n", "400 Bad Request"},
		"header for Tor":           {line + "X-Tor-Stream-Isolation: a\r\n\r\n", "400 Bad Request"},
		"another header for Tor":   {line + "Tor-Family-Preference: ipv6-only\r\n\r\n", "400 Bad Request"},
		"user without a host":      {"GET http://a.example:80@/ HTTP/1.1\r\n\r\n", "400 Bad Request"},
		"user on this computer":    {"GET http://a.example:80@127.0.0.1/ HTTP/1.1\r\n\r\n", "502 Bad Gateway (private address)"},
		"backslash in the address": {"GET http://a.example\\@b.example/ HTTP/1.1\r\n\r\n", "400 Bad Request"},
		"no host":                  {"GET http:///a HTTP/1.1\r\n\r\n", "400 Bad Request"},
		"long headers":             {line + "A: " + strings.Repeat("a", 2*maxHTTPHead) + "\r\n\r\n", "431 Request Header Fields Too Large"},
		"HTTPS":                    {"GET https://a.example/ HTTP/1.1\r\n\r\n", "400 Bad Request"},
		"this computer":            {"GET http://127.0.0.1:9050/ HTTP/1.1\r\n\r\n", "502 Bad Gateway (private address)"},
		"computer in the network":  {"GET http://192.168.0.1/ HTTP/1.1\r\n\r\n", "502 Bad Gateway (private address)"},
		"refused by the site":      {"GET http://refuses.example/ HTTP/1.1\r\n\r\n", "502 Bad Gateway (connection refused)"},
	} {
		t.Run(what, func(t *testing.T) {
			n := newFakeNetwork(func(_ int, target string) int {
				return map[string]int{"refuses.example:80": endReasonRefused}[target]
			})
			proxy := startProxy(t, n, circpool.PoolConfig{Size: 1})
			conn, answer := send(t, proxy, tt.request, len("HTTP/1.0 "+tt.status+"\r\n"))
			rest, err := io.ReadAll(conn)
			if err != nil || answer != "HTTP/1.0 "+tt.status+"\r\n" || !strings.HasSuffix(string(rest), "\r\n\r\nError from the proxy: "+tt.status+"\n") {
				t.Errorf("answer %q%q, %v", answer, rest, err)
			}
			if len(n.exits("a.example:80"))+len(n.exits("b.example:80")) > 0 {
				t.Error("an exit was asked to connect")
			}
		})
	}
}

// What the application gets must be a single answer after which it closes the connection,
// whatever the site sends. It could take more for the answer to its next request.
func TestHTTPAnswer(t *testing.T) {
	const (
		request = "GET http://name.onion/ HTTP/1.1\r\nHost: name.onion\r\n\r\n"
		atSite  = "GET / HTTP/1.1\r\nHost: name.onion\r\nConnection: close\r\n\r\n"
		ok      = "HTTP/1.1 200 OK\r\nConnection: close\r\n"
	)
	bad := string(httpError("502 Bad Gateway (no valid answer)", false))
	for _, tt := range []struct{ what, answer, atApp string }{
		{"usual", "HTTP/1.1 200 OK\r\nDate: today\r\nset-cookie:a\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nContent-Length: 4\r\n\r\nbody",
			ok + "Date: today\r\nset-cookie:a\r\nContent-Length: 4\r\n\r\nbody"},
		{"chunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: transfer-encoding\r\n\r\n4\r\nbody\r\n0\r\n\r\n",
			ok + "Transfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"},
		{"no reason", "HTTP/1.0 404\r\n\r\n", "HTTP/1.0 404\r\nConnection: close\r\n\r\n"},
		{"headers for the proxy", "HTTP/1.1 200 OK\r\nUpgrade: h2c\r\nProxy-Authenticate: Basic\r\nProxy-Connection: x-one\r\nX-One: 1\r\nX-Two: 2\r\n\r\n",
			ok + "X-Two: 2\r\n\r\n"},
		{"lines that end in LF", "HTTP/1.1 200 OK\nA: b\n\nbody\n", ok + "A: b\r\n\r\nbody\n"},
		{"folded line", "HTTP/1.1 200 OK\r\nA: b\r\n\tc\r\nD: e\r\n\r\n", ok + "A: b c\r\nD: e\r\n\r\n"},
		{"bad lines", "HTTP/1.1 200 OK\r\nA\r\nB : c\r\nD: \x00\r\nE: f\rConnection: keep-alive\r\nG: h\r\n\r\n", ok + "G: h\r\n\r\n"},
		{"interim answers", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: a\r\nConnection: x\r\n\r\nHTTP/1.1 200 OK\r\n\r\nbody",
			"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: a\r\n\r\n" + ok + "\r\nbody"},

		{"nothing", "", bad},
		{"incomplete", "HTTP/1.1 200 OK\r\nA: b\r\n", bad},
		{"only an interim answer", "HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 100 Continue\r\n\r\n" + bad},
		{"no HTTP", "SSH-2.0-OpenSSH\r\n\r\n", bad},
		{"HTTP/2", "HTTP/2 200 OK\r\n\r\n", bad},
		{"another protocol", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", bad},
		{"asks for credentials for the proxy", "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n", bad},
		{"CR in the first line", "HTTP/1.1 200 OK\rA: b\r\n\r\n", bad},
		{"endless head", "HTTP/1.1 200 OK\r\nA: " + strings.Repeat("a", maxHTTPHead) + "\r\n\r\n", bad},
	} {
		t.Run(tt.what, func(t *testing.T) {
			got, atApp := visit(t, request, atSite, tt.answer, tt.atApp, true)
			if got != atSite {
				t.Errorf("the site received %q", got)
			}
			if atApp != tt.atApp {
				t.Errorf("the application received\n%q, want\n%q", atApp, tt.atApp)
			}
		})
	}
}

func TestHTTPCredentialsIsolateStreams(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	proxy := startProxy(t, n, circpool.PoolConfig{Size: 1})
	exitFor := func(request, host string) int {
		t.Helper()
		before := len(n.exits(host + ":80"))
		_, answer := send(t, proxy, request, 1)
		exits := n.exits(host + ":80")
		if len(exits) == before {
			t.Fatalf("no exit was asked for %s, answer %q", host, answer)
		}
		return exits[len(exits)-1]
	}
	connect := func(host, fields string) int {
		t.Helper()
		return exitFor("CONNECT "+host+":80 HTTP/1.1\r\n"+fields+"\r\n", host)
	}
	ordinary := func(host, fields string) int {
		t.Helper()
		return exitFor("POST http://"+host+"/ HTTP/1.1\r\nContent-Length: 4\r\n"+fields+"\r\nGET\n", host)
	}

	seen := make(map[int]string)
	for _, fields := range []string{
		"",
		"Proxy-Authorization: a\r\n",
		"Proxy-Authorization: b\r\n",
		"Proxy-Authorization:\r\n",
		"Tor-Stream-Isolation: a\r\n",
		"X-Tor-Stream-Isolation: a\r\n",
		"Proxy-Authorization: a\r\nTor-Stream-Isolation: a\r\n",
		"Proxy-Authorization: a\r\nX-Tor-Stream-Isolation: a\r\n",
	} {
		exit := connect("a.example", fields)
		if other, ok := seen[exit]; ok {
			t.Errorf("%q and %q share a circuit", fields, other)
		}
		seen[exit] = fields
		if again := connect("a.example", strings.ToLower(fields)); again != exit {
			t.Errorf("%q has exits %d and %d", fields, exit, again)
		}
		if strings.Contains(fields, "Tor-") {
			continue
		}
		if elsewhere := ordinary("a.example", fields); elsewhere != exit {
			t.Errorf("%q has exit %d for CONNECT and %d for ordinary requests", fields, exit, elsewhere)
		}
	}
}

// TestHTTPClient uses the proxy with the client of the standard library, whose connections
// serve several requests if they can, and real web servers.
func TestHTTPClient(t *testing.T) {
	hello := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		w.Header().Set("X-Request", fmt.Sprint(r.Method, " ", r.Host, r.URL, " ", n))
		for name := range r.Header {
			if strings.HasPrefix(name, "Proxy") {
				t.Errorf("the site received %s", name)
			}
		}
		_, _ = w.Write(bytes.Repeat([]byte("body "), 100_000))
	})
	plain, secure := httptest.NewServer(hello), httptest.NewTLSServer(hello)
	defer plain.Close()
	defer secure.Close()

	proxy := startServer(t, newFakeNetwork(acceptAll), circpool.PoolConfig{Size: 1}, &Server{
		OnionHandler: func(_ string, port uint16) (io.ReadWriteCloser, error) {
			return net.Dial("tcp", map[uint16]string{80: plain.Listener.Addr().String(), 443: secure.Listener.Addr().String()}[port])
		},
	})
	transport := secure.Client().Transport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", User: url.UserPassword("alice", "secret"), Host: proxy})
	transport.TLSClientConfig.InsecureSkipVerify = true
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}

	for _, address := range []string{
		"http://a.onion/1", "http://b.onion/2", "https://a.onion/3", "https://b.onion/4", "http://a.onion/5", "https://a.onion/6",
	} {
		for _, body := range []string{"", strings.Repeat("upload ", 100_000)} {
			method := map[bool]string{true: http.MethodGet, false: http.MethodPut}[body == ""]
			req, err := http.NewRequest(method, address, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", method, address, err)
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			_, hostAndPath, _ := strings.Cut(address, "://")
			want := fmt.Sprint(method, " ", hostAndPath, " ", len(body))
			if request := resp.Header.Get("X-Request"); err != nil || request != want || len(got) != 500_000 {
				t.Errorf("%s: %s, the site received %q, %d bytes, %v", want, resp.Status, request, len(got), err)
			}
		}
	}
}

// An application that sends the body of its request without waiting still has to see why it
// was refused.
func TestHTTPErrorReachesUpload(t *testing.T) {
	proxy := startProxy(t, newFakeNetwork(acceptAll), circpool.PoolConfig{Size: 1})
	body := strings.Repeat("upload ", 1_000_000)
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxy})}
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
	resp, err := client.Post("http://192.168.0.1/", "text/plain", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if answer, err := io.ReadAll(resp.Body); err != nil || string(answer) != "Error from the proxy: 502 Bad Gateway (private address)\n" {
		t.Errorf("answer %q, %v", answer, err)
	}
}
