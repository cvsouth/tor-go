package socks

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// The user has to see why the server refuses what an application asks for, since the
// application often cannot tell. The log must not show what that was, nor fill up.
func TestRefusalsAreLogged(t *testing.T) {
	hello := "\x05\x01\x00"
	request := func(cmd byte, address string) string {
		return hello + string([]byte{5, cmd, 0}) + address + "\x00\x50"
	}
	for _, tt := range []struct {
		name, request string
		want          refusal // empty if there is nothing that the user could change
	}{
		{"request to a web server", "GET /secret HTTP/1.1\r\nHost: 127.0.0.1:9050\r\n\r\n", errWebServer},
		{"HTTP without a head", "GET http://secret.example/ HTTP/1.1\r\n", ""},
		{"HTTP with a bad header", "GET http://secret.example/ HTTP/1.1\r\nsecret\r\n\r\n", errBadHTTP},
		{"HTTP with a long header", "GET http://secret.example/ HTTP/1.1\r\nA: " + strings.Repeat("secret", maxHTTPHead/6) + "\r\n\r\n", errLongHTTP},
		{"HTTP with a chunked body", "PUT http://secret.example/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", errNoLength},
		{"HTTPS without CONNECT", "GET https://secret.example/ HTTP/1.1\r\n\r\n", errScheme},
		{"HTTP with a header for Tor", "GET http://secret.example/ HTTP/1.1\r\nTor-Stream-Isolation: secret\r\n\r\n", errTorField},
		{"HTTP to a private address", "GET http://192.168.0.1/ HTTP/1.1\r\n\r\n", errInternalHost},
		{"CONNECT to a private address", "CONNECT 192.168.0.1:80 HTTP/1.1\r\n\r\n", errInternalHost},
		{"CONNECT to a bad name", "CONNECT secret/example:443 HTTP/1.1\r\n\r\n", errBadHost},
		{"CONNECT without a port", "CONNECT secret.example HTTP/1.1\r\n\r\n", errNoPort},
		{"CONNECT with RPC", "CONNECT secret.example:443 HTTP/1.1\r\nTor-RPC-Target: secret\r\n\r\n", errRPC},
		{"SOCKS4 to a private address", "\x04\x01\x00\x50\xc0\xa8\x00\x01secret\x00", errInternalHost},
		{"SOCKS4a with a bad name", "\x04\x01\x00\x50\x00\x00\x00\x01\x00secret example\x00", errBadHost},
		{"SOCKS4, incoming connection", "\x04\x02\x00\x50\xc0\x00\x02\x01secret\x00", errCommand},
		{"SOCKS4 that ends early", "\x04\x01\x00\x50\xc0\x00\x02\x01secret", ""},
		{"port 0", request(cmdConnect, name("secret.example"))[:len(request(cmdConnect, name("secret.example")))-1] + "\x00", errNoPort},
		{"TLS", "\x16\x03\x01secret", errProtocol},
		{"GSSAPI only", "\x05\x01\x01", errNoMethod},
		{"later version in the request", hello + "\x06\x01\x00\x01", errProtocol},
		{"unknown type of address", hello + "\x05\x01\x00\x02secret", errProtocol},
		{"UDP", request(0x03, name("secret.example")), errCommand},
		{"private address", request(cmdConnect, "\x01\xc0\xa8\x00\x01"), errInternalHost},
		{"local name", request(cmdConnect, name("secret.localhost")), errInternalHost},
		{"bad name", request(cmdConnect, name("secret example")), errBadHost},
		{"no name", request(cmdConnect, name("")), errBadHost},
		{"lookup of a local name", request(cmdResolve, name("secret.local")), errInternalHost},
		{"lookup of a .onion name", request(cmdResolve, name("secret.onion")), errOnionLookup},
		{"lookup of a .onion name with a search domain", request(cmdResolve, name("secret"+strings.Repeat("a", 50)+".onion.example")), errOnionInside},
		{"CONNECT to a .onion name with a search domain", "CONNECT secret" + strings.Repeat("a", 50) + ".onion.example:443 HTTP/1.1\r\n\r\n", errOnionInside},
		{"connection without a request", "", ""},
		{"request that ends early", hello + "\x05\x01\x00\x01\xc0", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log bytes.Buffer
			s := &Server{Logger: slog.New(slog.NewTextHandler(&log, nil))}
			for range 3 {
				s.handleConn(fuzzConn{in: strings.NewReader(tt.request)})
			}
			got := log.String()
			if tt.want == "" {
				if got != "" {
					t.Errorf("logged:\n%s", got)
				}
				return
			}
			if strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=WARN") || !strings.Contains(got, string(tt.want)) {
				t.Errorf("logged:\n%s\nwant one warning: %s", got, tt.want)
			}
			if strings.Contains(got, "secret") || strings.Contains(got, "192.168") {
				t.Errorf("the log shows what was asked for:\n%s", got)
			}
		})
	}
}
