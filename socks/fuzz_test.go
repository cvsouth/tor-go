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

	"github.com/cvsouth/tor-go/circuit"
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

func (c fuzzConn) Write(p []byte) (int, error)       { return len(p), nil }
func (c fuzzConn) SetDeadline(_ time.Time) error     { return nil }
func (c fuzzConn) SetReadDeadline(_ time.Time) error { return nil }
func (c fuzzConn) Close() error                      { return nil }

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
