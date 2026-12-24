package socks

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/cvsouth/tor-go/circuit"
)

func TestCheckHost(t *testing.T) {
	onionAddr := strings.Repeat("abcdefg234567z", 4)
	for _, tt := range []struct {
		host string
		want string
		err  error
	}{
		{"example.com", "example.com", nil},
		{"EXAMPLE.com.", "example.com.", nil},
		{"my_host-1.3com.example", "my_host-1.3com.example", nil},
		{"1.2.3.4.example", "1.2.3.4.example", nil},
		{"xn--bcher-kva.example", "xn--bcher-kva.example", nil},
		{"intranet", "intranet", nil},
		{"local.example", "local.example", nil},
		{"notlocal", "notlocal", nil},
		{"name.onion", "name.onion", nil},
		{"www.Name.Onion.", "www.name.onion.", nil},
		{"www." + onionAddr + ".onion.", "www." + onionAddr + ".onion.", nil},
		{"name.onion.example", "name.onion.example", nil}, // not an onion service
		{onionAddr + "a.onion.example", onionAddr + "a.onion.example", nil},
		{"a-" + onionAddr[2:] + ".onion.example", "a-" + onionAddr[2:] + ".onion.example", nil},

		// The terminator of a C string
		{"example.com\x00", "example.com", nil},
		{"name.onion\x00", "name.onion", nil},
		{"127.0.0.1\x00", "", errInternalHost},

		{"\x00", "", errBadHost},
		{"name.onion\x00\x00", "", errBadHost},
		{"name.onion\x00.com", "", errBadHost},
		{"\x00name.onion", "", errBadHost},
		{"name.onion ", "", errBadHost},
		{"name.onion\n", "", errBadHost},
		{"name.onion\t.com", "", errBadHost},
		{"name.onion/.com", "", errBadHost},
		{"name.onion:80", "", errBadHost},
		{"example.com:22", "", errBadHost},
		{"name.on\u0130on", "", errBadHost}, // lower case is an ASCII i
		{"name\u3002onion", "", errBadHost}, // ideographic full stop
		{"b\u00fccher.example", "", errBadHost},
		{"user@example.com", "", errBadHost},
		{"[example.com]", "", errBadHost},
		{".", "", errBadHost},
		{".onion", "", errBadHost},
		{"a..example", "", errBadHost},
		{"-a.example", "", errBadHost},
		{"_a.example", "", errBadHost},

		{"192.0.2.1", "192.0.2.1", nil},
		{"[192.0.2.1]", "192.0.2.1", nil},
		{"2001:db8::1", "[2001:db8::1]", nil},
		{"[2001:DB8:0::1]", "[2001:db8::1]", nil},
		{"::ffff:192.0.2.1", "192.0.2.1", nil},
		{"100.63.255.255", "100.63.255.255", nil},
		{"100.128.0.0", "100.128.0.0", nil},
		{"172.32.0.0", "172.32.0.0", nil},

		{"2001:db8::1%name.onion", "", errBadHost},
		{"[2001:db8::1", "", errBadHost},
		{"[]", "", errBadHost},
		{"0x7f.1", "", errBadHost},
		{"0x7f000001", "", errBadHost},
		{"127.1", "", errBadHost},
		{"2130706433", "", errBadHost},
		{"127.0.0.1.", "", errBadHost},
		{"127.0.0.01", "", errBadHost},

		{"0.0.0.0", "", errInternalHost},
		{"10.1.2.3", "", errInternalHost},
		{"100.64.0.1", "", errInternalHost},
		{"127.0.0.1", "", errInternalHost},
		{"169.254.169.254", "", errInternalHost},
		{"172.31.255.255", "", errInternalHost},
		{"192.168.0.1", "", errInternalHost},
		{"::", "", errInternalHost},
		{"[::1]", "", errInternalHost},
		{"::ffff:127.0.0.1", "", errInternalHost},
		{"fd00::1", "", errInternalHost},
		{"fe80::1", "", errInternalHost},
		{"fec0::1", "", errInternalHost},
		{onionAddr + ".onion.fritz.box", "", errOnionInside},
		{"www." + strings.ToUpper(onionAddr) + ".Onion.example.", "", errOnionInside},
		{"LocalHost", "", errInternalHost},
		{"a.localhost.", "", errInternalHost},
		{"printer.local", "", errInternalHost},
	} {
		got, err := checkHost(tt.host)
		if got != tt.want || !errors.Is(err, tt.err) {
			t.Errorf("checkHost(%q) = %q, %v; want %q, %v", tt.host, got, err, tt.want, tt.err)
		}
		if err != nil && tt.host != "." && strings.Contains(err.Error(), tt.host) {
			t.Errorf("checkHost(%q): the error contains the host: %v", tt.host, err)
		}
	}
}

func TestBadHostsAreRefused(t *testing.T) {
	domain := func(host string) []byte { return append([]byte{0x03, byte(len(host))}, host...) }
	for name, address := range map[string][]byte{
		"onion name before a NUL": domain("secret.onion\x00.com"),
		"onion name and a space":  domain("secret.onion "),
		"port in the name":        domain("secret.example:22"),
		"internal name":           domain("secret.local"),
		"onion name and a suffix": domain("secret" + strings.Repeat("a", 50) + ".onion.example"),
		"internal address":        {0x01, 192, 168, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var log bytes.Buffer
			s := &Server{
				Logger: slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})),
				GetCirc: func(target string) (*circuit.Circuit, error) {
					t.Errorf("asked for an exit circuit for %q", target)
					return nil, fmt.Errorf("no circuit")
				},
				OnionHandler: func(addr string, _ uint16) (io.ReadWriteCloser, error) {
					t.Errorf("asked for onion service %q", addr)
					return nil, fmt.Errorf("no service")
				},
			}

			client, server := net.Pipe()
			done := make(chan struct{})
			go func() {
				s.handleConn(server)
				close(done)
			}()
			_, _ = client.Write([]byte{0x05, 0x01, 0x00})
			_, _ = io.ReadFull(client, make([]byte, 2))
			_, _ = client.Write(append(append([]byte{0x05, 0x01, 0x00}, address...), 0x00, 0x50))
			reply := make([]byte, 10)
			if _, err := io.ReadFull(client, reply); err != nil || reply[1] != 0x01 {
				t.Errorf("got reply %x, %v; want a general failure", reply, err)
			}
			_ = client.Close()
			<-done

			if strings.Contains(log.String(), "secret") || strings.Contains(log.String(), "192.168") {
				t.Errorf("the host was logged: %s", log.String())
			}
		})
	}
}
