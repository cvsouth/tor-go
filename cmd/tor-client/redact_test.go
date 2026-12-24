package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
)

// captureLogs runs f with the client's logger and returns the normal output and the
// debug log.
func captureLogs(t *testing.T, f func(*slog.Logger)) (normal, debug string) {
	t.Helper()
	dir := t.TempDir()
	stdout, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdout.Close() }()
	saved := os.Stdout
	os.Stdout = stdout
	logger, debugLog := setupLogging(filepath.Join(dir, "debug"))
	os.Stdout = saved
	f(logger)
	_ = debugLog.Close()

	read := func(name string) string {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	return read(stdout.Name()), read(debugLog.Name())
}

// TestNormalOutputNamesNoRelay builds circuits, some of which fail, and checks that
// the normal output does not say through which relays.
func TestNormalOutputNamesNoRelay(t *testing.T) {
	works, down := newLoopbackRelay(t), newLoopbackRelay(t)
	_ = down.ln.Close()
	intro := &descriptor.RelayInfo{Address: "10.3.0.1", ORPort: 9001, NtorOnionKey: [32]byte(works.ntorPub)}

	normal, debug := captureLogs(t, func(logger *slog.Logger) {
		cb := works.circuitBuilder()
		cb.logger = logger
		for _, target := range []*descriptor.RelayInfo{nil, intro} {
			built, err := cb.BuildCircuit(target)
			if err != nil {
				t.Fatal(err)
			}
			_ = built.LinkCloser.Close()
		}
	})
	if normal != "" {
		t.Errorf("circuits that work appear in the normal output:\n%s", normal)
	}
	for _, address := range []string{works.ln.Addr().String(), "10.1.0.1", "10.2.0.1", "10.3.0.1"} {
		if !strings.Contains(debug, address) {
			t.Errorf("the debug log does not name the relay at %s", address)
		}
	}
	if own := "7f000001"; strings.Contains(debug, own) { // from the relay's NETINFO cell
		t.Errorf("the debug log has the address of this computer:\n%s", debug)
	}

	// Like 127.0.0.1, this leads to the relay on this computer, but it is not a loopback
	// address, which hideRelays would take for the one of the proxy.
	downAddr := fmt.Sprintf("0.0.0.0:%d", down.ln.Addr().(*net.TCPAddr).Port)
	normal, debug = captureLogs(t, func(logger *slog.Logger) {
		cb := down.circuitBuilder()
		cb.consensus.Relays[0].Address = "0.0.0.0"
		cb.logger = logger
		_, err := cb.BuildCircuit(intro)
		if err == nil {
			t.Fatal("built a circuit through a relay that is down")
		}
		logger.Error("onion connect failed", "error", err)
	})
	if !strings.Contains(normal, "refused") {
		t.Errorf("the normal output does not say why building circuits failed:\n%s", normal)
	}
	if strings.Contains(normal, "0.0.0.0") || !strings.Contains(debug, downAddr) {
		t.Errorf("want the guard's address only in the debug log. Normal output:\n%s\nDebug log:\n%s", normal, debug)
	}
}

// TestFailedAttemptsDoNotFillLog verifies that the reason why circuits cannot be built is
// in the normal output at once and then once a minute, whichever guard was tried, and
// that the debug log has every attempt.
func TestFailedAttemptsDoNotFillLog(t *testing.T) {
	const message = "circuit build attempt failed"
	normal, debug := captureLogs(t, func(logger *slog.Logger) {
		synctest.Test(t, func(t *testing.T) {
			cb := &circuitBuilder{logger: logger, consensus: latestConsensus()}
			cb.consensus.Relays = []directory.Relay{pathRelay(1, "10.1.0.1", directory.RelayFlags{Exit: true}), pathRelay(2, "10.2.0.1", directory.RelayFlags{})}
			cb.links.Dial = func(addr string) (net.Conn, error) { return nil, fmt.Errorf("no way to %s", addr) }
			for i := range 20 {
				guard := pathRelay(byte(10+i), fmt.Sprintf("192.0.2.%d", i), directory.RelayFlags{Guard: true})
				cb.consensus.Relays = append(cb.consensus.Relays, guard)
			}
			for start := time.Now(); time.Since(start) < 10*time.Minute; time.Sleep(time.Second) {
				if _, err := cb.BuildCircuit(nil); err == nil {
					t.Fatal("built a circuit")
				}
			}
		})
	})
	if n := strings.Count(normal, message); n < 9 || n > 10 {
		t.Errorf("%d warnings in 10 minutes, want one a minute:\n%s", n, normal)
	}
	if first, _, _ := strings.Cut(normal, "\n"); !strings.Contains(first, message) || !strings.Contains(first, "no way to [relay]") {
		t.Errorf("the first line does not say what went wrong: %s", first)
	}
	if n := strings.Count(debug, message); n < 50 {
		t.Errorf("the debug log has %d failed attempts, want all", n)
	}
}

func TestHideRelays(t *testing.T) {
	identity := bytes.Repeat([]byte{0xAB}, 20)
	for text, want := range map[string]string{
		"dial tcp 192.0.2.1:443: connect: connection refused":     "dial tcp [relay]: connect: connection refused",
		"read tcp 198.51.100.7:50000->192.0.2.1:443: i/o timeout": "read tcp [relay]: i/o timeout",
		"dial tcp [2001:db8::1]:443: i/o timeout":                 "dial tcp [[relay]]:443: i/o timeout",
		"relay IP not IPv4: 2001:db8:0:1::2":                      "relay IP not IPv4: [relay]",
		"bad address 2001:db8::1: refused":                        "bad address [relay] refused",
		"expected " + hex.EncodeToString(identity):                "expected [relay]",
		fmt.Sprintf("guard %X failed", identity):                  "guard [relay] failed",

		"SOCKS5 proxy on 127.0.0.1:9050":            "SOCKS5 proxy on 127.0.0.1:9050",
		"SOCKS5 proxy on 127.0.0.2:19050":           "SOCKS5 proxy on 127.0.0.2:19050",
		"SOCKS5 proxy on [::1]:19050":               "SOCKS5 proxy on [::1]:19050",
		"bad address ::1: refused":                  "bad address ::1: refused",
		"no route to 127.0.0.1":                     "no route to 127.0.0.1",
		"closing circuit 0x80abcdef after 1m30.5s":  "closing circuit 0x80abcdef after 1m30.5s",
		"valid until 2026-01-02T15:04:05Z":          "valid until 2026-01-02T15:04:05Z",
		"the clock says 2026-01-02 15:04:05: wrong": "the clock says 2026-01-02 15:04:05: wrong",
	} {
		if got := hideRelays(text); got != want {
			t.Errorf("hideRelays(%q) = %q, want %q", text, got, want)
		}
	}
}

// Whatever way a message carries an address, it stays out of the output.
func TestLoggingHidesAddresses(t *testing.T) {
	failure := fmt.Errorf("handshake: %w", &net.OpError{
		Op: "read", Net: "tcp", Err: errors.New("reset"),
		Source: &net.TCPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 50000},
		Addr:   &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443},
	})
	normal, debug := captureLogs(t, func(logger *slog.Logger) {
		logger.Warn("lost 192.0.2.1", "error", failure, "circID", "0x80abcdef")
		logger.With("addr", "192.0.2.1:443").WithGroup("g").Warn("again", "addr", net.IPv4(192, 0, 2, 1), "n", 7)
	})
	for _, want := range []string{"lost [relay]", "reset", "0x80abcdef", "g.n=7"} {
		if !strings.Contains(normal, want) {
			t.Errorf("no %q in the normal output:\n%s", want, normal)
		}
	}
	if strings.Contains(normal, "192.0.2.1") || strings.Contains(normal+debug, "198.51.100.7") {
		t.Errorf("addresses were written. Normal output:\n%s\nDebug log:\n%s", normal, debug)
	}
	if !strings.Contains(debug, "read tcp 192.0.2.1:443: reset") {
		t.Errorf("the debug log does not name the relay:\n%s", debug)
	}
}

func TestCacheDirMissing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(name, file) // Nothing can be created in it
	}
	var dir string
	normal, _ := captureLogs(t, func(logger *slog.Logger) { dir = cacheDir(logger) })
	if dir != "" || !strings.Contains(normal, "level=WARN") || !strings.Contains(normal, "every start uses new ones") {
		t.Errorf("cacheDir = %q, output %q", dir, normal)
	}

	home := t.TempDir()
	for _, name := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(name, home)
	}
	normal, _ = captureLogs(t, func(logger *slog.Logger) { dir = cacheDir(logger) })
	if info, err := os.Stat(dir); err != nil || !info.IsDir() || !strings.HasPrefix(dir, home) || normal != "" {
		t.Errorf("cacheDir = %q (%v), output %q", dir, err, normal)
	}
}
