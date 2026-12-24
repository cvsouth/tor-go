package main

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// noLookups makes the test fail if a name is looked up with the DNS server of the system.
func noLookups(t *testing.T) {
	saved := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = saved })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("a DNS server is asked")
		return nil, errors.New("refused")
	}}
}

func TestListenLoopback(t *testing.T) {
	noLookups(t)
	for _, addr := range []string{"127.0.0.1:0", "localhost:0"} {
		ln, err := listenLoopback(addr)
		if err != nil {
			t.Errorf("%s: %v", addr, err)
			continue
		}
		_ = ln.Close()
	}
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0", "192.0.2.1:0", "127.0.0.1", "127.0.0.1:port", "computer:0", "a.localhost:0"} {
		if ln, err := listenLoopback(addr); err == nil {
			_ = ln.Close()
			t.Errorf("listens at %s", addr)
		}
	}
}

// The user has to see where the proxy listens, although relay addresses are hidden.
func TestProxyAddressIsShown(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		ln, err := listenLoopback(addr)
		if err != nil {
			if addr == "[::1]:0" {
				t.Skipf("no IPv6: %v", err)
			}
			t.Fatal(err)
		}
		out, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
		if err != nil {
			t.Fatal(err)
		}
		saved := os.Stdout
		os.Stdout = out
		logger, _ := setupLogging("")
		_ = ln.Close() // So the proxy ends at once
		err = runSOCKSProxy(ln, nil, nil, nil, &circuitBuilder{logger: logger}, newAppRequests(), &onionKeys{}, false, logger)
		sayReady(ln.Addr())
		os.Stdout = saved
		_ = out.Close()
		if err != nil {
			t.Errorf("runSOCKSProxy: %v", err)
		}

		text, err := os.ReadFile(out.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{"Starting SOCKS5 proxy on ", "listening", "Ready. "} {
			_, rest, _ := strings.Cut(string(text), line)
			if rest, _, _ = strings.Cut(rest, "\n"); !strings.Contains(rest, ln.Addr().String()) {
				t.Errorf("%s: no address after %q in the output:\n%s", ln.Addr(), line, text)
			}
		}
	}
}

// The test binary runs the client itself if this is set.
const runClientEnv = "TOR_CLIENT_TEST_SOCKS_ADDR"

func TestClientFailsIfThePortIsTaken(t *testing.T) {
	if addr := os.Getenv(runClientEnv); addr != "" {
		os.Args = []string{"tor-client", "-socks-addr", addr}
		main()
		return
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestClientFailsIfThePortIsTaken$")
	cmd.Env = append(os.Environ(), runClientEnv+"="+ln.Addr().String(), "HOME="+t.TempDir())
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("client ended with %v, want exit status 1", err)
	}
	if got := string(out); strings.Contains(got, "Ready") || !strings.Contains(got, ln.Addr().String()) {
		t.Errorf("client printed %q", got)
	}
}
