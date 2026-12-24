package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestListenDNS(t *testing.T) {
	if conn, err := listenDNS(""); conn != nil || err != nil {
		t.Errorf("without an address: %v, %v", conn, err)
	}
	noLookups(t)
	for _, addr := range []string{"127.0.0.1:0", "localhost:0"} {
		conn, err := listenDNS(addr)
		if err != nil {
			t.Errorf("%s: %v", addr, err)
			continue
		}
		_ = conn.Close()
	}
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0", "192.0.2.1:0", "127.0.0.1", "127.0.0.1:port", "computer:0", "a.localhost:0"} {
		if conn, err := listenDNS(addr); err == nil {
			_ = conn.Close()
			t.Errorf("listens at %s", addr)
		}
	}
}

func TestProxyAnswersDNS(t *testing.T) {
	ln, err := listenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := listenDNS("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	ended := make(chan error, 1)
	go func() {
		ended <- runSOCKSProxy(ln, conn, nil, nil, &circuitBuilder{logger: logger}, newAppRequests(), &onionKeys{}, false, logger)
	}()

	r := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("udp", conn.LocalAddr().String())
	}}
	// It has an answer to this one before the client has started.
	_, err = r.LookupHost(t.Context(), "printer.local.")
	var failure *net.DNSError
	if !errors.As(err, &failure) || !failure.IsNotFound {
		t.Errorf("got %v, want an answer that there is no such name", err)
	}
	_ = conn.Close()
	_ = ln.Close()
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

func TestClientFailsIfTheDNSPortIsTaken(t *testing.T) {
	const child = "TOR_CLIENT_TEST_DNS_ADDR"
	if addr := os.Getenv(child); addr != "" {
		os.Args = []string{"tor-client", "-socks-addr", "127.0.0.1:0", "-dns-addr", addr}
		main()
		return
	}
	conn, err := listenDNS("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, addr := range []string{conn.LocalAddr().String(), "0.0.0.0:0"} {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestClientFailsIfTheDNSPortIsTaken$")
		cmd.Env = append(os.Environ(), child+"="+addr, "HOME="+t.TempDir())
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			t.Errorf("client ended with %v, want exit status 1", err)
		}
		if got := string(out); !strings.Contains(got, "cannot answer DNS questions") || !strings.Contains(got, addr) {
			t.Errorf("client printed %q", got)
		}
	}
}
