package onion

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
)

func TestTimePeriodFromConsensusDeterministic(t *testing.T) {
	c := &directory.Consensus{}
	// ValidAfter is zero time, should still return a value without panic.
	tp := TimePeriodFromConsensus(c)
	// The result depends on the zero time but should be deterministic.
	tp2 := TimePeriodFromConsensus(c)
	if tp != tp2 {
		t.Fatalf("TimePeriodFromConsensus not deterministic: %d vs %d", tp, tp2)
	}
}

// errCircuitBuilder is a CircuitBuilder that always returns an error.
type errCircuitBuilder struct {
	err error
}

func (e *errCircuitBuilder) BuildCircuit(_ *descriptor.RelayInfo) (*BuiltCircuit, error) {
	return nil, e.err
}

func TestFetchFromHSDirNilBuilder(t *testing.T) {
	relay := &directory.Relay{Address: "127.0.0.1", ORPort: 9001}
	var blindedKey [32]byte
	_, err := fetchFromHSDir(relay, blindedKey, nil)
	if err == nil {
		t.Fatal("expected error with nil builder")
	}
}

func TestFetchFromHSDirBuildError(t *testing.T) {
	relay := &directory.Relay{Address: "127.0.0.1", ORPort: 9001}
	var blindedKey [32]byte
	cb := &errCircuitBuilder{err: fmt.Errorf("build failed")}
	_, err := fetchFromHSDir(relay, blindedKey, cb)
	if err == nil {
		t.Fatal("expected error when build fails")
	}
}

func TestFetchDescriptorFromHSDirsAllFail(t *testing.T) {
	relays := []*directory.Relay{
		{Address: "1.2.3.4", ORPort: 9001},
		{Address: "5.6.7.8", ORPort: 9002},
	}
	var blindedKey [32]byte
	cb := &errCircuitBuilder{err: fmt.Errorf("cannot connect")}
	_, err := fetchDescriptorFromHSDirs(relays, blindedKey, [32]byte{}, cb)
	if err == nil {
		t.Fatal("expected error when all HSDirs fail")
	}
}

func TestFetchDescriptorFromHSDirsNilBuilder(t *testing.T) {
	relays := []*directory.Relay{
		{Address: "1.2.3.4", ORPort: 9001},
	}
	var blindedKey [32]byte
	_, err := fetchDescriptorFromHSDirs(relays, blindedKey, [32]byte{}, nil)
	if err == nil {
		t.Fatal("expected error with nil builder")
	}
}

func TestFetchDescriptorFromHSDirsEmptyList(t *testing.T) {
	var relays []*directory.Relay
	var blindedKey [32]byte
	cb := &errCircuitBuilder{err: fmt.Errorf("should not be called")}
	_, err := fetchDescriptorFromHSDirs(relays, blindedKey, [32]byte{}, cb)
	if err == nil {
		t.Fatal("expected error with empty relay list")
	}
}

func TestResolveOnionServiceBadAddress(t *testing.T) {
	consensus := &directory.Consensus{}
	cb := &errCircuitBuilder{err: fmt.Errorf("unused")}
	_, err := ResolveOnionService("not-a-valid-onion", consensus, cb)
	if err == nil {
		t.Fatal("expected error for invalid onion address")
	}
}

func TestConnectOnionServiceBadAddress(t *testing.T) {
	consensus := &directory.Consensus{}
	cb := &errCircuitBuilder{err: fmt.Errorf("unused")}
	_, err := ConnectOnionService("not-a-valid-onion", 80, consensus, cb, nil)
	if err == nil {
		t.Fatal("expected error for invalid onion address")
	}
}

// TestFetchFromHSDirAlwaysUsesCircuitBuilder verifies that fetchFromHSDir
// always goes through the CircuitBuilder path (no DirPort/HTTP fallback).
func TestFetchFromHSDirAlwaysUsesCircuitBuilder(t *testing.T) {
	// Even a relay with a DirPort set should still require a CircuitBuilder.
	relay := &directory.Relay{
		Address: "192.0.2.1",
		ORPort:  9001,
		DirPort: 9030, // DirPort present but should be ignored
	}
	var blindedKey [32]byte

	// With nil builder, must error (no HTTP fallback to DirPort).
	_, err := fetchFromHSDir(relay, blindedKey, nil)
	if err == nil {
		t.Fatal("expected error with nil builder even when DirPort is set")
	}
	if got := err.Error(); got != fmt.Sprintf("no circuit builder available to fetch from HSDir %s", relay.Address) {
		t.Fatalf("unexpected error message: %s", got)
	}
}

// TestFetchFromHSDirErrorMessageContainsAddress verifies the error includes
// the HSDir address for debugging.
func TestFetchFromHSDirErrorMessageContainsAddress(t *testing.T) {
	relay := &directory.Relay{Address: "198.51.100.42", ORPort: 443}
	var blindedKey [32]byte
	_, err := fetchFromHSDir(relay, blindedKey, nil)
	if err == nil {
		t.Fatal("expected error")
	}
	if got := err.Error(); !strings.Contains(got, "198.51.100.42") {
		t.Fatalf("error should contain HSDir address, got: %s", got)
	}
}

// TestFetchDescriptorFromHSDirsTriesAllRelays verifies that all HSDirs
// are tried when earlier ones fail.
func TestFetchDescriptorFromHSDirsTriesAllRelays(t *testing.T) {
	relays := []*directory.Relay{
		{Address: "10.0.0.1", ORPort: 9001},
		{Address: "10.0.0.2", ORPort: 9002},
		{Address: "10.0.0.3", ORPort: 9003},
	}
	var blindedKey [32]byte
	callCount := 0
	cb := &countingCircuitBuilder{
		err:       fmt.Errorf("always fail"),
		callCount: &callCount,
	}
	_, err := fetchDescriptorFromHSDirs(relays, blindedKey, [32]byte{}, cb)
	if err == nil {
		t.Fatal("expected error")
	}
	if callCount != 3 {
		t.Fatalf("expected 3 attempts (one per HSDir), got %d", callCount)
	}
}

// TestResolveOnionServiceNoHTTPClientParam verifies that ResolveOnionService
// does not accept an httpClient parameter — the variadic builder param is
// the only optional argument.
func TestResolveOnionServiceNoHTTPClientParam(t *testing.T) {
	// This is a compile-time verification: ResolveOnionService accepts
	// (string, *directory.Consensus, ...CircuitBuilder) and nothing else.
	// If someone adds an httpClient parameter, this test will fail to compile.
	var fn func(string, *directory.Consensus, ...CircuitBuilder) (*ConnectResult, error) = ResolveOnionService //nolint:staticcheck // explicit type is intentional — compile-time signature check
	_ = fn
}

// TestConnectOnionServiceNoHTTPClientParam verifies that ConnectOnionService
// does not accept an httpClient parameter — it takes *slog.Logger as the last
// parameter, not an HTTP client.
func TestConnectOnionServiceNoHTTPClientParam(t *testing.T) {
	// Compile-time check: ConnectOnionService has the signature
	// (string, uint16, *directory.Consensus, CircuitBuilder, *slog.Logger) (io.ReadWriteCloser, error).
	// If someone adds an httpClient parameter, this assignment will fail to compile.
	var fn func(string, uint16, *directory.Consensus, CircuitBuilder, *slog.Logger) (io.ReadWriteCloser, error) = ConnectOnionService //nolint:staticcheck // explicit type is intentional — compile-time signature check
	_ = fn
}

// TestIsOnionAddressVariants tests IsOnionAddress with various inputs.
func TestIsOnionAddressVariants(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"facebookcorewwwi.onion", true},
		{"facebookcorewwwi.onion:80", true},
		{"FACEBOOKCOREWWWI.ONION", true},
		{"example.com", false},
		{"example.com:443", false},
		{"", false},
		{".onion", true},
		{"test.onion:8080", true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := IsOnionAddress(tt.input)
			if got != tt.want {
				t.Fatalf("IsOnionAddress(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

// TestCurrentTimePeriodPositive verifies CurrentTimePeriod returns a positive value.
func TestCurrentTimePeriodPositive(t *testing.T) {
	tp := CurrentTimePeriod()
	if tp <= 0 {
		t.Fatalf("CurrentTimePeriod() = %d, expected positive", tp)
	}
}

// countingCircuitBuilder tracks how many times BuildCircuit is called.
type countingCircuitBuilder struct {
	err       error
	callCount *int
}

func (c *countingCircuitBuilder) BuildCircuit(_ *descriptor.RelayInfo) (*BuiltCircuit, error) {
	*c.callCount++
	return nil, c.err
}

// simulate returns a service with one introduction point at 10.2.0.1, the
// network it is on, and that network's consensus.
func simulate(t *testing.T) (*simService, *simNet, *directory.Consensus) {
	t.Helper()
	consensus := simConsensus(12)
	svc := newSimService(t, TimePeriodFromConsensus(consensus), "10.2.0.1")
	return svc, &simNet{t: t, svc: svc}, consensus
}

// forgeDescriptor returns the descriptor that an attacker who knows only the
// service's address would serve: encrypted correctly, listing the attacker's own
// introduction point at 10.6.6.6, and signed with keys of the attacker's.
func forgeDescriptor(t *testing.T, svc *simService) string {
	t.Helper()
	forger := newSimService(t, 1, "10.6.6.6")
	forger.blinded, forger.subcred = svc.blinded, svc.subcred
	return forger.descriptor(t)
}

func TestConnectOnionService(t *testing.T) {
	svc, network, consensus := simulate(t)
	conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
	if err != nil {
		t.Fatalf("ConnectOnionService: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("read %q, %v; want the service's echo", buf, err)
	}
}

// TestConnectOnionServiceForgedDescriptor checks that HSDirs cannot impersonate
// a service: a client that is only offered forgeries must not go near the
// introduction point they name.
func TestConnectOnionServiceForgedDescriptor(t *testing.T) {
	svc, network, consensus := simulate(t)
	forged := forgeDescriptor(t, svc)
	network.hsdir = func(int) string { return forged }

	conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
	if err == nil {
		_ = conn.Close()
		t.Fatal("connected to a forged service")
	}
	if !strings.Contains(err.Error(), "not signed by the blinded key") {
		t.Errorf("unexpected error: %v", err)
	}
	if n := network.builtTo("10.6.6.6"); n != 0 {
		t.Errorf("built %d circuits to the forger's introduction point", n)
	}
	if network.hsdirs != hsdirNReplicas*hsdirSpreadFetch {
		t.Errorf("asked %d HSDirs, want %d", network.hsdirs, hsdirNReplicas*hsdirSpreadFetch)
	}
}

// TestResolveOnionServiceBadHSDir checks that a bad reply from one HSDir leads
// to asking the next one.
func TestResolveOnionServiceBadHSDir(t *testing.T) {
	for name, reply := range map[string]func(*testing.T, *simService) string{
		"not found": func(*testing.T, *simService) string { return "" },
		"garbage":   func(*testing.T, *simService) string { return "hs-descriptor 3\nsignature AAAA\n" },
		"forged":    forgeDescriptor,
		"no introduction points": func(t *testing.T, svc *simService) string {
			empty := *svc
			empty.intros = nil
			return empty.descriptor(t)
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc, network, consensus := simulate(t)
			bad, good := reply(t, svc), svc.descriptor(t)
			network.hsdir = func(n int) string {
				if n < 3 {
					return bad
				}
				return good
			}
			result, err := ResolveOnionService(svc.addr, consensus, network)
			if err != nil {
				t.Fatalf("ResolveOnionService: %v", err)
			}
			if len(result.IntroPoints) != 1 || [32]byte(svc.intros[0].authKey) != result.IntroPoints[0].AuthKey {
				t.Errorf("wrong introduction points: %+v", result.IntroPoints)
			}
			if network.hsdirs != 3 {
				t.Errorf("asked %d HSDirs, want 3", network.hsdirs)
			}
		})
	}
}

func TestResolveOnionServiceRandomHSDir(t *testing.T) {
	svc, _, consensus := simulate(t)
	desc := svc.descriptor(t)
	first := make(map[string]bool)
	// Six HSDirs are responsible, so 40 lookups all but certainly differ.
	for range 40 {
		network := &simNet{t: t, svc: svc, hsdir: func(int) string { return desc }}
		if _, err := ResolveOnionService(svc.addr, consensus, network); err != nil {
			t.Fatalf("ResolveOnionService: %v", err)
		}
		first[network.built[0]] = true
	}
	if len(first) < 2 {
		t.Errorf("every lookup asked the same HSDir first: %v", first)
	}
}
