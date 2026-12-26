package onion

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/link"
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
	_, err := fetchDescriptorFromHSDirs(relays, blindedKey, nil, cb)
	if err == nil {
		t.Fatal("expected error when all HSDirs fail")
	}
}

func TestFetchDescriptorFromHSDirsNilBuilder(t *testing.T) {
	relays := []*directory.Relay{
		{Address: "1.2.3.4", ORPort: 9001},
	}
	var blindedKey [32]byte
	_, err := fetchDescriptorFromHSDirs(relays, blindedKey, nil, nil)
	if err == nil {
		t.Fatal("expected error with nil builder")
	}
}

func TestFetchDescriptorFromHSDirsEmptyList(t *testing.T) {
	var relays []*directory.Relay
	var blindedKey [32]byte
	cb := &errCircuitBuilder{err: fmt.Errorf("should not be called")}
	_, err := fetchDescriptorFromHSDirs(relays, blindedKey, nil, cb)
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
	if got := err.Error(); got != "no circuit builder available to fetch from HSDir" {
		t.Fatalf("unexpected error message: %s", got)
	}
}

// TestFetchFromHSDirErrorMessageOmitsAddress verifies the error, which callers log,
// does not name the HSDir: which ones are asked depends on the service.
func TestFetchFromHSDirErrorMessageOmitsAddress(t *testing.T) {
	relay := &directory.Relay{Address: "198.51.100.42", ORPort: 443}
	var blindedKey [32]byte
	_, err := fetchFromHSDir(relay, blindedKey, nil)
	if err == nil {
		t.Fatal("expected error")
	}
	if got := err.Error(); strings.Contains(got, "198.51.100.42") {
		t.Fatalf("error should not contain the HSDir address, got: %s", got)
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
	_, err := fetchDescriptorFromHSDirs(relays, blindedKey, nil, cb)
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

// simulate returns a service with one introduction point at 192.0.2.1, the
// network it is on, and that network's consensus.
func simulate(t *testing.T) (*simService, *simNet, *directory.Consensus) {
	t.Helper()
	return simulateIntros(t, 1)
}

// simulateIntros is simulate with n introduction points, at 192.0.2.1 and up.
func simulateIntros(t *testing.T, n int) (*simService, *simNet, *directory.Consensus) {
	t.Helper()
	var ips []string
	for i := range n {
		ips = append(ips, fmt.Sprintf("192.0.2.%d", i+1))
	}
	consensus := simConsensus(12)
	svc := newSimService(t, TimePeriodFromConsensus(consensus), ips...)
	return svc, &simNet{t: t, svc: svc}, consensus
}

// forgeDescriptor returns the descriptor that an attacker who knows only the
// service's address would serve: encrypted correctly, listing the attacker's own
// introduction point at 203.0.113.6, and signed with keys of the attacker's.
func forgeDescriptor(t *testing.T, svc *simService) string {
	t.Helper()
	forger := newSimService(t, 1, "203.0.113.6")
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

	// The BEGIN message: no address, the port, and no flags.
	if len(network.begins) != 1 || string(network.begins[0]) != ":80\x00" {
		t.Errorf("BEGIN messages %q, want one for %q", network.begins, ":80")
	}
	// The introduction: cookie(20) | no extensions | ntor key type and length |
	// key(32) | the rendezvous point's IPv4 address, RSA and Ed25519 identities, and
	// IPv6 address.
	want := append([]byte{4, 0, 6, 10, 9, 9, 9, 0x23, 0x29, 2, 20, 9}, make([]byte, 19)...)
	want = append(append(want, 3, 32, 99), make([]byte, 31)...)
	want = append(want, 1, 18, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0x23, 0x31)
	if got := network.intros[0][20+1+1+2+32:][:len(want)]; !bytes.Equal(got, want) {
		t.Errorf("introduced with link specifiers\n%x, want\n%x", got, want)
	}
}

// TestConnectOnionServiceConsensusParams connects in a network whose consensus sets the
// length of the time periods, and how many HSDirs a client asks.
func TestConnectOnionServiceConsensusParams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(7 * time.Hour) // The shared random value has changed at 0:00, the time period at 6:00
		svc, network, consensus := simulate(t)
		consensus.Params = map[string]int64{"hsdir_interval": 360, "hsdir_n_replicas": 1, "hsdir_spread_fetch": 2}
		consensus.SharedRandCurrentValue = bytes.Repeat([]byte{1}, 32)
		svc.enterPeriod(t, TimePeriod(time.Now(), 360), 360)
		conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
		if err != nil {
			t.Fatalf("ConnectOnionService: %v", err)
		}
		_ = conn.Close()
		time.Sleep(circuitLinger) // until the circuit is closed too

		network.hsdir, network.hsdirs, network.built = func(int) string { return "" }, 0, nil
		if _, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger); err == nil {
			t.Fatal("connected without a descriptor")
		}
		want, err := SelectHSDirs(consensus, svc.blinded, TimePeriod(time.Now(), 360), 360, consensus.SharedRandCurrentValue)
		if err != nil || network.hsdirs != 2 || len(want) != 2 || network.builtTo(want[0].Address) != 1 || network.builtTo(want[1].Address) != 1 {
			t.Errorf("asked %d HSDirs, with circuits to %q; want one each to %v, %v", network.hsdirs, network.built, want, err)
		}
		synctest.Wait()
	})
}

// TestConnectOnionServiceForgedDescriptor checks that HSDirs cannot impersonate
// a service: a client that is only offered forgeries must not go near the
// introduction point they name.
func TestConnectOnionServiceForgedDescriptor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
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
		synctest.Wait() // for what goes on in the background
		if n := network.builtTo("203.0.113.6"); n != 0 {
			t.Errorf("built %d circuits to the forger's introduction point", n)
		}
		if network.hsdirs != hsdirNReplicas*hsdirSpreadFetch {
			t.Errorf("asked %d HSDirs, want %d", network.hsdirs, hsdirNReplicas*hsdirSpreadFetch)
		}
	})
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

// TestResolveOnionServiceLargeDescriptor checks that descriptors have the limit of C Tor.
func TestResolveOnionServiceLargeDescriptor(t *testing.T) {
	svc, network, consensus := simulate(t)
	desc := svc.descriptor(t)
	size := int64(len(desc))
	for _, tc := range []struct {
		desc     string
		limit    int64 // in the consensus; none if 0
		tooLarge bool
	}{
		{desc, 0, false}, {desc, size + 1, false}, {desc, size, true},
		{strings.Repeat("x", 49999), 0, false}, {strings.Repeat("x", 50000), 0, true},
	} {
		network.hsdir = func(int) string { return tc.desc }
		consensus.Params = nil
		if tc.limit > 0 {
			consensus.Params = map[string]int64{"HSV3MaxDescriptorSize": tc.limit}
		}
		_, err := ResolveOnionService(svc.addr, consensus, network)
		if got := err != nil && strings.Contains(err.Error(), "too large"); got != tc.tooLarge {
			t.Errorf("%d bytes with the limit %d: %v; want it to be too large: %v", len(tc.desc), tc.limit, err, tc.tooLarge)
		}
		if tc.desc == desc && !tc.tooLarge && err != nil {
			t.Error(err)
		}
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

// TestConnectOnionServiceRetry checks that an introduction whose rendezvous
// fails is retried with a new cookie: the service drops a repeated one.
func TestConnectOnionServiceRetry(t *testing.T) {
	for name, failure := range map[string]simDelivery{"rendezvous lost": simLost, "introduction refused": simRefused} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, network, consensus := simulateIntros(t, 3)
				network.introduce = func(n int) simDelivery {
					if n == 1 {
						return failure
					}
					return simDelivered
				}
				conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
				if err != nil {
					t.Fatalf("ConnectOnionService: %v", err)
				}
				synctest.Wait() // for what goes on in the background
				if len(network.intros) != 2 || network.builtTo("") != 2 {
					t.Errorf("%d introductions and %d rendezvous circuits, want 2 of each", len(network.intros), network.builtTo(""))
				}
				if n := network.openCircuits(); n != 1 {
					t.Errorf("%d circuits left open, want only the connection's", n)
				}
				_ = conn.Close()
				time.Sleep(circuitLinger) // until the circuit is closed too
			})
		})
	}
}

// TestConnectOnionServiceIntroduceAck checks that the client does not wait for the service
// after a malformed INTRODUCE_ACK.
func TestConnectOnionServiceIntroduceAck(t *testing.T) {
	for _, tc := range []struct {
		body  []byte
		valid bool
	}{
		{nil, false},
		{[]byte{0}, false},
		{[]byte{0, 0}, false},             // no number of extensions
		{[]byte{0, 0, 1}, false},          // no extension
		{[]byte{0, 0, 2, 9, 1, 5}, false}, // only one of two
		{[]byte{0, 0, 1, 9, 2, 5}, false}, // one that is cut off
		{[]byte{0, 0, 2, 9, 0, 9, 2, 5, 5}, true},
	} {
		t.Run(fmt.Sprintf("%x", tc.body), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, network, consensus := simulateIntros(t, 3)
				network.introduce = func(n int) simDelivery {
					if n == 1 && !tc.valid {
						return simLost
					}
					return simDelivered
				}
				network.ack = func(n int) [][]byte {
					if n == 1 {
						return [][]byte{tc.body}
					}
					return [][]byte{{0, 0, 0}}
				}
				start := time.Now()
				conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
				if err != nil {
					t.Fatalf("ConnectOnionService: %v", err)
				}
				if took := time.Since(start); took > 0 {
					t.Errorf("connected after %v, want no wait", took)
				}
				if valid := len(network.intros) == 1; valid != tc.valid {
					t.Errorf("%d introductions; want only one: %v", len(network.intros), tc.valid)
				}
				_ = conn.Close()
				time.Sleep(circuitLinger) // until the circuit is closed too
			})
		})
	}
}

// TestConnectOnionServiceWithoutAck checks that the client uses a rendezvous even if the
// introduction point has not answered.
func TestConnectOnionServiceWithoutAck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, network, consensus := simulate(t)
		network.ack = func(int) [][]byte { return nil }
		start := time.Now()
		conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
		if err != nil {
			t.Fatalf("ConnectOnionService: %v", err)
		}
		if took := time.Since(start); took > 0 {
			t.Errorf("connected after %v, want no wait", took)
		}
		synctest.Wait() // for what goes on in the background
		if n := network.openCircuits(); n != 1 {
			t.Errorf("%d circuits left open, want only the connection's", n)
		}
		_ = conn.Close()
		time.Sleep(circuitLinger) // until the circuit is closed too
	})
}

// TestConnectOnionServiceClosesIntroduction checks that the circuit to the introduction
// point is closed when that has answered, and not only when the service has.
func TestConnectOnionServiceClosesIntroduction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, network, consensus := simulate(t)
		network.introduce = func(int) simDelivery { return simLost }
		done := make(chan error)
		go func() {
			_, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
			done <- err
		}()
		time.Sleep(time.Second)
		synctest.Wait()
		if n := network.openCircuits(); n != 1 {
			t.Errorf("%d circuits are open while the client waits for the service, want 1", n)
		}
		start := time.Now()
		if err := <-done; err == nil || time.Since(start) != rendezvous2Timeout-time.Second {
			t.Errorf("gave up %v later with %v, want %v", time.Since(start), err, rendezvous2Timeout-time.Second)
		}
	})
}

// TestConnectOnionServiceKeepsUnusedRendezvous checks that a rendezvous circuit
// is not wasted when the introduction was never sent.
func TestConnectOnionServiceKeepsUnusedRendezvous(t *testing.T) {
	svc, network, consensus := simulateIntros(t, 3)
	failed := 0
	network.build = func(addr string) error {
		if strings.HasPrefix(addr, "192.0.2.") && failed < 2 {
			failed++
			return fmt.Errorf("introduction point is down")
		}
		return nil
	}
	conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
	if err != nil {
		t.Fatalf("ConnectOnionService: %v", err)
	}
	_ = conn.Close()
	if failed != 2 || network.builtTo("") != 1 {
		t.Errorf("%d failed introduction circuits and %d rendezvous circuits, want 2 and 1", failed, network.builtTo(""))
	}
}

// TestConnectOnionServiceLostRendezvous checks that an introduction that the
// service does not act on leaves enough time to try the other introduction points.
func TestConnectOnionServiceLostRendezvous(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, network, consensus := simulateIntros(t, maxIntroAttempts)
		network.introduce = func(n int) simDelivery {
			if n < maxIntroAttempts {
				return simLost
			}
			return simDelivered
		}
		start := time.Now()
		conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
		if err != nil {
			t.Fatalf("no connection after %d introductions in %v: %v", len(network.intros), time.Since(start), err)
		}
		_ = conn.Close()
		time.Sleep(circuitLinger) // until the circuit is closed too
	})
}

// TestConnectOnionServiceSilentTargets checks that an HSDir and an introduction
// point that no circuit can be built to do not hold up the others for long.
func TestConnectOnionServiceSilentTargets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, network, consensus := simulateIntros(t, 3)
		var hsdirs, intros atomic.Int32
		network.build = func(addr string) error {
			targets := &hsdirs
			if strings.HasPrefix(addr, "192.0.2.") {
				targets = &intros
			}
			if addr != "" && targets.Add(1) == 1 { // The first of each
				time.Sleep(time.Minute)
			}
			return nil
		}
		start := time.Now()
		conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
		if err != nil {
			t.Fatalf("ConnectOnionService: %v", err)
		}
		_ = conn.Close()
		if took := time.Since(start); took != 2*targetTimeout {
			t.Errorf("connected after %v, want %v", took, 2*targetTimeout)
		}
		time.Sleep(circuitLinger + time.Second) // until the circuit is closed too
		if n := network.openCircuits(); n != 0 {
			t.Errorf("%d circuits left open", n)
		}
	})
}

func TestConnectOnionServiceLimitsAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const intros = 20 // the most a descriptor may list
		svc, network, consensus := simulateIntros(t, intros)
		network.introduce = func(int) simDelivery { return simRefused }

		if _, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger); err == nil {
			t.Fatal("connected although every introduction was refused")
		}
		synctest.Wait() // for what goes on in the background
		if len(network.intros) != maxIntroAttempts {
			t.Errorf("%d introductions, want %d", len(network.intros), maxIntroAttempts)
		}
		if n, limit := len(network.built), 1+2*maxIntroAttempts; n > limit {
			t.Errorf("%d circuits, want at most %d", n, limit)
		}
		if n := network.openCircuits(); n != 0 {
			t.Errorf("%d circuits left open", n)
		}
	})
}

func TestConnectOnionServiceTimeout(t *testing.T) {
	tests := map[string]func(n *simNet){
		"every rendezvous lost": func(n *simNet) { n.introduce = func(int) simDelivery { return simLost } },
		"every HSDir stalls":    func(n *simNet) { n.hsdir = func(int) string { return simStall } },
		"rendezvous circuit builds hang": func(n *simNet) {
			n.build = func(addr string) error {
				if addr == "" {
					time.Sleep(time.Hour)
				}
				return nil
			}
		},
	}
	for name, breakNetwork := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, network, consensus := simulateIntros(t, 6)
				breakNetwork(network)
				start := time.Now()
				_, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
				if took := time.Since(start); err == nil || took != connectTimeout {
					t.Errorf("returned %v after %v, want an error after %v", err, took, connectTimeout)
				}
				time.Sleep(2 * time.Hour) // until the last build has finished
				if n := network.openCircuits(); n != 0 {
					t.Errorf("%d circuits left open", n)
				}
			})
		})
	}
}

func TestResolveOnionServiceStalledHSDir(t *testing.T) {
	for first, want := range map[string]time.Duration{
		simStall:   20 * time.Second, // the limit in package directory
		simTrickle: descriptorTimeout,
	} {
		t.Run(first, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, network, consensus := simulate(t)
				desc := svc.descriptor(t)
				network.hsdir = func(n int) string {
					if n == 1 {
						return first
					}
					return desc
				}
				start := time.Now()
				if _, err := ResolveOnionService(svc.addr, consensus, network); err != nil {
					t.Errorf("ResolveOnionService: %v", err)
				}
				if took := time.Since(start); network.hsdirs != 2 || took != want {
					t.Errorf("asked %d HSDirs in %v, want 2 in %v", network.hsdirs, took, want)
				}
			})
		})
	}
}

// TestMeetOnionServiceSkipsUnusable checks that an introduction point that lacks
// something required costs no circuit.
func TestMeetOnionServiceSkipsUnusable(t *testing.T) {
	ipv4 := append([]byte{2, 0, 6, 192, 0, 2, 1, 0x23, 0x29, 2, 20}, bytes.Repeat([]byte{7}, 20)...)
	at := func(addrPort ...byte) func(ip *IntroPoint) {
		return func(ip *IntroPoint) { ip.LinkSpecifiers = slices.Concat(ipv4[:3], addrPort, ipv4[9:]) }
	}
	ipv6 := append(append([]byte{2, 1, 18}, bytes.Repeat([]byte{0x20}, 18)...), ipv4[9:]...)
	usable := IntroPoint{LinkSpecifiers: ipv4, OnionKey: [32]byte{1}, AuthKey: [32]byte{2}, EncKey: [32]byte{3}}
	if _, err := introPointRelay(usable); err != nil {
		t.Fatalf("usable introduction point rejected: %v", err)
	}

	for name, alter := range map[string]func(ip *IntroPoint){
		"no onion key":        func(ip *IntroPoint) { ip.OnionKey = [32]byte{} },
		"no auth key":         func(ip *IntroPoint) { ip.AuthKey = [32]byte{} },
		"no enc key":          func(ip *IntroPoint) { ip.EncKey = [32]byte{} },
		"no RSA identity":     func(ip *IntroPoint) { ip.LinkSpecifiers = append([]byte{1}, ipv4[1:9]...) },
		"no IPv4 address":     func(ip *IntroPoint) { ip.LinkSpecifiers = ipv6 },
		"bad link specifiers": func(ip *IntroPoint) { ip.LinkSpecifiers = nil },
		"no port":             at(192, 0, 2, 1, 0, 0),
		"private address":     at(192, 168, 0, 1, 0x23, 0x29),
		"loopback address":    at(127, 0, 0, 1, 0x23, 0x29),
		"address of a NAT":    at(100, 127, 0, 1, 0x23, 0x29),
		"zero address":        at(0, 0, 0, 0, 0x23, 0x29),
		"link-local address":  at(169, 254, 1, 1, 0x23, 0x29),
		"multicast address":   at(224, 0, 0, 1, 0x23, 0x29),
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ip := usable
				alter(&ip)
				_, network, _ := simulate(t)
				_, err := meetOnionService(&ConnectResult{IntroPoints: []IntroPoint{ip}}, maxIntroAttempts, network, simLogger)
				if err == nil {
					t.Error("no error")
				}
				synctest.Wait() // for what goes on in the background
				if len(network.built) != 0 {
					t.Errorf("built circuits to %q", network.built)
				}
			})
		})
	}
}

// TestConnectOnionServiceDoesNotLogService checks that neither the logs nor an
// error, which callers log, show which service was visited.
func TestConnectOnionServiceDoesNotLogService(t *testing.T) {
	for name, fail := range map[string]func(*simNet){
		"success":       nil,
		"no descriptor": func(n *simNet) { n.hsdir = func(int) string { return "" } },
		"no introduction": func(n *simNet) {
			n.build = func(addr string) error {
				if strings.HasPrefix(addr, "192.0.2.") {
					return errors.New("relay is down")
				}
				return nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, network, consensus := simulate(t)
				if fail != nil {
					fail(network)
				}
				var logs bytes.Buffer
				logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
				conn, err := ConnectOnionService(svc.addr, 80, consensus, network, logger)
				if err != nil {
					logger.Error("onion connect failed", "error", err)
				} else {
					_ = conn.Close()
				}
				time.Sleep(circuitLinger) // until the circuit is closed too
				synctest.Wait()           // for the last lines, which can come after the return
				if (err != nil) != (fail != nil) || logs.Len() == 0 {
					t.Fatalf("unexpected result: %v, logs %q", err, logs.String())
				}
				if fail == nil && strings.Contains(logs.String(), "level=INFO") {
					t.Errorf("a normal visit is logged above debug level:\n%s", logs.String())
				}
				for what, secret := range map[string]string{
					"address":            strings.TrimSuffix(svc.addr, ".onion"),
					"blinded key":        base64.RawStdEncoding.EncodeToString(svc.blinded[:]),
					"directories":        "10.1.0.", // all relays in the consensus
					"introduction point": "192.0.2.1",
					"rendezvous point":   "10.9.9.9",
				} {
					if strings.Contains(logs.String(), secret) {
						t.Errorf("logs contain the service's %s:\n%s", what, logs.String())
					}
				}
			})
		})
	}
}

// TestIntroPointExtend2 checks the EXTEND2 that leads to an introduction point. Whatever
// link specifiers the service lists, it has those that C Tor sends, in C Tor's order (see
// hs_get_extend_info_from_lspecs in its src/feature/hs/hs_common.c).
func TestIntroPointExtend2(t *testing.T) {
	spec := func(kind byte, data ...byte) []byte { return append([]byte{kind, byte(len(data))}, data...) }
	ipv4, ipv6 := spec(0, 192, 0, 2, 1, 0x23, 0x29), spec(1, bytes.Repeat([]byte{0x20}, 18)...)
	rsa, ed25519ID := spec(2, bytes.Repeat([]byte{7}, 20)...), spec(3, bytes.Repeat([]byte{8}, 32)...)
	allSpecs := slices.Concat([]byte{3}, ipv4, rsa, ed25519ID)

	for name, tc := range map[string]struct{ listed, want []byte }{
		"C Tor's order":       {slices.Concat([]byte{4}, ipv4, rsa, ed25519ID, ipv6), allSpecs},
		"another order":       {slices.Concat([]byte{4}, ipv6, ed25519ID, rsa, ipv4), allSpecs},
		"unknown type":        {slices.Concat([]byte{4}, spec(0xf0, make([]byte, 200)...), ed25519ID, rsa, ipv4), allSpecs},
		"another address":     {slices.Concat([]byte{4}, ipv4, spec(0, 192, 0, 2, 2, 0, 80), rsa, ed25519ID), allSpecs},
		"no Ed25519 identity": {slices.Concat([]byte{2}, rsa, ipv4), slices.Concat([]byte{2}, ipv4, rsa)},
		"many":                {slices.Concat([]byte{255}, bytes.Repeat(ipv6, 252), ipv4, rsa, ed25519ID), allSpecs},
	} {
		relay, err := introPointRelay(IntroPoint{LinkSpecifiers: tc.listed, OnionKey: [32]byte{9}, AuthKey: [32]byte{1}, EncKey: [32]byte{1}})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}

		pr, pw := io.Pipe()
		keys := simHop{simCTR(make([]byte, 16)), simCTR(make([]byte, 16)), simSHA1(nil), simSHA1(nil)}
		p := &simPeer{t: t, id: 1, pr: pr, r: cell.NewReader(bufio.NewReader(pr)), toClient: make(chan cell.Cell, 1), done: make(chan struct{}), hops: []simHop{keys}}
		circ := circuit.NewTestCircuit(p.id, &link.CircuitReceiver{Cells: p.toClient, Done: p.done})
		circ.Link = &link.Link{Writer: cell.NewWriter(pw)}
		circ.ExtendByEd25519ID = true
		circ.AddHop(circuit.NewHop(simCTR(make([]byte, 16)), simCTR(make([]byte, 16)), simSHA1(nil), simSHA1(nil)))
		extended := make(chan error, 1)
		go func() { extended <- circ.Extend(relay, simLogger) }()

		m, _ := p.recv()
		p.toClient <- cell.NewFixedCell(p.id, cell.CmdDestroy) // It does not reach the relay
		if m.cmd != circuit.RelayExtend2 || len(m.data) < 88 {
			t.Fatalf("%s: got relay command %d with %d bytes, want EXTEND2", name, m.cmd, len(m.data))
		}
		if got := m.data[:len(m.data)-88]; !bytes.Equal(got, tc.want) {
			t.Errorf("%s: link specifiers\n%x, want\n%x", name, got, tc.want)
		}
		// The handshake is for the relay that the specifiers name, and with its key.
		if got, want := m.data[len(m.data)-84:][:52], slices.Concat(rsa[2:], relay.NtorOnionKey[:]); !bytes.Equal(got, want) {
			t.Errorf("%s: handshake for\n%x, want\n%x", name, got, want)
		}
		if err := <-extended; err == nil {
			t.Errorf("%s: Extend returned no error although the relay closed the circuit", name)
		}
		_ = p.Close()
	}
}
