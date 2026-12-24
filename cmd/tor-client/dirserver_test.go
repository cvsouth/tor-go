package main

import (
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
)

// testServers returns directory servers that are only good for their names.
func testServers(names ...string) []dirServer {
	var servers []dirServer
	for _, name := range names {
		servers = append(servers, dirServer{name: name})
	}
	return servers
}

// kinds returns the first word of each server's name: "cache" or "authority".
func kinds(servers []dirServer) []string {
	var kinds []string
	for _, server := range servers {
		kind, _, _ := strings.Cut(server.name, " ")
		kinds = append(kinds, kind)
	}
	return kinds
}

// TestConsensusServers verifies that the authorities are left alone unless the
// client has no live consensus, and that they come after the caches.
func TestConsensusServers(t *testing.T) {
	caches := slices.Repeat([]string{"cache"}, maxDirCaches)
	authorities := slices.Repeat([]string{"authority"}, len(directory.DirAuthorities))
	now := time.Now()
	for _, tc := range []struct {
		name      string
		consensus *directory.Consensus
		want      []string
	}{
		{"first start", nil, authorities},
		{"live consensus", hourlyConsensus(now.Add(-time.Hour)), caches},
		{"expired an hour ago", hourlyConsensus(now.Add(-4 * time.Hour)), slices.Concat(caches, authorities)},
		{"expired too long ago", hourlyConsensus(now.Add(-28 * time.Hour)), authorities},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.consensus != nil {
				tc.consensus.Relays = []directory.Relay{pathRelay(1, "10.1.0.1", directory.RelayFlags{V2Dir: true})}
			}
			cb := &circuitBuilder{consensus: tc.consensus, logger: testLogger()}
			cb.network.find = onlyIPv4.routes
			got := kinds(consensusServers(cb))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("asks %v, want %v", got, tc.want)
			}
		})
	}
}

// TestDirectoryAuthoritiesOverIPv6 checks which authorities a client without IPv4 asks, and
// at which address it asks them with and without IPv4.
func TestDirectoryAuthoritiesOverIPv6(t *testing.T) {
	var got []string
	for _, server := range directoryAuthorities(true, testLogger()) {
		if !server.authority || server.oneRequest || server.connect == nil {
			t.Errorf("%s: not set up as an authority: %+v", server.name, server)
		}
		got = append(got, server.name)
	}
	slices.Sort(got)
	if want := []string{"authority dannenberg", "authority gabelmoo", "authority maatuska", "authority tor26"}; !slices.Equal(got, want) {
		t.Errorf("asks %q, want %q", got, want)
	}

	defer func(real []directory.DirAuthority) { directory.DirAuthorities = real }(directory.DirAuthorities)
	directory.DirAuthorities = []directory.DirAuthority{{Nickname: "test", Address: "127.0.0.1", ORPort: 1, IPv6: netip.MustParseAddrPort("[::1]:1")}}
	for overIPv6, addr := range map[bool]string{false: "127.0.0.1:1", true: "[::1]:1"} { // Nobody listens there
		_, _, err := directoryAuthorities(overIPv6, testLogger())[0].connect()
		if err == nil || !strings.Contains(err.Error(), "handshake with test ("+addr+")") {
			t.Errorf("does not connect to %s: %v", addr, err)
		}
	}
}

// TestLoadFromCacheRecentlyExpired verifies that a cached consensus that expired
// less than a day ago is loaded, so that the client can reach directory caches.
func TestLoadFromCacheRecentlyExpired(t *testing.T) {
	atKeyCertTime(t, func(t *testing.T) {
		cache := &directory.Cache{Dir: t.TempDir()}
		if err := cache.SaveKeyCerts(realKeyCerts(t)); err != nil {
			t.Fatal(err)
		}
		for expired, want := range map[time.Duration]bool{23 * time.Hour: true, 25 * time.Hour: false} {
			if err := cache.SaveConsensus("test", time.Now().Add(-expired-2*time.Hour), time.Now().Add(-expired)); err != nil {
				t.Fatal(err)
			}
			if got := loadFromCache(cache) != nil; got != want {
				t.Errorf("expired %s ago: loaded = %v, want %v", expired, got, want)
			}
		}
	})
}

// TestFetchNewerConsensus verifies that a server that sends an old or expired
// consensus has no effect: the next one is asked, and nothing older than what the
// client has is used or cached.
func TestFetchNewerConsensus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(48 * time.Hour)
		current := hourlyConsensus(time.Now().Add(-2 * time.Hour))
		sent := map[string]*directory.Consensus{
			"expired": hourlyConsensus(time.Now().Add(-4 * time.Hour)),
			"older":   hourlyConsensus(current.ValidAfter.Add(-30 * time.Minute)),
			"same":    hourlyConsensus(current.ValidAfter),
			"newer":   hourlyConsensus(current.ValidAfter.Add(time.Hour)),
			"unasked": hourlyConsensus(current.ValidAfter.Add(time.Hour)),
		}
		var asked []string
		fetch := func(server dirServer, _ *directory.Consensus) (*bootstrapData, error) {
			asked = append(asked, server.name)
			if server.name == "unreachable" {
				return nil, errors.New("unreachable")
			}
			return &bootstrapData{consensusText: server.name}, nil
		}
		verify := func(text string, _ []directory.KeyCert) (*directory.Consensus, error) {
			if sent[text] == nil {
				return nil, errors.New("bad signature")
			}
			return sent[text], nil
		}

		for _, tc := range []struct {
			name    string
			servers []string
			current *directory.Consensus
			use     string // the last server asked, or "" if all are and none is any good
		}{
			{"newer one", []string{"unreachable", "forged", "expired", "older", "same", "newer", "unasked"}, current, "newer"},
			{"nothing newer", []string{"unreachable", "forged", "expired", "older", "same"}, current, ""},
			{"none in use", []string{"forged", "expired", "older", "unasked"}, nil, "older"},
		} {
			asked = nil
			cache := &directory.Cache{Dir: t.TempDir()}
			got, err := fetchNewerConsensus(testServers(tc.servers...), fetch, verify, tc.current, cache, testLogger())
			if (err == nil) != (tc.use != "") || got != sent[tc.use] {
				t.Errorf("%s: got %+v, %v; want that of %q", tc.name, got, err, tc.use)
			}
			want := tc.servers
			if tc.use != "" {
				want = want[:slices.Index(want, tc.use)+1]
			}
			if !slices.Equal(asked, want) {
				t.Errorf("%s: asked %v, want %v", tc.name, asked, want)
			}
			if text, _ := cache.LoadConsensus(); text != tc.use {
				t.Errorf("%s: cached the consensus of %q, want that of %q", tc.name, text, tc.use)
			}
		}
	})
}

// TestFetchMissingMicrodescriptorsFromCaches verifies that the client asks caches
// before authorities, that it only turns to the authorities if it could not build
// circuits otherwise, and that no single server can keep relays from it.
func TestFetchMissingMicrodescriptorsFromCaches(t *testing.T) {
	c, a := []string{"c1", "c2", "c3"}, []string{"a1", "a2", "a3"}
	for _, tc := range []struct {
		name   string
		cached int            // relays known beforehand, of 300
		sends  map[string]int // the number of relays each server knows of; 0 if it is down
		first  bool           // there is no older consensus to reach the caches with
		want   []string
	}{
		{"nothing missing", 300, nil, false, nil},
		{"one cache has them all", 200, map[string]int{"c1": 300}, false, c[:1]},
		{"one cache holds some back", 200, map[string]int{"c1": 290, "c2": 300}, false, c[:2]},
		{"caches down, enough known", 290, nil, false, c},
		{"caches down, too few known", 100, map[string]int{"a2": 300}, false, slices.Concat(c, a[:2])},
		{"first start", 0, map[string]int{"a1": 300, "c1": 300}, true, a[:1]},
		{"first start, authority holds some back", 0, map[string]int{"a1": 290, "c1": 290, "c2": 300}, true, []string{"a1", "c1", "c2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			consensus := microdescTestConsensus(300)
			supply := func(n int) {
				for i := range consensus.Relays[:n] {
					consensus.Relays[i].HasNtorKey, consensus.Relays[i].HasEd25519 = true, true
				}
			}
			supply(tc.cached)
			var asked []string
			fetch := func(server dirServer, _ []directory.Relay) error {
				asked = append(asked, server.name)
				if tc.sends[server.name] == 0 {
					return errors.New("unreachable")
				}
				supply(tc.sends[server.name])
				return nil
			}
			caches := func() []dirServer {
				if tc.first && directory.PathFraction(consensus) < consensus.MinPathFraction() {
					return nil
				}
				return testServers(c...)
			}
			if err := fetchMissingMicrodescriptors(fetch, caches, testServers(a...), consensus, testLogger()); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(asked, tc.want) {
				t.Fatalf("asked %v, want %v", asked, tc.want)
			}
		})
	}
}

// TestFetchNewerConsensusTellsWhatItHas verifies that each server is told about the
// newest consensus that the client has got so far, and that after a diff that does not
// fit, the next one is asked for the whole consensus.
func TestFetchNewerConsensusTellsWhatItHas(t *testing.T) {
	current := hourlyConsensus(time.Now().Add(-6 * time.Hour))
	newer, newest := hourlyConsensus(time.Now().Add(-5*time.Hour)), hourlyConsensus(time.Now().Add(-time.Hour))
	answers := []struct {
		consensus, told *directory.Consensus
		err             error
	}{
		{told: current, err: errors.New("unreachable")},
		{told: current, err: fmt.Errorf("fetch: %w", directory.ErrBadDiff)},
		{told: nil, err: errors.New("unreachable")},
		{told: nil, consensus: newer},
		{told: newer, err: fmt.Errorf("fetch: %w", directory.ErrBadDiff)},
		{told: nil, consensus: newest},
	}
	servers := make([]dirServer, len(answers))
	for i := range servers {
		servers[i].name = strconv.Itoa(i)
	}
	asked := 0
	fetch := func(server dirServer, held *directory.Consensus) (*bootstrapData, error) {
		answer := answers[asked]
		if server.name != strconv.Itoa(asked) || held != answer.told {
			t.Errorf("request %d went to server %s with %+v, want %+v", asked, server.name, held, answer.told)
		}
		asked++
		return &bootstrapData{consensusText: server.name}, answer.err
	}
	verify := func(text string, _ []directory.KeyCert) (*directory.Consensus, error) {
		i, err := strconv.Atoi(text)
		return answers[i].consensus, err
	}
	got, err := fetchNewerConsensus(servers, fetch, verify, current, &directory.Cache{Dir: t.TempDir()}, testLogger())
	if got != newest || err != nil || asked != len(answers) {
		t.Errorf("got %+v, %v after %d requests, want the newest after %d", got, err, asked, len(answers))
	}
}

// TestFetchDocumentsAppliesDiff verifies that a diff is taken from a directory, and that
// the result is what a whole download would have been.
func TestFetchDocumentsAppliesDiff(t *testing.T) {
	const signed = "network-status-version 3 microdesc\nvalid-after 2025-01-15 12:00:00\ndirectory-signature "
	const want = "network-status-version 3 microdesc\nvalid-after 2025-01-15 13:00:00\ndirectory-signature C D\nnew\n"
	held, err := directory.ParseConsensus(signed + "A B\nold\n")
	if err != nil {
		t.Fatal(err)
	}
	relay := newLoopbackRelay(t)
	relay.serveDir = func(string) string {
		return fmt.Sprintf("network-status-diff-version 1\nhash %X %X\n3,$d\n2c\n%s.\n", sha3.Sum256([]byte(signed)),
			sha3.Sum256([]byte(want)), strings.SplitAfterN(want, "\n", 2)[1])
	}
	server := dirServer{oneRequest: true, connect: (&poolBuilder{cb: relay.circuitBuilder()}).Build}
	verify := func(text string, _ []directory.KeyCert) error {
		if text != want {
			t.Errorf("got %q, want %q", text, want)
		}
		return nil
	}
	if data, err := fetchDocuments(server, held, nil, verify); err != nil || data.consensusText != want {
		t.Errorf("got %+v, %v", data, err)
	}
	if _, err := fetchDocuments(server, &directory.Consensus{}, nil, func(string, []directory.KeyCert) error { return nil }); err != nil {
		t.Errorf("without a consensus to apply it to, the diff is just text: %v", err)
	}
}

// TestFetchDocumentsReusesKeyCerts verifies that key certs are only fetched if the
// ones at hand do not verify the consensus, and on a circuit of their own only if
// the server requires that.
func TestFetchDocumentsReusesKeyCerts(t *testing.T) {
	const consensusPath, certsPath = "/tor/status-vote/current/consensus-microdesc", "/tor/keys/all"
	for _, tc := range []struct {
		name       string
		verifies   bool
		oneRequest bool
		requests   []string
		circuits   int
	}{
		{"cache, certs verify", true, true, []string{consensusPath}, 1},
		{"cache, certs do not verify", false, true, []string{consensusPath, certsPath}, 2},
		{"authority, certs verify", true, false, []string{consensusPath}, 1},
		{"authority, certs do not verify", false, false, []string{consensusPath, certsPath}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay := newLoopbackRelay(t)
			relay.manyRequests = !tc.oneRequest
			var mu sync.Mutex
			var requests []string
			relay.serveDir = func(path string) string {
				mu.Lock()
				defer mu.Unlock()
				requests = append(requests, path)
				return "the consensus"
			}
			cb := relay.circuitBuilder()
			circuits := 0
			server := dirServer{oneRequest: tc.oneRequest, connect: func() (*circuit.Circuit, io.Closer, error) {
				circuits++
				return (&poolBuilder{cb: cb}).Build()
			}}
			held := []directory.KeyCert{{IdentityFingerprint: "held"}}
			data, err := fetchDocuments(server, nil, held, func(text string, certs []directory.KeyCert) error {
				if text != "the consensus" || len(certs) != 1 || certs[0].IdentityFingerprint != "held" {
					t.Errorf("verifies %q with %v", text, certs)
				}
				if !tc.verifies {
					return errors.New("not verified")
				}
				return nil
			})
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(requests, tc.requests) || circuits != tc.circuits {
				t.Errorf("asked for %q on %d circuits, want %q on %d", requests, circuits, tc.requests, tc.circuits)
			}
			// What the server sends for key certs is not one, so fetching them fails.
			if tc.verifies != (err == nil) {
				t.Fatalf("error = %v", err)
			}
			if err == nil && (data.consensusText != "the consensus" || len(data.keyCerts) != 1) {
				t.Errorf("got %+v", data)
			}
		})
	}
}

// closeCounter counts how often it is closed.
type closeCounter struct{ closed atomic.Int32 }

func (c *closeCounter) Close() error { c.closed.Add(1); return nil }

// TestAuthoritiesOverlap verifies that an authority that does not answer only holds
// the client up for a few seconds, that no more authorities are contacted than
// needed, and that connections that are not used are closed.
func TestAuthoritiesOverlap(t *testing.T) {
	type answer struct {
		after time.Duration
		ok    bool
	}
	good, silent, slow, refuses := answer{time.Second, true}, answer{30 * time.Second, false}, answer{20 * time.Second, true}, answer{0, false}
	for _, tc := range []struct {
		name      string
		answers   []answer
		contacted int
		took      time.Duration
		yielded   string // indexes of the authorities, in order
	}{
		{"normal", []answer{good, good, good}, 1, time.Second, "0"},
		{"first refuses", []answer{refuses, good, good}, 2, time.Second, "01"},
		{"first is silent", []answer{silent, good, good}, 2, authorityPatience + time.Second, "1"},
		{"first is slow", []answer{slow, good, good}, 2, authorityPatience + time.Second, "1"},
		{"silent, then refuses", []answer{silent, refuses, good, good}, 3, authorityPatience + time.Second, "12"},
		{"only the last is good", []answer{silent, silent, silent, silent, silent, silent, good}, 7, 6*authorityPatience + time.Second, "6"},
		{"slow is the best", []answer{silent, slow, silent}, 3, authorityPatience + 20*time.Second, "1"},
		{"all silent", []answer{silent, silent, silent}, 3, 2*authorityPatience + 30*time.Second, "012"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var contacted, opened atomic.Int32
				var links closeCounter
				var servers []dirServer
				for i, a := range tc.answers {
					servers = append(servers, dirServer{name: strconv.Itoa(i), authority: true, connect: func() (*circuit.Circuit, io.Closer, error) {
						contacted.Add(1)
						time.Sleep(a.after)
						if !a.ok {
							return nil, nil, errors.New("no answer")
						}
						opened.Add(1)
						return circuit.NewTestCircuit(uint32(i), nil), &links, nil
					}})
				}
				start, yielded := time.Now(), ""
				for server := range inTurn(servers) {
					yielded += server.name
					if server.request(func(*circuit.Circuit) error { return nil }) == nil {
						break
					}
				}
				if took := time.Since(start); took != tc.took || yielded != tc.yielded || int(contacted.Load()) != tc.contacted {
					t.Errorf("got %q after %v from %d contacted, want %q after %v from %d",
						yielded, took, contacted.Load(), tc.yielded, tc.took, tc.contacted)
				}
				time.Sleep(time.Minute) // until the others have answered
				if opened.Load() != links.closed.Load() {
					t.Errorf("%d connections opened, %d closed", opened.Load(), links.closed.Load())
				}
			})
		})
	}
}

// TestSilentAuthorityDoesNotHoldUpFetches verifies that both the consensus and the
// microdescriptors are soon fetched from the next authority if one is silent.
func TestSilentAuthorityDoesNotHoldUpFetches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		authority := func(name string, after time.Duration) dirServer {
			return dirServer{name: name, authority: true, connect: func() (*circuit.Circuit, io.Closer, error) {
				time.Sleep(after)
				return nil, nil, errors.New("not used, as the test only pretends to fetch")
			}}
		}
		servers := []dirServer{authority("silent", time.Minute), authority("good", 0)}
		consensus := hourlyConsensus(time.Now())
		consensus.Relays = make([]directory.Relay, 1)

		start := time.Now()
		fetch := func(server dirServer, _ *directory.Consensus) (*bootstrapData, error) {
			return &bootstrapData{consensusText: server.name}, nil
		}
		verify := func(string, []directory.KeyCert) (*directory.Consensus, error) { return consensus, nil }
		got, err := fetchNewerConsensus(servers, fetch, verify, nil, &directory.Cache{Dir: t.TempDir()}, testLogger())
		if took := time.Since(start); got != consensus || err != nil || took != authorityPatience {
			t.Errorf("consensus: got %v, %v after %v, want it after %v", got, err, took, authorityPatience)
		}

		start = time.Now()
		askForMicrodescriptors(func(_ dirServer, relays []directory.Relay) error {
			relays[0].HasNtorKey = true
			return nil
		}, servers, consensus, nil, testLogger())
		if took := time.Since(start); !consensus.Relays[0].HasNtorKey || took != authorityPatience {
			t.Errorf("microdescriptors: fetched %t after %v, want them after %v", consensus.Relays[0].HasNtorKey, took, authorityPatience)
		}
		time.Sleep(time.Minute) // until the silent one has given up
	})
}

// TestCachesDoNotOverlap verifies that directory caches are asked strictly one after
// another, and before the authorities.
func TestCachesDoNotOverlap(t *testing.T) {
	servers := testServers("cache 1", "cache 2") // to connect to them would panic
	servers = append(servers, dirServer{name: "authority", authority: true, connect: func() (*circuit.Circuit, io.Closer, error) {
		return nil, nil, errors.New("refused")
	}})
	var got []string
	for server := range inTurn(servers) {
		got = append(got, server.name)
	}
	if want := []string{"cache 1", "cache 2", "authority"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for server := range inTurn(servers) {
		if server.name != "cache 1" {
			t.Errorf("got %s after the loop had ended", server.name)
		}
		break
	}
}

// TestDirectoryCacheCircuitsEnd verifies that requests to directory caches share
// the connection to the guard, and that none leaves its circuit open.
func TestDirectoryCacheCircuitsEnd(t *testing.T) {
	relay := newLoopbackRelay(t)
	relay.serveDir = func(string) string { return "a document" }
	created, destroyed := make(chan uint32, 10), make(chan uint32, 10)
	relay.onCell = func(_ int32, c cell.Cell) bool {
		switch c.Command() {
		case cell.CmdCreate2:
			created <- c.CircID()
		case cell.CmdDestroy:
			destroyed <- c.CircID()
		}
		return false
	}
	cb := relay.circuitBuilder()
	cache := pathRelay(4, "10.4.0.1", directory.RelayFlags{V2Dir: true})
	cache.NtorOnionKey = [32]byte(relay.ntorPub)
	consensus := hourlyConsensus(time.Now().Add(-time.Hour))
	consensus.Relays = append(cb.consensus.Relays, cache)
	cb.consensus = consensus

	servers := directoryCaches(cb, 3)
	if len(servers) != 3 {
		t.Fatalf("got %d directory caches, want 3", len(servers))
	}
	for i, server := range servers {
		failure := errors.New("the request failed")
		err := server.request(func(circ *circuit.Circuit) error {
			if _, err := directory.FetchConsensus(circ); err != nil {
				t.Error(err)
			}
			if i == 0 {
				return failure
			}
			return nil
		})
		if (i == 0) != errors.Is(err, failure) {
			t.Errorf("request %d: %v", i, err)
		}
		id := <-created
		select {
		case got := <-destroyed:
			if got != id {
				t.Errorf("circuit %d ended, want %d", got, id)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("request %d left its circuit open", i)
		}
	}
	if got := relay.conns.Load(); got != 1 || len(created) != 0 {
		t.Errorf("%d connections and %d more circuits, want 1 and none", got, len(created))
	}
}

// TestUpToMissing verifies that a request to a cache is cut to what it takes.
func TestUpToMissing(t *testing.T) {
	relays := []directory.Relay{{}, {HasNtorKey: true}, {}, {HasNtorKey: true}, {}}
	for n, want := range map[int]int{1: 1, 2: 3, 3: 5, 4: 5} {
		if got := len(upToMissing(relays, n)); got != want {
			t.Errorf("up to %d missing: %d relays, want %d", n, got, want)
		}
	}
}

// TestMinPathsParam verifies that the client goes by the fraction of paths that
// the consensus asks for.
func TestMinPathsParam(t *testing.T) {
	for percent, ok := range map[int64]bool{25: true, 90: false} {
		consensus := microdescTestConsensus(300)
		consensus.Params = map[string]int64{"min_paths_for_circs_pct": percent}
		for i := range consensus.Relays[:270] { // 73% of paths
			consensus.Relays[i].HasNtorKey, consensus.Relays[i].HasEd25519 = true, true
		}
		err := fetchMissingMicrodescriptors(nil, noServers, nil, consensus, testLogger())
		if (err == nil) != ok {
			t.Errorf("%d%% needed: got error %v", percent, err)
		}
	}
}

// TestBootstrapUsesDirectoryCaches verifies that a client whose cached consensus
// has expired, or lacks some microdescriptors, asks a directory cache over a
// circuit through its guard.
func TestBootstrapUsesDirectoryCaches(t *testing.T) {
	saved := directory.DirAuthorities
	defer func() { directory.DirAuthorities = saved }()
	directory.DirAuthorities = nil

	microdesc := "onion-key\nntor-onion-key " + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"
	digest := sha256.Sum256([]byte(microdesc))

	// setup returns a circuit builder without a consensus, a cached consensus, and
	// a function that returns the requests that the directory cache received.
	setup := func(t *testing.T, validAfter time.Time) (*circuitBuilder, *directory.Consensus, func() []string) {
		relay := newLoopbackRelay(t)
		var mu sync.Mutex
		var requests []string
		relay.serveDir = func(path string) string {
			mu.Lock()
			defer mu.Unlock()
			requests = append(requests, path)
			if strings.HasPrefix(path, "/tor/micro/d/") {
				return microdesc
			}
			return "not a consensus"
		}
		cb := relay.circuitBuilder()
		cache := pathRelay(4, "10.4.0.1", directory.RelayFlags{V2Dir: true})
		cache.NtorOnionKey = [32]byte(relay.ntorPub)
		consensus := hourlyConsensus(validAfter)
		consensus.Relays = append(cb.consensus.Relays, cache)
		cb.consensus = nil
		return cb, consensus, func() []string {
			mu.Lock()
			defer mu.Unlock()
			return requests
		}
	}

	t.Run("expired consensus", func(t *testing.T) {
		cb, consensus, requests := setup(t, time.Now().Add(-10*time.Hour))
		if err := bootstrap(consensus, cb, &directory.Cache{Dir: t.TempDir()}); err == nil {
			t.Error("started with an expired consensus")
		}
		got := requests()
		if len(got) != 2*maxDirCaches || got[0] != "/tor/status-vote/current/consensus-microdesc" {
			t.Errorf("the caches were asked for %q", got)
		}
	})

	for name, start := range map[string]func(*directory.Consensus, *circuitBuilder, *directory.Cache) error{
		"microdescriptor missing in the cache":          bootstrap,
		"microdescriptor missing for the new consensus": populateMicrodescriptors,
	} {
		t.Run(name, func(t *testing.T) {
			cb, consensus, requests := setup(t, time.Now().Add(-time.Hour))
			missing := pathRelay(5, "10.5.0.1", directory.RelayFlags{})
			missing.HasNtorKey = false
			missing.MicrodescDigest = base64.RawStdEncoding.EncodeToString(digest[:])
			consensus.Relays = append(consensus.Relays, missing)
			if err := start(consensus, cb, &directory.Cache{Dir: t.TempDir()}); err != nil {
				t.Fatal(err)
			}
			if got, want := fmt.Sprint(requests()), "[/tor/micro/d/"+missing.MicrodescDigest+"]"; got != want {
				t.Errorf("the caches were asked for %s, want %s", got, want)
			}
			if last := cb.consensus.Relays[len(cb.consensus.Relays)-1]; !last.HasNtorKey {
				t.Error("the microdescriptor was not used")
			}
		})
	}

	t.Run("more than one request's worth missing", func(t *testing.T) {
		cb, consensus, requests := setup(t, time.Now().Add(-time.Hour))
		cb.consensus = consensus
		relays := make([]directory.Relay, 2*directory.MicrodescsPerRequest)
		for i := range relays {
			relays[i].MicrodescDigest = fmt.Sprintf("%043d", i)
		}
		relays[0].MicrodescDigest = base64.RawStdEncoding.EncodeToString(digest[:])
		if err := fetchMicrodescs(directoryCaches(cb, 1)[0], relays); err != nil {
			t.Fatal(err)
		}
		if got := requests(); len(got) != 1 || strings.Count(got[0], "-") != directory.MicrodescsPerRequest-1 {
			t.Errorf("%d requests, want one for %d microdescriptors", len(got), directory.MicrodescsPerRequest)
		}
	})

	t.Run("too few microdescriptors to build circuits", func(t *testing.T) {
		cb, consensus, requests := setup(t, time.Now().Add(-10*time.Hour))
		consensus.Relays[2].HasNtorKey = false // the only exit
		if err := bootstrap(consensus, cb, &directory.Cache{Dir: t.TempDir()}); err == nil {
			t.Error("started with an expired consensus")
		}
		if got := requests(); len(got) != 0 {
			t.Errorf("built circuits and asked the caches for %q", got)
		}
	})
}

// TestLoadMicrodescriptors verifies that a client downloads only the microdescriptors
// that are new in a consensus. It keeps those of the consensus that it has, even if
// it cannot write to its cache.
func TestLoadMicrodescriptors(t *testing.T) {
	relay := func(digest string, hasKey bool) directory.Relay {
		return directory.Relay{MicrodescDigest: digest, HasNtorKey: hasKey, Flags: directory.RelayFlags{Running: true, Valid: true, Fast: true}}
	}
	full := &directory.Cache{Dir: t.TempDir()}
	if err := full.SaveMicrodescriptors([]directory.Relay{relay("cached", true)}); err != nil {
		t.Fatal(err)
	}
	current := &directory.Consensus{Relays: []directory.Relay{relay("in use", true), relay("missing", false)}}

	for _, tc := range []struct {
		name    string
		current *directory.Consensus
		cache   *directory.Cache
		want    []string // to download
	}{
		{"no cache", current, &directory.Cache{}, []string{"cached", "missing", "new"}},
		{"cache of another client", current, full, []string{"missing", "new"}},
		{"start", nil, full, []string{"in use", "missing", "new"}},
	} {
		next := &directory.Consensus{}
		for _, digest := range []string{"cached", "in use", "missing", "new"} {
			next.Relays = append(next.Relays, relay(digest, false))
		}
		loadMicrodescriptors(next, tc.current, tc.cache)
		var got []string
		for _, r := range next.Relays {
			if !r.HasNtorKey {
				got = append(got, r.MicrodescDigest)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q are left to download, want %q", tc.name, got, tc.want)
		}
	}
}
