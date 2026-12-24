package main

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/bridge"
	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/internal/outgoing"
	"github.com/cvsouth/tor-go/pathselect"
	"github.com/cvsouth/tor-go/pt"
	"golang.org/x/crypto/curve25519"
)

// bridgeNet is a Tor network with bridges, for clients that must connect to nothing else.
// Its relays are only in the documents. The bridges play their parts.
type bridgeNet struct {
	t       *testing.T
	bridges []*loopbackRelay
	key     []byte // the private onion key of all relays

	withTransport []string // the bridge lines if these have a transport, see behindTransports

	relays     string            // the part of the consensus that lists them
	microdescs map[string]string // by digest

	mu        sync.Mutex
	consensus []string                    // Each is sent once, the last one any number of times
	wrong     int                         // that many bridges send the descriptor of the last one
	requests  map[*loopbackRelay][]string // the paths of those for the bridge itself
}

func newBridgeNet(t *testing.T, bridges int) *bridgeNet {
	t.Helper()
	savedAuthorities, savedValidate := directory.DirAuthorities, validateSignatures
	t.Cleanup(func() { directory.DirAuthorities, validateSignatures = savedAuthorities, savedValidate })
	trustBridgeNet()

	n := &bridgeNet{t: t, key: make([]byte, 32), microdescs: make(map[string]string), requests: make(map[*loopbackRelay][]string)}
	_, _ = rand.Read(n.key)
	pub, err := curve25519.X25519(n.key, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		flags, policy := "Fast Running Stable V2Dir Valid", ""
		switch {
		case i < 4:
			flags = "Fast Guard Running Stable V2Dir Valid"
		case i < 8:
			flags, policy = "Exit Fast Running Stable V2Dir Valid", "p accept 80,443\n"
		}
		microdesc := fmt.Sprintf("onion-key\nntor-onion-key %s\nfamily-ids ed25519:family%d\n%sid ed25519 %s\n",
			base64.RawStdEncoding.EncodeToString(pub), i, policy, base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 32)))
		hash := sha256.Sum256([]byte(microdesc))
		digest := base64.RawStdEncoding.EncodeToString(hash[:])
		n.microdescs[digest] = microdesc
		id := [20]byte{byte(i + 1)}
		n.relays += fmt.Sprintf("r relay%d %s 2026-01-01 00:00:00 10.%d.0.1 9001 0\nm %s\ns %s\nw Bandwidth=1000\n",
			i, base64.RawStdEncoding.EncodeToString(id[:]), i, digest, flags)
	}
	n.publish(n.consensusFrom(time.Now().Add(-30*time.Minute), time.Hour))

	for range bridges {
		b := newLoopbackRelay(t)
		b.networkKey, b.manyRequests = n.key, true
		b.serveDir = func(path string) string { return n.serve(b, path) }
		b.onRequest = func(hops int, request string) {
			n.mu.Lock()
			defer n.mu.Unlock()
			if hops > 1 { // to another relay, through the bridge
				return
			}
			n.requests[b] = append(n.requests[b], strings.Fields(request)[1])
			if host := strings.TrimSuffix(b.line().Addr.String(), ":80"); !strings.Contains(request, "\r\nHost: "+host+"\r\n") {
				t.Errorf("the client does not call the bridge what its line does, %s: %q", b.line().Addr, request)
			}
		}
		n.bridges = append(n.bridges, b)
	}
	return n
}

// trustBridgeNet has this process accept the documents of a bridgeNet, and none of others.
func trustBridgeNet() {
	directory.DirAuthorities = []directory.DirAuthority{{Nickname: "auth", Address: "192.0.2.77", ORPort: 443}}
	validateSignatures = func(text string, _ []directory.KeyCert) error {
		if !strings.HasPrefix(text, "network-status-version 3 microdesc\n") {
			return errors.New("not signed")
		}
		return nil
	}
}

// consensusFrom returns a consensus that is fresh for one interval and valid for three.
func (n *bridgeNet) consensusFrom(validAfter time.Time, interval time.Duration) string {
	at := func(d time.Duration) string { return validAfter.Add(d).UTC().Format(time.DateTime) }
	return fmt.Sprintf("network-status-version 3 microdesc\nvote-status consensus\nvalid-after %s\nfresh-until %s\nvalid-until %s\n"+
		"%sdirectory-footer\ndirectory-signature sha256 A B\n", at(0), at(interval), at(3*interval), n.relays)
}

// publish sets what the bridges send when they are asked for the consensus.
func (n *bridgeNet) publish(consensus ...string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.consensus = consensus
}

// serve answers a directory request.
func (n *bridgeNet) serve(b *loopbackRelay, path string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch {
	case path == "/tor/server/authority.z":
		if slices.Index(n.bridges, b) < n.wrong {
			b = n.bridges[len(n.bridges)-1]
		}
		return b.descriptor(n.t)
	case path == "/tor/status-vote/current/consensus-microdesc":
		text := n.consensus[0]
		n.consensus = n.consensus[min(1, len(n.consensus)-1):]
		return text
	case strings.HasPrefix(path, "/tor/micro/d/"):
		var found strings.Builder
		for _, digest := range strings.Split(strings.TrimPrefix(path, "/tor/micro/d/"), "-") {
			found.WriteString(n.microdescs[digest])
		}
		return found.String()
	case path == "/tor/keys/all": // for a consensus that is not signed
		return ""
	}
	n.t.Errorf("a bridge was asked for %s", path)
	return ""
}

func (n *bridgeNet) requestsTo(b *loopbackRelay) []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.requests[b])
}

// waitForRequests is requestsTo when there are as many, or after 10 seconds.
func (n *bridgeNet) waitForRequests(b *loopbackRelay, want int) []string {
	for deadline := time.Now().Add(10 * time.Second); len(n.requestsTo(b)) < want && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	return n.requestsTo(b)
}

// descriptor returns the descriptor of the relay as a bridge.
func (r *loopbackRelay) descriptor(t *testing.T) string {
	r.keyMu.Lock()
	defer r.keyMu.Unlock()
	expires := uint32(time.Now().Add(24*time.Hour).Unix() / 3600)
	cert := binary.BigEndian.AppendUint32([]byte{1, 4}, expires)
	cert = slices.Concat(cert, []byte{1}, r.edID, []byte{1, 0, 32, 4, 0}, r.edID) // Its identity key signs for itself
	cert = append(cert, ed25519.Sign(r.edKey, cert)...)
	pemBlock := func(label string, data []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: data}))
	}

	key := x509.MarshalPKCS1PublicKey(&r.rsaKey.PublicKey)
	text := fmt.Sprintf("router bridge 10.99.0.1 9001 0 0\nidentity-ed25519\n%sfingerprint %X\nsigning-key\n%sntor-onion-key %s\nrouter-sig-ed25519 ",
		pemBlock("ED25519 CERT", cert), r.identity, pemBlock("RSA PUBLIC KEY", key), base64.RawStdEncoding.EncodeToString(r.ntorPub))
	digest := sha256.Sum256([]byte("Tor router descriptor signature v1" + text))
	text += base64.RawStdEncoding.EncodeToString(ed25519.Sign(r.edKey, digest[:])) + "\nrouter-signature\n"
	rsaDigest := sha1.Sum([]byte(text))
	sig, err := rsa.SignPKCS1v15(nil, r.rsaKey, crypto.Hash(0), rsaDigest[:])
	if err != nil {
		t.Error(err)
	}
	return text + pemBlock("SIGNATURE", sig)
}

// line returns the bridge line of the relay. Its address can be another one if the test
// has the client connect to the relay in spite of that.
func (r *loopbackRelay) line() bridge.Line {
	return bridge.Line{Addr: cmp.Or(r.publicAddr, r.ln.Addr().(*net.TCPAddr).AddrPort()), Identity: r.identity}
}

func (n *bridgeNet) lines() (lines []bridge.Line) {
	for _, b := range n.bridges {
		lines = append(lines, b.line())
	}
	return lines
}

// bridgeClient is a client that has bridges.
type bridgeClient struct {
	*circuitBuilder
	t     *testing.T
	cache *directory.Cache

	mu     sync.Mutex
	dialed []string // the addresses that it tried to connect to
}

// client returns a client with these bridges that keeps its guards in dir. The test fails if
// any part of it even tries to connect to something else.
func (n *bridgeNet) client(dir string, lines ...bridge.Line) *bridgeClient {
	n.t.Helper()
	return n.clientWith(dir, nil, lines...)
}

// clientWith is client with programs for pluggable transports.
func (n *bridgeNet) clientWith(dir string, programs transports, lines ...bridge.Line) *bridgeClient {
	n.t.Helper()
	c := &bridgeClient{circuitBuilder: newCircuitBuilder(testLogger()), t: n.t, cache: &directory.Cache{Dir: n.t.TempDir()}}
	c.guards.Dir, c.guards.Logger = dir, c.logger
	n.t.Cleanup(outgoing.Replace(nil))
	if err := c.useBridges(lines, programs, false); err != nil {
		n.t.Fatal(err)
	}
	c.closePrograms()
	outgoing.Replace(func(d *net.Dialer, addr string) (net.Conn, error) {
		c.mu.Lock()
		c.dialed = append(c.dialed, addr)
		c.mu.Unlock()
		return c.bridges.dial(d, addr)
	})
	n.t.Cleanup(func() {
		for _, addr := range c.tried() {
			if !slices.ContainsFunc(lines, func(l bridge.Line) bool { return l.Addr.String() == addr }) {
				n.t.Errorf("the client tried to connect to %s, which is not one of its bridges", addr)
			}
		}
	})
	return c
}

// tried returns the addresses that the client has tried to connect to so far, each once.
func (c *bridgeClient) tried() (addrs []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, addr := range c.dialed {
		if !slices.Contains(addrs, addr) {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

// start does what the client does until it is ready. cached is the consensus from the last
// run, if there is one.
func (c *bridgeClient) start(cached *directory.Consensus) error {
	return c.withAdvice(bootstrap(cached, c.circuitBuilder, c.cache))
}

// use sends data through an ordinary circuit, and builds one as for an onion service.
func (c *bridgeClient) use() error {
	c.t.Helper()
	circ, closer, err := (&poolBuilder{cb: c.circuitBuilder}).Build()
	if err != nil {
		return err
	}
	defer func() { _ = closer.Close() }()
	echo(c.t, circ)
	intro := c.currentConsensus().Relays[9]
	built, err := c.BuildCircuit(relayInfoFromConsensus(&intro))
	if err != nil {
		return err
	}
	return built.LinkCloser.Close()
}

// cached returns a consensus as a client has it that starts again. microdescs is whether it
// has the microdescriptors too.
func (n *bridgeNet) cached(text string, microdescs bool) *directory.Consensus {
	n.t.Helper()
	consensus, err := directory.ParseConsensus(text)
	if err != nil {
		n.t.Fatal(err)
	}
	for i := range consensus.Relays {
		if r := &consensus.Relays[i]; microdescs {
			r.NtorOnionKey, r.Ed25519ID, r.HasNtorKey, r.HasEd25519 = directory.ParseMicrodescriptor(n.microdescs[r.MicrodescDigest])
			if r.Flags.Exit {
				r.ExitPolicy = "accept 80,443"
			}
		}
	}
	return consensus
}

// useGuards has a client without bridges choose guards and keep them in dir. unchanged reports
// whether they are still the same.
func (n *bridgeNet) useGuards(dir string) (unchanged func() bool) {
	n.t.Helper()
	guards := &pathselect.Guards{Dir: dir, Logger: testLogger()}
	if _, err := guards.Select(n.cached(n.consensus[0], true), nil); err != nil {
		n.t.Fatal(err)
	}
	file := filepath.Join(dir, "guards.json")
	before, err := os.ReadFile(file)
	if err != nil {
		n.t.Fatal(err)
	}
	return func() bool {
		after, err := os.ReadFile(file)
		return err == nil && bytes.Equal(after, before)
	}
}

// TestNothingButBridges runs clients in many situations and checks that they do not even try
// to connect to anything but bridges, and to no more of these than they need to. They used
// guards before and leave those as they were.
func TestNothingButBridges(t *testing.T) {
	const fresh, expired, old = 30 * time.Minute, 4 * time.Hour, 48 * time.Hour // ages of a consensus; 0 is none
	for name, tc := range map[string]struct {
		cached     time.Duration // the consensus of the last run
		incomplete bool          // whether that has no microdescriptors
		served     time.Duration // the consensus that the bridges have
		dead       int           // how many of the three bridges do not answer
		wrong      int           // how many of them send the descriptor of another one
		starts     bool
		works      bool
	}{
		"first start":                            {served: fresh, starts: true, works: true},
		"one dead bridge":                        {served: fresh, dead: 1, starts: true, works: true},
		"two dead bridges":                       {served: fresh, dead: 2, starts: true, works: true},
		"dead bridges only":                      {served: fresh, dead: 3},
		"one bridge with a wrong descriptor":     {served: fresh, wrong: 1, starts: true, works: true},
		"two bridges with a wrong descriptor":    {served: fresh, wrong: 2, starts: true, works: true},
		"no new consensus":                       {served: expired, starts: true, works: true},
		"no consensus of any use":                {served: old},
		"no consensus":                           {},
		"second start":                           {cached: fresh, served: fresh, starts: true, works: true},
		"second start, dead bridges only":        {cached: fresh, served: fresh, dead: 3, starts: true},
		"microdescriptors missing":               {cached: fresh, incomplete: true, served: fresh, dead: 1, starts: true, works: true},
		"microdescriptors missing, dead bridges": {cached: fresh, incomplete: true, served: fresh, dead: 3},
		"expired consensus":                      {cached: expired, served: fresh, dead: 1, starts: true, works: true},
		"expired consensus, dead bridges":        {cached: expired, served: fresh, dead: 3},
		"expired consensus and no new one":       {cached: expired, served: expired, starts: true, works: true},
		"old consensus":                          {cached: old, served: fresh, starts: true, works: true},
	} {
		t.Run(name, func(t *testing.T) {
			n, dir := newBridgeNet(t, 3), t.TempDir()
			unchanged := n.useGuards(dir)

			var cached *directory.Consensus
			if tc.cached > 0 {
				cached = n.cached(n.consensusFrom(time.Now().Add(-tc.cached), time.Hour), !tc.incomplete)
			}
			n.publish(n.consensusFrom(time.Now().Add(-tc.served), time.Hour))
			if tc.served == 0 {
				n.publish("nothing")
			}
			n.wrong = tc.wrong
			for _, b := range n.bridges[:tc.dead] {
				_ = b.ln.Close()
			}

			c := n.client(dir, n.lines()...)
			run := func(works bool) {
				t.Helper()
				if c.currentConsensus() != nil {
					if err := c.use(); (err == nil) != works {
						t.Errorf("circuits work: %v (%v), want %v", err == nil, err, works)
					}
				}
				for range 2 { // as refreshConsensus does
					_, _ = fetchConsensus(c.circuitBuilder, c.cache)
				}
			}
			if err := c.start(cached); (err == nil) != tc.starts {
				t.Errorf("the client starts: %v (%v), want %v", err == nil, err, tc.starts)
			}
			run(tc.works)
			// It also asks another one if the first has no good consensus.
			if got := len(c.tried()); got > tc.dead+tc.wrong+1 && tc.served == fresh {
				t.Errorf("the client tried %d bridges, but only %d of them do not work", got, tc.dead+tc.wrong)
			}
			for _, b := range n.bridges {
				b.down.Store(true)
			}
			run(false)

			if !unchanged() {
				t.Error("the client changed its guards")
			}
		})
	}
}

// TestBridgeListChanges checks that a client leaves the bridges alone that the user has
// taken out of the list, also if it had used them.
func TestBridgeListChanges(t *testing.T) {
	n, dir := newBridgeNet(t, 3), t.TempDir()
	for i, b := range n.bridges {
		c := n.client(dir, b.line())
		if err := errors.Join(c.start(nil), c.use()); err != nil {
			t.Errorf("client with bridge %d: %v", i+1, err)
		}
	}
}

// TestBridgesAreRemembered checks that dead bridges cost time only at the first start. Later
// the client begins with the one that worked last.
func TestBridgesAreRemembered(t *testing.T) {
	n, dir := newBridgeNet(t, 4), t.TempDir()
	run := func(use bool) []string {
		c := n.client(dir, n.lines()...)
		if err := c.start(nil); err != nil {
			t.Fatal(err)
		}
		if use {
			if err := c.use(); err != nil {
				t.Fatal(err)
			}
		}
		return c.tried()
	}
	first, second := n.bridges[0], n.bridges[1]
	for _, b := range n.bridges[1:] {
		b.down.Store(true)
	}
	run(false)
	for range 5 {
		if got := run(true); !slices.Equal(got, []string{first.line().Addr.String()}) {
			t.Errorf("a later start tried %q, want only the bridge that worked before", got)
		}
	}
	first.down.Store(true)
	second.down.Store(false)
	if got := run(true); got[0] != first.line().Addr.String() {
		t.Errorf("the client tried %q, want the bridge first that worked before", got)
	}
	for range 5 {
		if got := run(true); !slices.Equal(got, []string{second.line().Addr.String()}) {
			t.Errorf("a later start tried %q, want only the bridge that worked last", got)
		}
	}
}

// TestBridgeIsUsedLikeInCTor checks what a bridge gets from a client: one connection, on
// which the client asks for the descriptor first, without knowing the onion key. The bridge
// has an IPv6 address, which is not in its descriptor.
func TestBridgeIsUsedLikeInCTor(t *testing.T) {
	const descriptor = "/tor/server/authority.z"
	for name, tc := range map[string]struct {
		firstStart bool
		want       []string // the requests, as far as they are always the same
	}{
		"first start":  {true, []string{descriptor, "/tor/status-vote/current/consensus-microdesc", "/tor/micro/d/", descriptor}},
		"second start": {false, []string{descriptor, descriptor}},
	} {
		t.Run(name, func(t *testing.T) {
			n := newBridgeNet(t, 1)
			b := n.bridges[0]
			b.publicAddr = netip.MustParseAddrPort("[2001:db8::1]:443")
			var mu sync.Mutex
			var creates []uint8
			b.onCell = func(_ int32, c cell.Cell) bool {
				mu.Lock()
				defer mu.Unlock()
				if cmd := c.Command(); cmd == cell.CmdCreate2 || cmd == cell.CmdCreateFast {
					creates = append(creates, cmd)
				}
				return false
			}
			var cached *directory.Consensus
			if !tc.firstStart {
				cached = n.cached(n.consensus[0], true)
			}
			c := n.client(t.TempDir(), n.lines()...)
			c.links.Dial = func(string) (net.Conn, error) { return net.Dial("tcp", b.ln.Addr().String()) }
			if err := c.start(cached); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for range 10 {
				wg.Go(func() {
					if err := c.use(); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()

			setClockAt(t, time.Now(), descriptorAge)
			for range 2 {
				if _, err := c.selectFirstHop(c.currentConsensus()); err != nil {
					t.Fatal(err)
				}
			}
			if got := n.waitForRequests(b, len(tc.want)); !slices.EqualFunc(got, tc.want, strings.HasPrefix) {
				t.Errorf("the client asked the bridge for %q, want %q", got, tc.want)
			}
			mu.Lock()
			defer mu.Unlock()
			if creates[0] != cell.CmdCreateFast || slices.Contains(creates[1:], cell.CmdCreateFast) {
				t.Errorf("the client created circuits with the cells %v, want CREATE_FAST for the first one only", creates)
			}
			if got := b.conns.Load(); got != 1 {
				t.Errorf("the client made %d connections, want 1", got)
			}
		})
	}
}

// TestBridgeDescriptor checks when the client asks for the descriptor of a bridge, and that
// circuits only wait for it if there is none yet.
func TestBridgeDescriptor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const takes = 5 * time.Second
		var answer *directory.Relay // nil if the bridge sends none
		var asked atomic.Int32
		b := new(bridgeHop)
		fetch := func(*directory.Relay) (*directory.Relay, error) {
			asked.Add(1)
			time.Sleep(takes)
			if answer == nil {
				return nil, errors.New("no descriptor")
			}
			return answer, nil
		}
		// circuits checks what several of them get that are built at the same time.
		circuits := func(when string, want *directory.Relay, wait time.Duration, wantAsked int32) {
			t.Helper()
			var wg sync.WaitGroup
			for range 3 {
				wg.Go(func() {
					start := time.Now()
					got, err := b.descriptor(fetch)
					if got != want || (err == nil) != (want != nil) || time.Since(start) != wait {
						t.Errorf("%s: got %p (%v) after %v, want %p after %v", when, got, err, time.Since(start), want, wait)
					}
				})
			}
			wg.Wait()
			time.Sleep(takes) // The client may have asked without waiting
			synctest.Wait()
			if got := asked.Load(); got != wantAsked {
				t.Errorf("%s: the client has asked %d times, want %d", when, got, wantAsked)
			}
		}
		first, second := new(directory.Relay), new(directory.Relay)
		circuits("the bridge sends none", nil, takes, 1)
		answer = first
		circuits("it sends one", first, takes, 2)
		circuits("soon after that", first, 0, 2)
		time.Sleep(descriptorAge)
		answer = nil
		circuits("the first is old, and it sends none", first, 0, 3)
		circuits("soon after that", first, 0, 3)
		time.Sleep(descriptorAge)
		answer = second
		circuits("the first is old, and it sends another", first, 0, 4)
		circuits("soon after that", second, 0, 4)
	})
}

// TestBridgeKeys checks what the client concludes from circuits that worked or did not, also
// if it has got another key since they were begun.
func TestBridgeKeys(t *testing.T) {
	former, latest := new(directory.Relay), new(directory.Relay)
	b := &bridgeHop{relay: latest}
	b.created(former)
	if b.refused(latest) || b.relay != latest {
		t.Error("the bridge does not take the key that it has just sent, and the client gets it again instead of blaming the bridge")
	}
	if !b.refused(former) || b.relay != latest {
		t.Error("the bridge does not take its former key, and the client blames it or gets the latest one again")
	}
	b.created(latest)
	if !b.refused(latest) || b.relay != nil {
		t.Error("the bridge no longer takes its key, and the client does not get the next one")
	}
}

// TestBridgeWithWrongDescriptor checks that a client turns to another bridge if the first one
// does not send its own descriptor, also when it needs nothing else from it at the start.
func TestBridgeWithWrongDescriptor(t *testing.T) {
	n := newBridgeNet(t, 2)
	n.wrong = 1
	c := n.client(t.TempDir(), n.lines()...)
	if c.guards.DueBridges()[0].Addr != n.bridges[0].line().Addr {
		slices.Reverse(n.bridges) // so that the one which the client tries first is wrong
	}
	if err := errors.Join(c.start(n.cached(n.consensus[0], true)), c.use()); err != nil {
		t.Error(err)
	}
	if got := len(c.tried()); got != 2 {
		t.Errorf("the client tried %d bridges, want 2", got)
	}
}

// TestBridgeChangesOnionKey checks that a client goes on with a bridge that has another
// onion key than its descriptor said, and does not turn to another bridge. But it does if
// the bridge goes on sending the old descriptor.
func TestBridgeChangesOnionKey(t *testing.T) {
	n := newBridgeNet(t, 2)
	c := n.client(t.TempDir(), n.lines()...)
	if err := errors.Join(c.start(nil), c.use()); err != nil {
		t.Fatal(err)
	}
	used, other := n.bridges[0], n.bridges[1]
	if used.conns.Load() == 0 {
		used, other = other, used
	}
	for _, restart := range []bool{true, false, true} { // which ends the connection too
		used.changeOnionKey()
		if restart {
			c.dropLinks()
		}
		if err := c.use(); err != nil {
			t.Fatal(err)
		}
	}
	if got := other.conns.Load(); got != 0 {
		t.Errorf("the client made %d connections to the other bridge", got)
	}

	used.keyMu.Lock()
	used.ntorPriv = make([]byte, 32)
	_, _ = rand.Read(used.ntorPriv)
	used.keyMu.Unlock()
	_ = c.use() // It takes more attempts than there are for one circuit
	if err := c.use(); err != nil {
		t.Errorf("the client does not turn to the other bridge: %v", err)
	}
	if got := other.conns.Load(); got != 1 {
		t.Errorf("the client made %d connections to the other bridge, want 1", got)
	}
}

// dropLinks closes the client's connections to its bridges.
func (c *bridgeClient) dropLinks() {
	c.t.Helper()
	for _, b := range c.bridges {
		c.mu.Lock()
		connected := slices.Contains(c.dialed, b.line.Addr.String())
		c.mu.Unlock()
		if !connected {
			continue
		}
		share, err := b.openLink(&c.links, testLogger())
		if err != nil {
			c.t.Fatal(err)
		}
		_ = share.Link.Close()
		share.Release()
	}
}

// TestBridgeIdentity checks that a client uses no relay but the one in the line. If the line
// does not say who it is, it is the first one that answers.
func TestBridgeIdentity(t *testing.T) {
	n := newBridgeNet(t, 2)
	wrong := n.bridges[0].line()
	wrong.Identity[19] ^= 1
	c := n.client(t.TempDir(), wrong)
	if err := c.start(nil); err == nil {
		t.Error("the client uses a relay that has another fingerprint than the line")
	}
	if got := n.requestsTo(n.bridges[0]); len(got) > 0 {
		t.Errorf("the client asked that relay for %q", got)
	}

	anybody := n.bridges[0].line()
	anybody.Identity = [20]byte{}
	c = n.client(t.TempDir(), anybody)
	now := n.bridges[0]
	c.links.Dial = func(addr string) (net.Conn, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.dialed = append(c.dialed, addr)
		return net.Dial("tcp", now.ln.Addr().String())
	}
	if err := errors.Join(c.start(nil), c.use()); err != nil {
		t.Fatal(err)
	}
	if got := len(c.dialed); got != 1 {
		t.Errorf("the client made %d connections to a bridge that it did not know, want 1", got)
	}
	c.dropLinks()
	now = n.bridges[1]
	if err := c.use(); err == nil {
		t.Error("the client uses another relay at the address of its bridge")
	}
	now = n.bridges[0]
	for _, b := range c.bridges {
		if share, err := b.openLink(&c.links, testLogger()); err != nil {
			t.Errorf("the client does not go back to its bridge: %v", err)
		} else {
			share.Release()
		}
	}
}

// TestPathAvoidsBridge checks that the other relays of a circuit are not in the family or
// the network of the bridge.
func TestPathAvoidsBridge(t *testing.T) {
	n := newBridgeNet(t, 1)
	c := n.client(t.TempDir(), n.lines()...)
	if err := c.start(nil); err != nil {
		t.Fatal(err)
	}
	b := c.bridges[n.bridges[0].line().Addr]
	relay := *b.relay
	relay.FamilyIDs = []string{"ed25519:family4", "ed25519:family5", "ed25519:family8"} // two of the four exits, and another
	relay.Address = "10.6.0.99"                                                         // in the network of another exit
	b.relay = &relay
	middles, exits := make(map[string]bool), make(map[string]bool)
	for range 300 {
		_, rest, err := c.selectOrdinaryPath(func(consensus *directory.Consensus, guard *directory.Relay) (*directory.Relay, error) {
			return selectExit(consensus, 80, guard)
		})
		if err != nil {
			t.Fatal(err)
		}
		middles[rest[0].Nickname], exits[rest[1].Nickname] = true, true
	}
	if len(exits) != 1 || !exits["relay7"] {
		t.Errorf("the circuits end at %v, want relay7 only", exits)
	}
	for _, name := range []string{"relay4", "relay5", "relay6", "relay8"} {
		if middles[name] {
			t.Errorf("%s is on a path with the bridge", name)
		}
	}
	if len(middles) != 7 {
		t.Errorf("the circuits go through %v, want the 7 others", middles)
	}
}

// TestDialOnlyBridges checks what keeps the client from connecting to anything else, should
// a part of it try to.
func TestDialOnlyBridges(t *testing.T) {
	bridge, other := newLoopbackRelay(t), newLoopbackRelay(t)
	n := &bridgeNet{t: t}
	c := n.client(t.TempDir(), bridge.line())
	guard := &directory.Relay{Address: "127.0.0.1", ORPort: other.line().Addr.Port(), Identity: other.identity, Ed25519ID: [32]byte(other.edID), HasNtorKey: true}
	for name, connect := range map[string]func() error{
		"guard": func() error {
			_, err := c.createFirstHop(&pathselect.FirstHop{Relay: guard, Addr: other.line().Addr})
			return err
		},
		"authority": func() error {
			auth := &directory.DirAuthority{Address: guard.Address, ORPort: guard.ORPort, Fingerprint: guard.Identity}
			_, _, err := directory.BootstrapCircuit(auth, false, c.logger)
			return err
		},
	} {
		if err := connect(); err == nil || !strings.Contains(err.Error(), "not a bridge") {
			t.Errorf("connecting to the %s: %v, want an error that it is not a bridge", name, err)
		}
	}
	if got := other.conns.Load(); got != 0 {
		t.Errorf("the client made %d connections to a relay that is not its bridge", got)
	}
	if got := len(c.dialed); got != 2 {
		t.Errorf("the other tests would have noticed %d of 2 attempts", got)
	}
	c.dialed = nil
	if _, err := c.fetchDescriptor(bridge.line().Addr, nil); err == nil || bridge.conns.Load() != 1 {
		t.Errorf("%d connections to the bridge, want 1", bridge.conns.Load())
	}
}

// TestBridgesAreSecret checks that neither the logs nor errors say which bridges the user
// has, whether they work or not.
func TestBridgesAreSecret(t *testing.T) {
	n := newBridgeNet(t, 5)
	lines := n.lines()
	_ = n.bridges[0].ln.Close()
	n.bridges[1].down.Store(true)
	lines[2].Identity[0] ^= 1
	lines[3].Identity = [20]byte{}
	t.Cleanup(func() { bridgeNames.Store(nil) })

	for i, line := range lines {
		bridgeNames.Store(hideBridges(lines[i : i+1]))
		var errs []error
		normal, debug := captureLogs(t, func(logger *slog.Logger) {
			saved := slog.Default()
			slog.SetDefault(logger)
			defer slog.SetDefault(saved)
			c := n.client(t.TempDir(), line)
			c.logger, c.guards.Logger = logger, logger
			err := c.start(nil)
			if works := i >= 3; (err == nil) != works {
				t.Errorf("client with bridge %d starts: %v", i+1, err)
			} else if works {
				if err := c.use(); err != nil {
					t.Error(err)
				}
			}
			n.bridges[i].down.Store(true)
			for range 2 {
				_, more := fetchConsensus(c.circuitBuilder, c.cache)
				err = errors.Join(err, more)
			}
			errs = append(errs, err, fmt.Errorf("lines: %v %+v %s", lines, line, line))
			// Such an error names the addresses at both ends.
			logger.Warn("failed", "error", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("reset"),
				Source: &net.TCPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 50000}, Addr: net.TCPAddrFromAddrPort(line.Addr)})
		})
		for name, text := range map[string]string{"output": normal, "debug log": debug, "errors": hideOwnAddress(fmt.Sprint(errs))} {
			b := n.bridges[i]
			for what, secret := range map[string]string{
				"address":              line.Addr.String(),
				"RSA identity":         fmt.Sprintf("%x", b.identity[:4]),
				"identity of the line": fmt.Sprintf("%x", lines[2].Identity[:4]),
				"Ed25519 identity":     fmt.Sprintf("%x", b.edID[:4]),
				"same in base64":       base64.StdEncoding.EncodeToString(b.edID)[:8],
				"onion key":            fmt.Sprintf("%x", b.ntorPub[:4]),
			} {
				if strings.Contains(strings.ToLower(text), strings.ToLower(secret)) {
					t.Errorf("the %s: has the %s of bridge %d, %s:\n%s", name, what, i+1, secret, text)
				}
			}
			if name != "errors" && !strings.Contains(text, "bridge 1") {
				t.Errorf("the %s does not mention the bridge:\n%s", name, text)
			}
		}
	}
}

func TestHideBridges(t *testing.T) {
	const fingerprint = "4352E58420E68F5E40BADE7FADDFCC63A84E4D2B"
	var lines []bridge.Line
	for _, text := range []string{"192.0.2.77:44", "192.0.2.77:4435", "[2001:db8::77]:443 " + fingerprint, "127.0.0.1:9001", "192.0.2.77:44"} {
		line, err := bridge.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	const text = "a:192.0.2.77:44, b:192.0.2.77:4435, c:192.0.2.77: [2001:db8::77]:443, 2001:db8::77 127.0.0.1:9001 127.0.0.1:9050 "
	got := hideBridges(lines).Replace(text + fingerprint + " " + strings.ToLower(fingerprint))
	const want = "a:[bridge 5], b:[bridge 2], c:[bridge 5]: [bridge 3], [bridge 3] [bridge 4] 127.0.0.1:9050 [bridge 3] [bridge 3]"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// TestBridgeFlags checks what the flags accept, and that mistakes are found without telling
// what is in the line.
func TestBridgeFlags(t *testing.T) {
	saved := flag.CommandLine
	t.Cleanup(func() { flag.CommandLine = saved })
	const fingerprint = "4352E58420E68F5E40BADE7FADDFCC63A84E4D2B"
	file := func(text string) string {
		name := filepath.Join(t.TempDir(), "bridges")
		if err := os.WriteFile(name, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	for _, tc := range []struct {
		args []string
		want []string // the addresses, or what the error says
		ok   bool
	}{
		{nil, nil, true},
		{[]string{"-bridge", "192.0.2.77:443 " + fingerprint}, []string{"192.0.2.77:443"}, true},
		{[]string{"-bridge=[2001:db8::77]:1", "-bridge-file", file("# mine\n192.0.2.77:2\n\nobfs4 192.0.2.77:3 cert=a\n"), "-bridge", "192.0.2.77:4"},
			[]string{"[2001:db8::77]:1", "192.0.2.77:2", "192.0.2.77:3", "192.0.2.77:4"}, true},
		{[]string{"-bridge", "192.0.2.77:443 " + fingerprint + "77"}, []string{"invalid bridge line: ", "40 digits"}, false},
		{[]string{"-bridge", "192.0.2.77:443", "-bridge", "bridge77.example.com:443"}, []string{"invalid bridge line: ", "not an IP address"}, false},
		{[]string{"-bridge", ""}, []string{"invalid bridge line: ", "no address"}, false},
		{[]string{"-bridge", "obfs4", "192.0.2.77:443", fingerprint}, []string{"quotes"}, false},
		{[]string{"-bridge", "192.0.2.77:443", fingerprint}, []string{"quotes"}, false},
		{[]string{"-bridge-file", ""}, []string{"cannot read the bridges"}, false},
		{[]string{"-bridge-file", "/nonexistent/file"}, []string{"cannot read the bridges"}, false},
		{[]string{"-bridge-file", file("# none yet\n")}, []string{"file with bridges: ", "none"}, false},
		{[]string{"-bridge-file", file("192.0.2.77:1\n192.0.2.77:x\n")}, []string{"file with bridges: ", "line 2"}, false},
		{[]string{"-debug-log", "log", "-bridge=192.0.2.77:443"}, []string{"192.0.2.77:443"}, true},
		{[]string{"-debug-log", "-bridge=192.0.2.77:443 " + fingerprint}, []string{"value of -debug-log is missing"}, false},
		{[]string{"-debug-log", "-bridge-file=" + file("192.0.2.77:443\n")}, []string{"value of -debug-log is missing"}, false},
		{[]string{"-debug-log", "--", "-bridge=192.0.2.77:443"}, []string{"value of -debug-log is missing"}, false},
		{[]string{"-debug-log", "-bridge=192.0.2.77:443", "-debug-log", "log"}, []string{"option for bridges was not understood"}, false},
		{[]string{"-debug-log", "\u2013bridge=192.0.2.77:443"}, []string{"option for bridges was not understood"}, false},
		{[]string{"-debug-log", "\u2014Bridge-file=77", "-bridge", "192.0.2.77:443"}, []string{"option for bridges was not understood"}, false},
		{[]string{"\u2212bridge=192.0.2.77:443"}, []string{"option for bridges was not understood"}, false},
		{[]string{"-debug-log", "\uff0dbridge-file=77"}, []string{"option for bridges was not understood"}, false},
		{[]string{"-debug-log", "\u2e3a\u2212bridge\u2010file=77"}, []string{"option for bridges was not understood"}, false},
		{[]string{"-debug-log", "bridge-file=77"}, []string{"option for bridges was not understood"}, false},
		{[]string{"-debug-log", "Bridge=192.0.2.77:443", "-bridge", "192.0.2.77:443"}, []string{"option for bridges was not understood"}, false},
		{[]string{"-debug-log", "bridge.log"}, nil, true},
		{[]string{"-debug-log", "bridge", "-bridge", "192.0.2.77:443"}, []string{"192.0.2.77:443"}, true},
	} {
		var usage bytes.Buffer
		flag.CommandLine = flag.NewFlagSet("tor-client", flag.ContinueOnError)
		flag.CommandLine.SetOutput(&usage)
		flag.String("debug-log", "", "")
		read := bridgeFlags()
		if err := flag.CommandLine.Parse(tc.args); err != nil {
			t.Errorf("%q: %v", tc.args, err)
		}
		lines, err := read(tc.args)
		if !tc.ok {
			if err == nil {
				t.Errorf("%q: no error, but %d bridges", tc.args, len(lines))
				continue
			}
			for _, part := range tc.want {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("%q: %q does not say %q", tc.args, err, part)
				}
			}
			if text := usage.String() + err.Error(); strings.Contains(text, "77") || strings.Contains(text, fingerprint) {
				t.Errorf("%q: the error tells which bridge it is: %s", tc.args, text)
			}
			continue
		}
		var got []string
		for _, line := range lines {
			got = append(got, line.Addr.String())
		}
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%q: got bridges %q (%v), want %q", tc.args, got, err, tc.want)
		}
	}
}

// TestUseBridges checks which lines the client uses, and what it says about the others.
func TestUseBridges(t *testing.T) {
	const says, a, b = " have the same address", "192.0.2.77:1", "192.0.2.77:2"
	for _, tc := range []struct {
		programs transports
		lines    []string
		want     []string // by which name the client uses which address
		says     string
	}{
		{nil, nil, nil, ""},
		{nil, []string{a, b}, []string{"bridge 1 " + a, "bridge 2 " + b}, ""},
		{nil, []string{"obfs4 " + a + " cert=a", b}, []string{"bridge 2 " + b}, "bridge 1 is not used: it needs the pluggable transport obfs4"},
		{nil, []string{"obfs4 " + a + " cert=a", "snowflake " + b}, nil, "bridge 2 is not used: it needs the pluggable transport snowflake"},
		{nil, []string{a, a}, []string{"bridge 2 " + a}, ""},
		{nil, []string{a, a + " 4352E58420E68F5E40BADE7FADDFCC63A84E4D2B"}, []string{"bridge 2 " + a}, "bridge 1 and bridge 2" + says},
		{transports{"x": "/x"}, []string{"x " + a, b}, []string{"bridge 1 " + a, "bridge 2 " + b}, ""},
		{transports{"x": "/x"}, []string{"y " + a, b}, []string{"bridge 2 " + b}, "bridge 1 is not used"},
		{transports{"x": "/x"}, []string{"x " + a, a}, []string{"bridge 1 " + a}, "bridge 2 is not used: another line has the same address with"},
		{transports{"x": "/x"}, []string{a, "x " + a, b}, []string{"bridge 2 " + a, "bridge 3 " + b}, "bridge 1 is not used: another line has the same address with"},
		{nil, []string{"x " + a, a, b}, []string{"bridge 3 " + b}, "bridge 2 is not used: another line has the same address with"},
		{transports{"x": "/x", "y": "/x"}, []string{"x " + a, "y " + a}, []string{"bridge 2 " + a}, "bridge 1 and bridge 2" + says},
		{transports{"x": "/x"}, []string{"X " + a}, []string{"bridge 1 " + a}, ""},
		{transports{"x": "/x"}, nil, nil, ""},
	} {
		var log logBuffer
		cb := newCircuitBuilder(slog.New(slog.NewTextHandler(&log, nil)))
		cb.guards.Dir = t.TempDir()
		restore := outgoing.Replace(nil)
		err := cb.useBridges(parseLines(t, tc.lines), tc.programs, false)
		restore()
		said := log.String() // before the programs are started, which do not exist
		var got []string
		for addr, b := range cb.bridges {
			got = append(got, b.name+" "+addr.String())
			if b.program != nil {
				b.program.Close()
			}
		}
		slices.Sort(got)
		if wantErr := len(tc.lines)+len(tc.programs) > 0 && len(tc.want) == 0; !slices.Equal(got, tc.want) || (err != nil) != wantErr {
			t.Errorf("%v, %q: the client uses %q (%v), want %q", tc.programs, tc.lines, got, err, tc.want)
		}
		if tc.says == "" && strings.Contains(said, "bridge") || !strings.Contains(said, tc.says) {
			t.Errorf("%q: the client says %q, want %q", tc.lines, said, tc.says)
		}
	}
}

// TestBridgeIsRetried checks that the only bridge may be tried again when the client makes its
// next attempt to start. That comes soon at first.
func TestBridgeIsRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cb := newCircuitBuilder(testLogger())
		addr := netip.MustParseAddrPort("192.0.2.77:1")
		cb.bridges, cb.guards.Bridges = bridges{addr: {}}, []netip.AddrPort{addr}
		var waits []time.Duration
		for start := time.Now(); len(waits) < 10; time.Sleep(waits[len(waits)-1]) {
			due := cb.guards.DueBridges()
			if len(due) != 1 {
				t.Fatalf("%d bridges are due after waiting for %v, want 1", len(due), waits)
			}
			cb.guards.Failed(due[0], time.Now())
			waits = append(waits, cb.startRetry(time.Since(start)))
		}
		if waits[0] != time.Second || !slices.IsSorted(waits) || waits[9] != 10*time.Second {
			t.Errorf("the client waits for %v, want one second at first and 10 at last", waits)
		}
	})
}

// TestForgottenBridges checks that a client that has used bridges connects to Tor directly
// only if the user says so.
func TestForgottenBridges(t *testing.T) {
	dir := t.TempDir()
	use := func(lines []bridge.Line, programs transports, noBridges bool) error {
		cb := newCircuitBuilder(testLogger())
		cb.guards.Dir = dir
		defer outgoing.Replace(nil)()
		err := cb.useBridges(lines, programs, noBridges)
		if len(lines) > 0 && err == nil {
			_, err = cb.guards.Select(&directory.Consensus{}, nil) // The client has not even connected then
		}
		return err
	}
	lines, programs := []bridge.Line{{Addr: netip.MustParseAddrPort("192.0.2.77:443")}}, transports{"x": "/x"}
	guards := filepath.Join(dir, "guards.json")
	if err := os.WriteFile(guards, []byte("guards"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		step      string
		lines     []bridge.Line
		programs  transports
		noBridges bool
		says      string
	}{
		{"never used any", nil, nil, false, ""},
		{"only a transport", nil, programs, false, "of no use without bridges"},
		{"not needed", nil, nil, true, ""},
		{"first use", lines, nil, false, ""},
		{"forgotten", nil, nil, false, "-no-bridges"},
		{"still forgotten", nil, nil, false, "-no-bridges"},
		{"both", lines, nil, true, "together"},
		{"both, with a transport", nil, programs, true, "together"},
		{"still not without", nil, nil, false, "-no-bridges"},
		{"again", lines, nil, false, ""},
		{"no longer needed", nil, nil, true, ""},
		{"later", nil, nil, false, ""},
	} {
		err := use(tc.lines, tc.programs, tc.noBridges)
		if (err != nil) != (tc.says != "") || err != nil && !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: got error %v, want %q", tc.step, err, tc.says)
		}
	}
	if text, err := os.ReadFile(guards); string(text) != "guards" {
		t.Errorf("the file with the guards has changed: %q (%v)", text, err)
	}
}

// TestBridgesCannotBeRemembered checks that the user is told if the client will not notice at
// the next start that the bridges have been forgotten.
func TestBridgesCannotBeRemembered(t *testing.T) {
	readOnly := t.TempDir()
	if err := os.Chmod(readOnly, 0500); err != nil {
		t.Fatal(err)
	}
	canWrite := os.WriteFile(filepath.Join(readOnly, "file"), nil, 0600) == nil // on Windows, or as root
	for _, tc := range []struct {
		name, dir string
		lines     []bridge.Line
		warns     bool
	}{
		{"there is no home directory", "", parseLines(t, []string{"192.0.2.77:443"}), true},
		{"the directory is read-only", readOnly, parseLines(t, []string{"192.0.2.77:443"}), !canWrite},
		{"all is well", t.TempDir(), parseLines(t, []string{"192.0.2.77:443"}), false},
		{"there are no bridges", "", nil, false},
	} {
		var log logBuffer
		cb := newCircuitBuilder(slog.New(slog.NewTextHandler(&log, nil)))
		cb.guards.Dir, cb.guards.Logger = tc.dir, testLogger()
		restore := outgoing.Replace(nil)
		err := cb.useBridges(tc.lines, nil, false)
		restore()
		if said := log.String(); err != nil || strings.Contains(said, "cannot remember that this client uses bridges") != tc.warns {
			t.Errorf("%s: %v, and the client says %q", tc.name, err, said)
		}
	}
}

// TestBridgesDecideAboutNetwork checks that the client is online if there is a route to one of
// its bridges, wherever those are, and offline if there is none. It never waits for IPv4.
func TestBridgesDecideAboutNetwork(t *testing.T) {
	const noRoute, overIPv4, overIPv6 = "[fe80::1]:9", "127.0.0.1:9", "[::1]:9"
	hasRoute := func(addr string) bool {
		from, _ := routeFrom(netip.MustParseAddrPort(addr))
		return from.IsValid()
	}
	hasAny := hasRoute(noRoute) // Windows says so, although it takes a zone to connect there
	for _, tc := range []struct {
		lines  []string
		online bool
	}{
		{[]string{noRoute}, hasAny},
		{[]string{overIPv4}, true},
		{[]string{noRoute, overIPv4}, true},
		{[]string{noRoute, overIPv6}, hasAny || hasRoute(overIPv6)},
	} {
		var lines []bridge.Line
		for _, addr := range tc.lines {
			lines = append(lines, bridge.Line{Addr: netip.MustParseAddrPort(addr)})
		}
		cb := newCircuitBuilder(testLogger())
		restore := outgoing.Replace(nil)
		if err := cb.useBridges(lines, nil, false); err != nil {
			t.Fatal(err)
		}
		restore()
		if got := cb.network.online(); got != tc.online || cb.network.waiting || cb.network.overIPv6() {
			t.Errorf("%q: the client is online: %v, waits for IPv4: %v; want %v and false", tc.lines, got, cb.network.waiting, tc.online)
		}
	}

	// The address of a bridge with a pluggable transport can be a placeholder.
	placeholder, direct := netip.MustParseAddrPort(noRoute), &bridgeHop{}
	transport := &bridgeHop{program: new(pt.Program)}
	for _, there := range []network{noNetwork, onlyIPv4, onlyIPv6, bothIPs} {
		if got, want := (bridges{placeholder: transport}).haveRoute(there.routes), hasAny || there != noNetwork; got != want {
			t.Errorf("with a transport, on a network with %+v: the client has a route: %v, want %v", there, got, want)
		}
		if got := (bridges{placeholder: direct}).haveRoute(there.routes); got != hasAny {
			t.Errorf("without a transport, on a network with %+v: the client has a route: %v, want %v", there, got, hasAny)
		}
	}
}

// TestAdviceIsRight checks that the client does not say that no bridge works before all have
// been tried, or if one works.
func TestAdviceIsRight(t *testing.T) {
	failure := errors.New("failure")
	silent := func(c *bridgeClient, when string) {
		t.Helper()
		if err := c.withAdvice(failure); err != failure {
			t.Errorf("%s, but the client says %q", when, err)
		}
	}
	silent(&bridgeClient{circuitBuilder: newCircuitBuilder(testLogger())}, "there are no bridges")

	n := newBridgeNet(t, 2)
	c := n.client(t.TempDir(), n.lines()...)
	if err := errors.Join(c.start(nil), c.use()); err != nil {
		t.Fatal(err)
	}
	silent(c, "a bridge works")

	c = n.client(t.TempDir(), n.lines()...)
	servers, hops := c.directServers(), c.guards.DueBridges()
	c.guards.Failed(hops[0], time.Now())
	silent(c, "one bridge has failed and the other was not tried")
	c.guards.Failed(hops[1], time.Now())
	if err := c.withAdvice(failure); err == failure || !errors.Is(err, failure) {
		t.Errorf("both bridges have failed, but the client says %q", err)
	}
	if err := c.withAdvice(nil); err != nil {
		t.Errorf("nothing went wrong, but the client says %q", err)
	}
	if _, closer, err := servers[0].connect(); err != nil {
		t.Error(err)
	} else {
		_ = closer.Close()
	}
	silent(c, "a bridge works again")
}

// TestAdviceWithoutBridges checks that the user learns what to do when no bridge works, at
// the start and later.
func TestAdviceWithoutBridges(t *testing.T) {
	const advice, link = "none of the bridges works", "https://bridges.torproject.org"
	n := newBridgeNet(t, 2)
	for _, b := range n.bridges {
		_ = b.ln.Close()
	}
	c := n.client(t.TempDir(), n.lines()...)
	if text := notReady(c.start(nil), false, time.Minute, time.Minute); !strings.Contains(text, advice) || !strings.Contains(text, link) {
		t.Errorf("no bridge works at the start, but the client says %q", text)
	}

	output, _ := captureLogs(t, func(logger *slog.Logger) {
		c = n.client(t.TempDir(), n.lines()...)
		c.logger = logger
		if err := c.start(n.cached(n.consensus[0], true)); err != nil {
			t.Error(err)
		}
		if err := c.use(); err == nil {
			t.Error("circuits work without a bridge")
		}
	})
	if !strings.Contains(output, advice) || !strings.Contains(output, link) {
		t.Errorf("circuits fail as no bridge works, but the client says %q", output)
	}
}

// TestProgramWithBridges runs the program itself from its first start on, in another process:
// with bridges that are all dead, and with one that works until the consensus has been
// refreshed. It must not try to connect to anything else or say which bridges it has.
func TestProgramWithBridges(t *testing.T) {
	if file := os.Getenv(childVariable); file != "" {
		trustBridgeNet()
		outgoing.Replace(func(*net.Dialer, string) (net.Conn, error) { // until main replaces it
			fmt.Println(goesAround)
			return nil, errors.New(goesAround)
		})
		os.Args = []string{"tor-client", "-socks-addr", "127.0.0.1:0", "-debug-log", file + ".log", "-bridge-file", file}
		if lines, _ := os.ReadFile(file); strings.HasPrefix(string(lines), "fake ") {
			self, _ := os.Executable()
			os.Args = append(os.Args, "-transport", "fake="+self)
		}
		main()
		return
	}

	dead := newBridgeNet(t, 2)
	for _, b := range dead.bridges {
		_ = b.ln.Close()
	}
	dead.run(func(line string) bool { return strings.Contains(line, "Not ready: none of the bridges works") })

	n, proxy := newBridgeNet(t, 2), ""
	first, second := n.bridges[0], n.bridges[1]
	first.down.Store(true)
	n.publish(n.consensusFrom(time.Now().Add(-4*time.Second), 2*time.Second), n.consensusFrom(time.Now(), time.Hour))
	n.run(func(line string) bool {
		if _, addr, ok := strings.Cut(line, "--socks5-hostname "); ok {
			proxy, _, _ = strings.Cut(addr, " ")
			echoThrough(t, proxy)
		}
		if !strings.Contains(line, "consensus refreshed") {
			return false
		}
		echoThrough(t, proxy)
		return true
	})
	if got := second.conns.Load(); got != 1 {
		t.Errorf("the program made %d connections to the bridge that works, want 1", got)
	}
}

// childVariable has the name of the file with the bridges for TestProgramWithBridges in the
// other process. goesAround is what that prints if it connects to anything before it has them.
const childVariable, goesAround = "TOR_CLIENT_TEST_BRIDGES", "connecting to something else"

// run runs the program with the bridges until done returns true for a line of its output.
func (n *bridgeNet) run(done func(line string) bool) {
	n.t.Helper()
	all := n.outputOf(done)
	if strings.Contains(all, goesAround) || strings.Contains(all, "something else than a bridge") {
		n.t.Errorf("the program tried to connect to something else than its bridges:\n%s", all)
	}
	for _, line := range n.lines() {
		if strings.Contains(all, line.Addr.String()) || strings.Contains(strings.ToLower(all), fmt.Sprintf("%x", line.Identity)) {
			n.t.Errorf("the program says which bridges it has:\n%s", all)
		}
	}
}

// outputOf is run without the checks. It returns the output and the debug log.
func (n *bridgeNet) outputOf(done func(line string) bool) string {
	n.t.Helper()
	dir := n.t.TempDir()
	file := filepath.Join(dir, "bridges")
	var output strings.Builder
	texts := n.withTransport
	if texts == nil {
		for _, line := range n.lines() {
			texts = append(texts, fmt.Sprintf("%s %x", line.Addr, line.Identity))
		}
	}
	if err := os.WriteFile(file, []byte(strings.Join(texts, "\n")), 0600); err != nil {
		n.t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProgramWithBridges$")
	cmd.Env = append(os.Environ(), childVariable+"="+file, "HOME="+dir, "USERPROFILE="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		n.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		n.t.Fatal(err)
	}
	timeout := time.AfterFunc(time.Minute, func() { _ = cmd.Process.Kill() })
	finished := false
	for lines := bufio.NewScanner(out); lines.Scan(); {
		output.WriteString(lines.Text() + "\n")
		if !finished && done(lines.Text()) {
			finished = true
			_ = cmd.Process.Kill()
		}
	}
	_ = cmd.Wait()
	timeout.Stop()
	debug, err := os.ReadFile(file + ".log")
	if err != nil {
		n.t.Error(err)
	}
	if !finished {
		n.t.Errorf("the program ended too early. Its output:\n%s%s", output.String(), debug)
	}
	return output.String() + string(debug)
}

// echoThrough sends something through the SOCKS proxy to a server that sends it back.
func echoThrough(t *testing.T, proxy string) {
	t.Helper()
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Error(err)
		return
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	for _, step := range []struct {
		send   string
		expect string
		length int // of the whole answer
	}{
		{"\x05\x01\x00", "\x05\x00", 2},
		{"\x05\x01\x00\x03\x0bexample.com\x00\x50", "\x05\x00", 10},
		{"hello", "hello", 5},
	} {
		answer := make([]byte, step.length)
		_, _ = io.WriteString(conn, step.send)
		if _, err := io.ReadFull(conn, answer); err != nil || !strings.HasPrefix(string(answer), step.expect) {
			t.Errorf("sent %q through the proxy, got %q, %v", step.send, answer, err)
			return
		}
	}
}
