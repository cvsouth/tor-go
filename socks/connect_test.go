package socks

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/link"
	"github.com/cvsouth/tor-go/stream"
)

// plain is a cipher that does nothing, so that the fake exits need no keys.
type plain struct{}

func (plain) XORKeyStream(dst, src []byte) { copy(dst, src) }

// fakeExit is the relay side of a one-hop circuit. It is the circuit's writer
// and its cell reader.
type fakeExit struct {
	network *fakeNetwork
	number  int // in the order of building
	circ    *circuit.Circuit
	digest  hash.Hash // of what it sends
	toUs    chan cell.Cell
	mu      sync.Mutex
	closed  bool // toUs is closed
}

func (e *fakeExit) ReadCell() (cell.Cell, error) {
	if c, ok := <-e.toUs; ok {
		return c, nil
	}
	return nil, io.EOF
}

func (e *fakeExit) Write(p []byte) (int, error) {
	for b := range slices.Chunk(bytes.Clone(p), cell.FixedCellLen) {
		e.receive(b)
	}
	return len(p), nil
}

func (e *fakeExit) receive(c cell.Cell) {
	if c.Command() == cell.CmdDestroy {
		e.Close()
		return
	}
	b := c.Payload()
	streamID := binary.BigEndian.Uint16(b[3:])
	data := b[11 : 11+int(binary.BigEndian.Uint16(b[9:]))]
	e.network.receive(e, b[0], streamID, data)
}

func (e *fakeExit) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.closed {
		e.closed = true
		close(e.toUs)
	}
}

// send sends the client a relay message.
func (e *fakeExit) send(cmd uint8, streamID uint16, data []byte) {
	c := cell.NewFixedCell(e.circ.ID, cell.CmdRelay)
	b := c.Payload()
	b[0] = cmd
	binary.BigEndian.PutUint16(b[3:], streamID)
	binary.BigEndian.PutUint16(b[9:], uint16(len(data)))
	copy(b[11:], data)

	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.closed {
		e.digest.Write(b)
		copy(b[5:9], e.digest.Sum(nil))
		e.toUs <- c
	}
}

type begin struct {
	exit   int
	target string
}

// fakeNetwork builds circuits to fake exits and records what those are asked.
type fakeNetwork struct {
	// connect says what exit number n does with a connection to target: a
	// RELAY_END reason, 0 to accept it, or one of the constants below.
	connect func(n int, target string) int
	// resolve returns the body of exit number n's answer to RESOLVE, nil for none.
	resolve func(n int, name string) []byte
	// respond, if not nil, replaces the usual response to "GET\n".
	respond func(e *fakeExit, streamID uint16)

	mu       sync.Mutex
	built    int
	allows   map[int]func(port uint16) bool // policies of the exits, by number, if they have any
	begins   []begin
	received []byte        // stream data from clients
	ended    chan struct{} // receives a value for each RELAY_END from clients
}

const (
	destroyCircuit = -1
	sendNonsense   = -2 // answer something that is neither yes nor no
	noAnswer       = -3
	answerLate     = -4 // accept it, but only after lateAnswer
)

const lateAnswer = 12 * time.Second

func newFakeNetwork(connect func(n int, target string) int) *fakeNetwork {
	return &fakeNetwork{connect: connect, ended: make(chan struct{}, 100)}
}

func (n *fakeNetwork) Build() (*circuit.Circuit, io.Closer, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.built++
	e := &fakeExit{network: n, number: n.built, digest: sha1.New(), toUs: make(chan cell.Cell, 1000)}
	e.circ = circuit.NewTestCircuit(0x80000000|uint32(n.built), e)
	e.circ.Link = &link.Link{Writer: cell.NewWriter(e)}
	e.circ.AddHop(circuit.NewHop(plain{}, plain{}, sha1.New(), sha1.New()))
	e.circ.StartReadLoop()
	return e.circ, nil, nil
}

func (n *fakeNetwork) receive(e *fakeExit, cmd uint8, streamID uint16, data []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch cmd {
	case circuit.RelayBegin:
		target := string(data[:bytes.IndexByte(data, 0)])
		n.begins = append(n.begins, begin{e.number, target})
		switch reason := n.connect(e.number, target); reason {
		case 0:
			e.send(circuit.RelayConnected, streamID, nil)
		case destroyCircuit:
			e.Close()
		case noAnswer:
		case answerLate:
			time.AfterFunc(lateAnswer, func() { e.send(circuit.RelayConnected, streamID, nil) })
		case sendNonsense:
			e.send(circuit.RelaySendMe, streamID, nil)
		default:
			e.send(circuit.RelayEnd, streamID, []byte{byte(reason)})
		}
	case circuit.RelayResolve:
		name := string(data[:bytes.IndexByte(data, 0)])
		n.begins = append(n.begins, begin{e.number, name})
		if answer := n.resolve(e.number, name); answer != nil {
			e.send(circuit.RelayResolved, streamID, answer)
		}
	case circuit.RelayData:
		n.received = append(n.received, data...)
		if !bytes.HasSuffix(n.received, []byte("GET\n")) {
			break
		}
		if n.respond != nil {
			n.respond(e, streamID)
		} else {
			e.send(circuit.RelayData, streamID, []byte("the response"))
			e.send(circuit.RelayEnd, streamID, []byte{6})
		}
	case circuit.RelayEnd:
		n.ended <- struct{}{}
	}
}

// exits returns the numbers of the exits that were asked for target, in order.
func (n *fakeNetwork) exits(target string) []int {
	n.mu.Lock()
	defer n.mu.Unlock()
	var exits []int
	for _, b := range n.begins {
		if b.target == target {
			exits = append(exits, b.exit)
		}
	}
	return exits
}

// startProxy runs a SOCKS server on the fake network and returns its address.
func startProxy(t *testing.T, n circpool.CircuitBuilder, config circpool.PoolConfig) string {
	t.Helper()
	return startServer(t, n, config, &Server{})
}

// startServer is startProxy for a server that already has some of its fields set.
func startServer(t *testing.T, n circpool.CircuitBuilder, config circpool.PoolConfig, s *Server) string {
	t.Helper()
	pool := circpool.NewPool(n, config)
	s.Logger, s.Assigner = slog.New(slog.DiscardHandler), circpool.NewAssigner(pool)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = s.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-served
		pool.Close()
	})
	return ln.Addr().String()
}

// login is a username and password to send to the proxy.
type login struct{ username, password string }

// connect asks the proxy for a connection, with credentials unless auth is nil.
// It returns the connection and the SOCKS reply.
func connect(t *testing.T, proxy string, auth *login, host string, port uint16) (*net.TCPConn, byte) {
	t.Helper()
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	exchange := func(request []byte, replyLen int) []byte {
		t.Helper()
		if _, err := conn.Write(request); err != nil {
			t.Fatalf("write: %v", err)
		}
		reply := make([]byte, replyLen)
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatalf("no reply from the proxy: %v", err)
		}
		return reply
	}
	if auth == nil {
		if r := exchange([]byte{5, 1, 0}, 2); r[1] != 0 {
			t.Fatalf("proxy chose method %d", r[1])
		}
	} else {
		if r := exchange([]byte{5, 2, 0, 2}, 2); r[1] != 2 {
			t.Fatalf("proxy chose method %d for a client with credentials", r[1])
		}
		if r := exchange(authRequest(auth.username, auth.password), 2); r[1] != 0 {
			t.Fatalf("proxy refused the credentials: %d", r[1])
		}
	}
	request := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	reply := exchange(binary.BigEndian.AppendUint16(request, port), 10)
	return conn.(*net.TCPConn), reply[1]
}

func authRequest(username, password string) []byte {
	b := append([]byte{1, byte(len(username))}, username...)
	return append(append(b, byte(len(password))), password...)
}

func acceptAll(int, string) int { return 0 }

func TestCredentialsIsolateStreams(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	// One pool circuit, so that streams would share if they were allowed to.
	proxy := startProxy(t, n, circpool.PoolConfig{Size: 1})

	exitFor := func(auth *login, host string) int {
		t.Helper()
		before := len(n.exits(host + ":80"))
		if _, reply := connect(t, proxy, auth, host, 80); reply != 0 {
			t.Fatalf("connect as %v: reply %d", auth, reply)
		}
		return n.exits(host + ":80")[before]
	}

	seen := make(map[int]string)
	for _, group := range []struct {
		name string
		auth *login
	}{
		{"none", nil},
		{"alice", &login{"alice", "1"}},
		{"alice with another password", &login{"alice", "2"}},
		{"bob", &login{"bob", "1"}},
		{"empty", &login{"", ""}},
		{"extended", &login{"<torS0X>0", "1"}},
		{"extended with another password", &login{"<torS0X>0", "2"}},
	} {
		exit := exitFor(group.auth, "a.example")
		if other, ok := seen[exit]; ok {
			t.Errorf("%q and %q share a circuit", group.name, other)
		}
		seen[exit] = group.name
		if again := exitFor(group.auth, "a.example"); again != exit {
			t.Errorf("%q was moved to another circuit", group.name)
		}
		if elsewhere := exitFor(group.auth, "b.example"); elsewhere != exit {
			t.Errorf("%q is on several circuits", group.name)
		}
	}
}

// TestOnionDialer checks that the code that connects to onion services learns which
// connections it must keep apart.
func TestOnionDialer(t *testing.T) {
	requests := make(chan circpool.Request, 1)
	proxy := startServer(t, newFakeNetwork(acceptAll), circpool.PoolConfig{Size: 1}, &Server{
		OnionDialer: func(req circpool.Request) (io.ReadWriteCloser, error) {
			requests <- req
			_, remote := net.Pipe()
			return remote, nil
		},
		OnionHandler: func(string, uint16) (io.ReadWriteCloser, error) {
			t.Error("the handler was used instead of the dialer")
			return nil, fmt.Errorf("refused")
		},
	})
	dial := func(auth *login) circpool.Request {
		t.Helper()
		if _, reply := connect(t, proxy, auth, "name.onion.", 81); reply != 0 {
			t.Fatalf("connect as %v: reply %d", auth, reply)
		}
		return <-requests
	}

	if req := dial(nil); req.Host != "name.onion" || req.Port != 81 || req.Isolation != "" {
		t.Errorf("without credentials: %+v", req)
	}
	alice := dial(&login{"alice", "1"}).Isolation
	if alice == "" || alice != dial(&login{"alice", "1"}).Isolation {
		t.Errorf("isolation %q is not the same for the same credentials", alice)
	}
	if bob := dial(&login{"bob", "1"}).Isolation; bob == "" || bob == alice {
		t.Errorf("alice has isolation %q and bob %q", alice, bob)
	}
}

func TestIsolationToken(t *testing.T) {
	seen := make(map[string]login)
	for _, l := range []login{
		{"", ""}, {"a", ""}, {"", "a"}, {"a", "b"}, {"ab", ""}, {`a" "b`, ""}, {"a", `b" "`},
		{"\xff", ""}, {"\xfe", ""}, {`\xff`, ""}, {"0", "a"},
		{"<torS0X>0", ""}, {"<torS0X>0", "a"}, {"<tors0x>0", "a"},
	} {
		token, err := isolationToken(l.username, l.password)
		if err != nil || token == "" {
			t.Errorf("%q: token %q, error %v", l, token, err)
		}
		if other, ok := seen[token]; ok {
			t.Errorf("%q and %q have the same token", l, other)
		}
		seen[token] = l
	}
	for _, username := range []string{"<torS0X>", "<torS0X>0abc", "<torS0X>1", "<torS0X>1abc", "<torS0X>9"} {
		if _, err := isolationToken(username, "123"); err == nil {
			t.Errorf("%q was accepted", username)
		}
	}
}

func TestHandshakeWithCredentials(t *testing.T) {
	for _, tt := range []struct {
		name       string
		methods    []byte
		request    []byte
		wantMethod byte
		wantStatus byte
		wantToken  bool
	}{
		{"only user/pass offered", []byte{2}, authRequest("u", "p"), 2, 0, true},
		{"unsupported extension", []byte{0, 2}, authRequest("<torS0X>9", "p"), 2, 1, false},
		{"no credentials offered", []byte{1, 0}, nil, 0, 0, false},
		{"nothing supported offered", []byte{1}, nil, 0xFF, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer func() { _ = client.Close() }()
			_ = client.SetDeadline(time.Now().Add(5 * time.Second))
			s := &Server{Assigner: &circpool.Assigner{}}
			type result struct {
				token string
				err   error
			}
			got := make(chan result, 1)
			go func() {
				token, err := s.doHandshake(server)
				got <- result{token, err}
			}()

			_, _ = client.Write(append([]byte{5, byte(len(tt.methods))}, tt.methods...))
			reply := make([]byte, 2)
			_, _ = io.ReadFull(client, reply)
			if reply[1] != tt.wantMethod {
				t.Errorf("server chose method %d, want %d", reply[1], tt.wantMethod)
			}
			if tt.request != nil {
				_, _ = client.Write(tt.request)
				_, _ = io.ReadFull(client, reply)
				if reply[1] != tt.wantStatus {
					t.Errorf("auth status %d, want %d", reply[1], tt.wantStatus)
				}
			}
			r := <-got
			if (r.token != "") != tt.wantToken {
				t.Errorf("isolation token %q", r.token)
			}
			if wantErr := tt.wantMethod == 0xFF || tt.wantStatus != 0; (r.err != nil) != wantErr {
				t.Errorf("error %v, want one: %v", r.err, wantErr)
			}
		})
	}
}

func TestRefusedStreamIsTriedOnAnotherCircuit(t *testing.T) {
	for _, tt := range []struct {
		name   string
		answer int
	}{
		{"miscellaneous", 1},
		{"resolver does not work", 2},
		{"exit policy", 4},
		{"timeout", 7},
		{"no route", 8},
		{"hibernating", 9},
		{"resource limit", 11},
		{"circuit dies", destroyCircuit},
		{"no proper answer", sendNonsense},
	} {
		for _, auth := range []*login{nil, {"alice", "1"}} {
			t.Run(tt.name, func(t *testing.T) {
				var first int // the exit that is asked first does not work
				n := newFakeNetwork(func(exit int, target string) int {
					if first == 0 {
						first = exit
					}
					if exit == first && target == "irc.example:6697" {
						return tt.answer
					}
					return 0
				})
				proxy := startProxy(t, n, circpool.PoolConfig{Size: 2})
				for range 3 {
					if _, reply := connect(t, proxy, auth, "irc.example", 6697); reply != 0 {
						t.Fatalf("reply %d", reply)
					}
				}
				exits := n.exits("irc.example:6697")
				if len(exits) != 4 {
					t.Fatalf("exits asked: %v; want the first once, then another each time", exits)
				}
				for _, e := range exits[1:] {
					if e == exits[0] {
						t.Fatalf("exits asked: %v; went back to the one that refused", exits)
					}
				}
			})
		}
	}
}

func TestRetriesAreLimited(t *testing.T) {
	for _, tt := range []struct {
		name   string
		reason int
		asked  int
		reply  byte
	}{
		{"every exit refuses", 4, maxAttempts, replyNotAllowed},
		{"destination refuses", 3, 1, replyRefused},
		{"host does not exist", 2, maxAttempts, replyHostUnreachable},
		{"destination does not answer", 7, maxAttempts, replyExpired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newFakeNetwork(func(int, string) int { return tt.reason })
			proxy := startProxy(t, n, circpool.PoolConfig{Size: 2})
			if _, reply := connect(t, proxy, nil, "a.example", 25); reply != tt.reply {
				t.Errorf("reply %d, want %d", reply, tt.reply)
			}
			if exits := n.exits("a.example:25"); len(exits) != tt.asked {
				t.Errorf("exits asked: %v, want %d", exits, tt.asked)
			}
		})
	}
}

// policyNetwork is a fakeNetwork whose exits have policies. Those of circuits built
// for a port allow that port, the others the web. No exit allows port 25.
type policyNetwork struct{ *fakeNetwork }

func (n policyNetwork) HasExit(port uint16) bool { return port != 25 }

func (n policyNetwork) BuildExit(port uint16) (*circuit.Circuit, io.Closer, func(uint16) bool, error) {
	circ, link, err := n.Build()
	allows := func(p uint16) bool { return p == port || port == 0 && (p == 80 || p == 443) }
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.allows == nil {
		n.allows = make(map[int]func(uint16) bool)
	}
	n.allows[int(circ.ID&^0x80000000)] = allows // Build may have been called again since
	return circ, link, allows, err
}

func TestExitIsChosenByPort(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	proxy := startProxy(t, policyNetwork{n}, circpool.PoolConfig{Size: 2})
	for _, user := range []*login{nil, {"alice", ""}, {"bob", ""}} {
		for _, port := range []uint16{443, 22, 6697, 80, 22} {
			if _, reply := connect(t, proxy, user, "a.example", port); reply != 0 {
				t.Errorf("port %d: reply %d", port, reply)
			}
		}
		if _, reply := connect(t, proxy, user, "a.example", 25); reply != 2 {
			t.Errorf("port 25: reply %d, want 2 (not allowed)", reply)
		}
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.begins) != 15 {
		t.Errorf("exits were asked for %d connections, want 15", len(n.begins))
	}
	for _, b := range n.begins {
		_, port, _ := net.SplitHostPort(b.target)
		if p, _ := strconv.Atoi(port); !n.allows[b.exit](uint16(p)) {
			t.Errorf("exit %d was asked for %s, which its policy does not allow", b.exit, b.target)
		}
	}
}

func TestExitsThatResolveNoNamesAreGivenUp(t *testing.T) {
	for _, auth := range []*login{nil, {"alice", "1"}} {
		// The first three exits cannot resolve any name, so a stream that is tried on
		// all of the pool's circuits finds none that works.
		n := newFakeNetwork(func(exit int, _ string) int {
			if exit <= 3 {
				return 2
			}
			return 0
		})
		proxy := startProxy(t, n, circpool.PoolConfig{Size: 3})
		failed := 0
		for i := range 12 {
			if _, reply := connect(t, proxy, auth, fmt.Sprintf("host%d.example", i), 443); reply != 0 {
				failed++
			}
		}
		if failed > 3 {
			t.Errorf("credentials %v: %d of 12 hosts failed, though most exits work", auth, failed)
		}
	}
}

func TestExitIsBlamedIfAnotherResolvesTheName(t *testing.T) {
	var first int
	n := newFakeNetwork(func(exit int, _ string) int {
		if first == 0 {
			first = exit
		}
		if exit == first {
			return 2
		}
		return 3 // the destination refuses, so this exit has resolved its name
	})
	proxy := startProxy(t, n, circpool.PoolConfig{Size: 2})
	for range 3 {
		connect(t, proxy, nil, "a.example", 443)
	}
	if exits := n.exits("a.example:443"); len(exits) != 4 {
		t.Errorf("exits asked: %v; want the first once, then another each time", exits)
	}
}

func TestNameThatDoesNotExistMovesNobody(t *testing.T) {
	n := newFakeNetwork(func(_ int, target string) int {
		if strings.HasPrefix(target, "missing.") {
			return 2
		}
		return 0
	})
	proxy := startProxy(t, n, circpool.PoolConfig{Size: 1})
	for _, auth := range []*login{nil, {"alice", "1"}} {
		for range 4 {
			// The hosts come first, so that they are on a circuit they could be
			// moved from.
			for i := range 3 {
				if _, reply := connect(t, proxy, auth, fmt.Sprintf("host%d.example", i), 443); reply != 0 {
					t.Errorf("reply %d for a host that exists", reply)
				}
			}
			if _, reply := connect(t, proxy, auth, "missing.example", 443); reply != 4 {
				t.Errorf("reply %d, want 4", reply)
			}
		}
	}

	seen := make(map[int]bool)
	for i := range 3 {
		for _, exit := range n.exits(fmt.Sprintf("host%d.example:443", i)) {
			seen[exit] = true
		}
	}
	if len(seen) != 2 { // one without credentials, one for alice
		t.Errorf("hosts that exist were reached through exits %v, want two", seen)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.built > 7 { // three for each, and one that is ready
		t.Errorf("built %d circuits for a name that does not exist", n.built)
	}
}

func TestNamesThatDoNotExistMoveNobody(t *testing.T) {
	n := newFakeNetwork(func(_ int, target string) int {
		if strings.HasPrefix(target, "missing") {
			return 2
		}
		return 0
	})
	proxy := startProxy(t, n, circpool.PoolConfig{Size: 1})
	for _, auth := range []*login{nil, {"alice", "1"}} {
		for i := range 8 {
			connect(t, proxy, auth, "good.example", 443)
			connect(t, proxy, auth, fmt.Sprintf("missing%d.example", i), 443)
		}
	}
	exits := n.exits("good.example:443")
	slices.Sort(exits)
	if exits = slices.Compact(exits); len(exits) != 2 { // one without credentials, one for alice
		t.Errorf("a host that exists was reached through exits %v, want two", exits)
	}
}

// TestIPv6AddressNeedsExitThatAllowsIt checks that an exit whose policy refuses IPv6
// addresses is not asked for one, but still used for names.
func TestIPv6AddressNeedsExitThatAllowsIt(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	built := 0
	s := &Server{Logger: slog.New(slog.DiscardHandler), GetCirc: func(string) (*circuit.Circuit, error) {
		circ, _, err := n.Build()
		built++
		allowed := built%2 == 0
		circ.ExitAllowsIPv6 = func(port uint16) bool { return port == 443 && allowed }
		return circ, err
	}}
	for host, want := range map[string]int{"[2001:db8::1]": 2, "a.example": 1, "192.0.2.1": 1} {
		built = 0
		target := host + ":443"
		if _, _, err := s.openStream(context.Background(), circpool.Request{Host: host, Port: 443}, target); err != nil {
			t.Errorf("%s: %v", host, err)
		}
		if exits := n.exits(target); len(exits) != 1 || built != want {
			t.Errorf("%s: %d exits were asked and %d circuits used, want 1 and %d", host, len(exits), built, want)
		}
	}
}

// withoutIPv6 is a network whose exits only allow IPv4.
type withoutIPv6 struct{ *fakeNetwork }

func (n withoutIPv6) Build() (*circuit.Circuit, io.Closer, error) {
	circ, closer, err := n.fakeNetwork.Build()
	circ.ExitAllowsIPv6 = func(uint16) bool { return false }
	return circ, closer, err
}

// TestIPv6DoesNotHideSilence checks that an exit which answers nobody is given up, even if
// an application asks for IPv6 addresses in between. These do not get as far as the exit.
func TestIPv6DoesNotHideSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		silent := 0 // the first exit that is asked
		n := newFakeNetwork(func(exit int, _ string) int {
			if silent == 0 {
				silent = exit
			}
			if exit == silent {
				return noAnswer
			}
			return 0
		})
		s := newServer(t, withoutIPv6{n}, io.Discard)
		for i := range 4 {
			request(s, "alice", fmt.Sprintf("host%d.example", i), 443, 4*time.Second)
			request(s, "alice", fmt.Sprintf("[2001:db8::%d]", i+1), 443, 4*time.Second)
		}
		request(s, "alice", "last.example", 443, 4*time.Second)
		if exits := n.exits("last.example:443"); len(exits) != 1 || exits[0] == silent {
			t.Errorf("exits %v were asked in the end, want one other than %d", exits, silent)
		}
	})
}

func TestRetryWithoutAssigner(t *testing.T) {
	n := newFakeNetwork(func(exit int, _ string) int {
		if exit == 1 {
			return 2
		}
		return 0
	})
	s := &Server{Logger: slog.New(slog.DiscardHandler), GetCirc: func(string) (*circuit.Circuit, error) {
		circ, _, err := n.Build()
		return circ, err
	}}
	if _, _, err := s.openStream(context.Background(), circpool.Request{Host: "a.example", Port: 80}, "a.example:80"); err != nil {
		t.Errorf("the second exit works, but: %v", err)
	}
}

func TestClosesArePassedOnThroughTor(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	proxy := startProxy(t, n, circpool.PoolConfig{Size: 1})

	// The destination closes after its response.
	conn, reply := connect(t, proxy, nil, "a.example", 80)
	if reply != 0 {
		t.Fatalf("reply %d", reply)
	}
	_, _ = conn.Write([]byte("GET\n"))
	if got, err := io.ReadAll(conn); err != nil || string(got) != "the response" {
		t.Errorf("application got %q, %v", got, err)
	}
	if len(n.ended) != 0 {
		t.Error("exit was sent an END for a stream that it had ended itself")
	}

	// The application closes after its upload.
	conn, reply = connect(t, proxy, nil, "a.example", 80)
	if reply != 0 {
		t.Fatalf("reply %d", reply)
	}
	_, _ = conn.Write([]byte("last bytes"))
	_ = conn.Close()
	select {
	case <-n.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("exit was not told that the application closed")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !bytes.HasSuffix(n.received, []byte("last bytes")) {
		t.Errorf("exit received %q before the end", n.received)
	}
}

func TestEndReason(t *testing.T) {
	if _, ok := endReason(errors.New("timeout waiting for RELAY_CONNECTED")); ok {
		t.Error("found a reason in an error without one")
	}
	if r, ok := endReason(fmt.Errorf("stream rejected: %w", &stream.EndError{Reason: 4})); !ok || r != 4 {
		t.Errorf("got %d, %v; want 4", r, ok)
	}
}
