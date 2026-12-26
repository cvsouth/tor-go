package onion

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/link"
)

// clientTest is a Client for one simulated service.
type clientTest struct {
	*testing.T
	*Client
	svc       *simService
	network   *simNet
	consensus *directory.Consensus
}

// testClient runs f with fake time, and checks that nothing is left open.
func testClient(t *testing.T, intros int, f func(c *clientTest)) {
	synctest.Test(t, func(t *testing.T) {
		c := &clientTest{T: t}
		c.svc, c.network, c.consensus = simulateIntros(t, intros)
		c.Client = NewClient(c.network, func() *directory.Consensus { return c.consensus }, simLogger)
		f(c)
		time.Sleep(circuitReuse + circuitLinger)
		c.checkOpen(0)
	})
}

func (c *clientTest) connect(isolation string) io.ReadWriteCloser {
	c.Helper()
	conn, err := c.Connect(c.svc.addr, 80, isolation)
	if err != nil {
		c.Fatalf("Connect: %v", err)
	}
	synctest.Wait()
	return conn
}

// checkWorks sends a message, which the service returns.
func (c *clientTest) checkWorks(conn io.ReadWriter, message string) {
	c.Helper()
	got := make([]byte, len(message))
	if _, err := conn.Write([]byte(message)); err != nil {
		c.Errorf("Write: %v", err)
	} else if _, err := io.ReadFull(conn, got); err != nil || string(got) != message {
		c.Errorf("the service returned %q, %v; want %q", got, err, message)
	}
}

// checkNetwork checks how many introductions the service got and how many
// descriptors the HSDirs served.
func (c *clientTest) checkNetwork(intros, hsdirs int) {
	c.Helper()
	synctest.Wait()
	c.network.mu.Lock()
	defer c.network.mu.Unlock()
	if len(c.network.intros) != intros || c.network.hsdirs != hsdirs {
		c.Errorf("%d introductions and %d descriptor fetches, want %d and %d",
			len(c.network.intros), c.network.hsdirs, intros, hsdirs)
	}
}

func (c *clientTest) checkOpen(want int) {
	c.Helper()
	synctest.Wait()
	if n := c.network.openCircuits(); n != want {
		c.Errorf("%d circuits open, want %d", n, want)
	}
}

func TestClientSharesCircuit(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		var wg sync.WaitGroup
		for i := range 30 {
			addr := c.svc.addr
			if i%2 == 1 { // Other ways to write the same address
				addr = "www." + strings.ToUpper(addr)
			}
			wg.Go(func() {
				conn, err := c.Connect(addr, 80, "")
				if err != nil {
					t.Errorf("Connect: %v", err)
					return
				}
				c.checkWorks(conn, fmt.Sprintf("message %d", i))
				_ = conn.Close()
			})
		}
		wg.Wait()
		c.checkNetwork(1, 1)
		c.checkOpen(1)

		conn := c.connect("") // The circuit is still there without streams
		c.checkWorks(conn, "later")
		_ = conn.Close()
		c.checkNetwork(1, 1)
	})
}

// TestClientIsolation checks that streams with different tokens share nothing
// that the service or an HSDir could see.
func TestClientIsolation(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		for i, isolation := range []string{"", "a", "b"} {
			for range 2 {
				conn := c.connect(isolation)
				c.checkWorks(conn, isolation+"!")
				defer func() { _ = conn.Close() }()
			}
			c.checkNetwork(i+1, i+1)
			c.checkOpen(i + 1)
		}
	})
}

func TestClientReplacesOldCircuit(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		first := c.connect("")
		for range 3 {
			time.Sleep(circuitReuse - time.Second)
			_ = c.connect("").Close() // Starts the time again
		}
		c.checkNetwork(1, 1)

		time.Sleep(circuitReuse)
		second := c.connect("")
		c.checkNetwork(2, 1)
		c.checkWorks(first, "a stream on the old circuit")
		c.checkWorks(second, "a stream on the new one")
		c.checkOpen(2)

		_ = first.Close()
		time.Sleep(circuitLinger + time.Second)
		c.checkOpen(1)
		_ = second.Close()
	})
}

// TestClientUnusedCircuit checks when a circuit is closed that had one stream.
func TestClientUnusedCircuit(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		_ = c.connect("").Close()
		time.Sleep(circuitReuse - time.Second)
		c.checkOpen(1)
		time.Sleep(circuitLinger + 2*time.Second)
		c.checkOpen(0)

		_ = c.connect("").Close()
		c.checkNetwork(2, 1) // The descriptor is still good
	})
}

func TestClientReplacesDeadCircuit(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		first := c.connect("")
		c.network.destroyCircuits()
		second := c.connect("")
		c.checkNetwork(2, 1)
		c.checkWorks(second, "hello")
		if _, err := first.Read(make([]byte, 1)); err == nil {
			t.Error("read from a stream on the dead circuit")
		}
		_ = first.Close()
		c.checkOpen(1)
		_ = second.Close()

		// Without streams, nobody else would notice.
		c.network.destroyCircuits()
		c.checkOpen(0)
	})
}

// TestClientClosesOldCircuit checks that a circuit that takes no more streams
// stays open if the data of any of its streams may still be on its way, and is
// closed at once otherwise.
func TestClientClosesOldCircuit(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		c.network.respond = func(p *simPeer, m simMessage) { p.send(circuit.RelayEnd, m.streamID, []byte{6}) }
		end := func(conn io.ReadWriteCloser) { // by the service
			_, _ = conn.Write([]byte("bye"))
			if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
				t.Errorf("Read: %v", err)
			}
			_ = conn.Close()
		}

		first, second := c.connect(""), c.connect("")
		time.Sleep(circuitReuse)
		_ = first.Close()
		end(second)
		c.checkOpen(1)
		time.Sleep(circuitLinger + time.Second)
		c.checkOpen(0)

		first, second = c.connect(""), c.connect("")
		time.Sleep(circuitReuse)
		end(first)
		_ = first.Close() // Must not count the second stream as closed
		c.checkOpen(1)
		end(second)
		c.checkOpen(0)
	})
}

// TestClientSilentLink checks that no more streams go on a circuit whose link has
// stopped delivering anything. The circuit may still recover.
// closeTest is a clientTest that checks that the client does nothing on the network
// after Close, except on the streams that are open.
type closeTest struct {
	*clientTest
	closed atomic.Bool
}

func testClose(t *testing.T, f func(c *closeTest)) {
	testClient(t, 3, func(ct *clientTest) {
		c := &closeTest{clientTest: ct}
		c.network.build = func(string) error {
			if c.closed.Load() {
				t.Error("a circuit is built after Close")
			}
			return nil
		}
		c.network.begin = func(int) uint8 {
			if c.closed.Load() {
				t.Error("a stream is opened after Close")
			}
			return circuit.RelayConnected
		}
		f(c)

		c.close() // Again
		for range 10 {
			if _, err := c.Connect(c.svc.addr, 80, ""); !errors.Is(err, net.ErrClosed) {
				t.Errorf("Connect after Close: %v, want net.ErrClosed", err)
			}
		}
		time.Sleep(connectTimeout) // In case an attempt goes on without a caller
	})
}

func (c *closeTest) close() {
	c.closed.Store(true)
	c.Close()
}

func TestClientClose(t *testing.T) {
	t.Run("idle circuits", func(t *testing.T) {
		testClose(t, func(c *closeTest) {
			_ = c.connect("").Close()
			_ = c.connect("other").Close()
			time.Sleep(circuitLinger)
			c.checkOpen(2)
			c.close()
			c.checkOpen(0)
		})
	})
	t.Run("end of an upload", func(t *testing.T) {
		testClose(t, func(c *closeTest) {
			_ = c.connect("").Close()
			c.close()
			time.Sleep(circuitLinger - time.Second)
			c.checkOpen(1)
			time.Sleep(2 * time.Second)
			c.checkOpen(0)
		})
	})
	t.Run("open stream", func(t *testing.T) {
		testClose(t, func(c *closeTest) {
			conn := c.connect("")
			c.close()
			for range 10 { // The circuit could take another stream
				_, _ = c.Connect(c.svc.addr, 80, "")
			}
			time.Sleep(2 * circuitReuse)
			c.checkWorks(conn, "still here")
			_ = conn.Close()
			time.Sleep(circuitLinger + time.Second)
			c.checkOpen(0)
		})
	})

	connecting := func(t *testing.T, prepare func(n *simNet)) {
		testClose(t, func(c *closeTest) {
			prepare(c.network)
			var closed time.Time
			time.AfterFunc(time.Second, func() {
				closed = time.Now()
				c.close()
			})
			_, err := c.Connect(c.svc.addr, 80, "")
			if !errors.Is(err, net.ErrClosed) || !time.Now().Equal(closed) {
				t.Errorf("Connect ended %v after Close with %v, want net.ErrClosed at once", time.Since(closed), err)
			}
			time.Sleep(connectTimeout) // A build that has begun cannot be interrupted
			c.checkOpen(0)
		})
	}
	t.Run("circuit is being built", func(t *testing.T) {
		connecting(t, func(n *simNet) {
			check := n.build
			n.build = func(addr string) error {
				_ = check(addr)
				time.Sleep(targetTimeout / 2)
				return nil
			}
		})
	})
	t.Run("stream is being opened", func(t *testing.T) {
		connecting(t, func(n *simNet) { n.begin = func(int) uint8 { return 0 } })
	})
}

func TestClientSilentLink(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		first := c.connect("")
		r, w := io.Pipe()
		silent := link.NewTestLink(cell.NewReader(bufio.NewReader(r)), cell.NewWriter(io.Discard))
		silent.Watch(simLogger)
		silent.StartReadLoop()
		first.(*onionStream).Circuit.Link = silent
		silent.ExpectAnswer()
		<-silent.Silent()

		start := time.Now()
		second := c.connect("")
		if took := time.Since(start); took != 0 {
			t.Errorf("connecting took %v", took)
		}
		c.checkWorks(second, "hello")
		c.checkNetwork(2, 1)
		c.checkOpen(2)
		_ = cell.NewWriter(w).WriteCell(cell.NewFixedCell(0, cell.CmdPadding)) // It recovers
		_ = first.Close()
		_ = second.Close()
		_ = w.Close()
	})
}

// TestClientSupersededCircuit checks that a circuit which is not to get new streams gets none,
// that those it has go on, and that it is closed after them.
func TestClientSupersededCircuit(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		first := c.connect("")
		first.(*onionStream).Circuit.Superseded = func() bool { return true }
		second := c.connect("")
		if n := len(c.network.begins); n != 2 {
			t.Errorf("%d BEGIN messages, want 2", n)
		}
		c.checkWorks(first, "a stream on the old circuit")
		c.checkWorks(second, "a stream on the new one")
		c.checkNetwork(2, 1)
		c.checkOpen(2)
		_ = first.Close()
		time.Sleep(circuitLinger + time.Second)
		c.checkOpen(1)

		// It is closed at once if it has no streams, and has had none for some time.
		_ = second.Close()
		time.Sleep(circuitLinger + time.Second)
		second.(*onionStream).Circuit.Superseded = func() bool { return true }
		third := c.connect("")
		c.checkOpen(1)
		_ = third.Close()
	})
}

// TestClientSilentCircuit checks that a circuit on which the service does not
// answer is given no more streams.
func TestClientSilentCircuit(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		c.network.begin = func(n int) uint8 {
			if n == 2 || n > 3 {
				return 0
			}
			return circuit.RelayConnected
		}
		first := c.connect("")
		second := c.connect("") // Tried on both circuits
		c.checkNetwork(2, 1)
		c.checkWorks(first, "first")
		c.checkWorks(second, "second")

		// Only one more try, or this would go on until the timeout.
		if _, err := c.Connect(c.svc.addr, 80, ""); err == nil {
			t.Error("connected although the service did not answer")
		}
		c.checkNetwork(3, 1)
		if n := len(c.network.begins); n != 5 {
			t.Errorf("%d BEGIN messages, want 5", n)
		}
		_ = first.Close()
		_ = second.Close()
	})
}

// TestClientSlowService checks how long the client waits for a service that is slow to
// answer: on the first circuit until there is still time for another, then to the end.
func TestClientSlowService(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		var took []time.Duration
		start := time.Now()
		c.network.begin = func(int) uint8 {
			c.network.mu.Lock()
			defer c.network.mu.Unlock()
			took = append(took, time.Since(start))
			return 0
		}
		if _, err := c.Connect(c.svc.addr, 80, ""); err == nil {
			t.Error("connected although the service did not answer")
		}
		c.network.mu.Lock()
		defer c.network.mu.Unlock()
		if len(took) != 2 || took[0] != 0 || took[1] != beginTimeout || time.Since(start) != connectTimeout {
			t.Errorf("asked after %v, gave up after %v; want %v and %v", took, time.Since(start), []time.Duration{0, beginTimeout}, connectTimeout)
		}
	})
}

// TestClientGivesUp checks that a connection whose time is up while it waits for the
// service's answer does not start anything new, and leaves the circuit to others.
func TestClientGivesUp(t *testing.T) {
	const wait = 10 * time.Second // for the answer
	giveUp := func(c *clientTest) {
		c.network.build = func(addr string) error {
			if addr == "" {
				time.Sleep(connectTimeout - wait)
			}
			return nil
		}
		c.network.begin = func(n int) uint8 {
			if n == 1 {
				return 0
			}
			return circuit.RelayConnected
		}
		start := time.Now()
		if _, err := c.Connect(c.svc.addr, 80, ""); err == nil {
			t.Error("connected although the service did not answer")
		}
		if took := time.Since(start); took != connectTimeout {
			t.Errorf("gave up after %v, want %v", took, connectTimeout)
		}
	}
	t.Run("circuit still in use", func(t *testing.T) {
		testClient(t, 3, func(c *clientTest) {
			giveUp(c)
			_ = c.connect("").Close()
			c.checkNetwork(1, 1)
		})
	})
	t.Run("circuit dropped by another connection", func(t *testing.T) {
		testClient(t, 3, func(c *clientTest) {
			time.AfterFunc(connectTimeout-wait/2, func() {
				c.mu.Lock()
				circ := c.services[serviceKey{pubkey: [32]byte(c.svc.identity.Public().(ed25519.PublicKey))}].circuit
				c.mu.Unlock()
				c.retire(circ)
			})
			giveUp(c)
			time.Sleep(connectTimeout)
			c.checkNetwork(1, 1)
		})
	})
}

// TestClientRefusedStream checks that the circuit stays in use if the service
// refuses one stream, as it does for a port that it does not serve.
func TestClientRefusedStream(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		c.network.begin = func(n int) uint8 {
			if n == 2 {
				return circuit.RelayEnd
			}
			return circuit.RelayConnected
		}
		_ = c.connect("").Close()
		if _, err := c.Connect(c.svc.addr, 81, ""); err == nil {
			t.Error("connected to a port that the service refused")
		}
		_ = c.connect("").Close()
		c.checkNetwork(1, 1)
		if n := len(c.network.begins); n != 3 {
			t.Errorf("%d BEGIN messages, want 3", n)
		}
	})
}

// TestClientRefetchesDescriptor checks what happens when the introduction points
// in the descriptor that the client has are gone.
func TestClientRefetchesDescriptor(t *testing.T) {
	testClient(t, 6, func(c *clientTest) {
		_ = c.connect("").Close()
		c.svc.revision--
		older := c.svc.descriptor(t)
		c.network.destroyCircuits()
		synctest.Wait()

		gone := 0
		c.network.build = func(addr string) error {
			if strings.HasPrefix(addr, "192.0.2.") {
				gone++
				return errors.New("no answer")
			}
			return nil
		}
		c.svc.revision += 2
		c.svc.intros = []simIntro{newSimIntro(t, "203.0.113.1")}
		c.network.hsdir = func(n int) string {
			if n == 2 {
				return older // This HSDir missed the last two
			}
			return c.svc.descriptor(t)
		}
		conn := c.connect("")
		c.checkWorks(conn, "hello")
		_ = conn.Close()
		c.checkNetwork(2, 3)
		if want := maxIntroAttempts / 2; gone != want {
			t.Errorf("tried %d of the old introduction points, want %d", gone, want)
		}

		// And from here on, the new descriptor is used.
		c.network.destroyCircuits()
		synctest.Wait()
		_ = c.connect("").Close()
		c.checkNetwork(3, 3)
	})
}

// TestClientNewTimePeriod checks that the client does not use a descriptor in the
// time period after its own.
func TestClientNewTimePeriod(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		_ = c.connect("").Close()
		c.network.destroyCircuits()
		synctest.Wait()

		next := *c.consensus
		next.ValidAfter = next.ValidAfter.Add(defaultTimePeriodLength * time.Minute)
		c.consensus = &next
		c.svc.enterPeriod(t, TimePeriodFromConsensus(&next), defaultTimePeriodLength)
		_ = c.connect("").Close()
		c.checkNetwork(2, 2)
	})
}

// TestClientFailure checks that connections that wait for the same circuit all
// get its error, and that the next one tries again.
func TestClientFailure(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		c.network.build = func(string) error {
			time.Sleep(time.Second)
			return errors.New("no answer")
		}
		var wg sync.WaitGroup
		for range 5 {
			wg.Go(func() {
				if _, err := c.Connect(c.svc.addr, 80, ""); err == nil {
					t.Error("connected without a circuit")
				}
			})
		}
		wg.Wait()
		if n, most := c.circuits(), len(c.consensus.Relays); n > most {
			t.Errorf("tried to build %d circuits, want at most one for each of %d HSDirs", n, most)
		}
		if len(c.services) != 0 {
			t.Error("the client remembers a service that it did not reach")
		}

		c.network.build = nil
		_ = c.connect("").Close()
	})
}

// TestClientSaysWhy checks that the error says why there was no connection when the time is up.
func TestClientSaysWhy(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		c.network.build = func(string) error { return fmt.Errorf("%w: no network", ErrNoEntry) }
		start := time.Now()
		_, err := c.Connect(c.svc.addr, 80, "")
		if err == nil || !strings.Contains(err.Error(), "gave up after 1m50s") || !strings.Contains(err.Error(), "no network") {
			t.Errorf("got the error %v, want the reason", err)
		}
		if took := time.Since(start); took != connectTimeout {
			t.Errorf("gave up after %v, want %v", took, connectTimeout)
		}
	})
}

// TestClientLimits checks that many connections, each with a circuit of its own,
// do not have too many circuits built or left open.
func TestClientLimits(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		var mu sync.Mutex
		building, most := 0, 0
		c.network.build = func(string) error {
			mu.Lock()
			building++
			most = max(most, building)
			mu.Unlock()
			time.Sleep(time.Second)
			mu.Lock()
			building--
			mu.Unlock()
			return nil
		}
		const conns = maxUnused + maxLingering + 20
		var wg sync.WaitGroup
		for i := range conns {
			wg.Go(func() {
				conn, err := c.Connect(c.svc.addr, 80, fmt.Sprint(i))
				if err != nil {
					t.Errorf("Connect: %v", err)
					return
				}
				_ = conn.Close()
			})
		}
		wg.Wait()
		if most != maxBuilds {
			t.Errorf("built %d circuits at the same time, want %d", most, maxBuilds)
		}
		c.checkOpen(maxUnused + maxLingering)
		if n := len(c.services); n != maxUnused {
			t.Errorf("remembers %d services, want %d", n, maxUnused)
		}
		time.Sleep(circuitLinger)
		c.checkOpen(maxUnused)

		// Those used last are kept.
		c.checkNetwork(conns, conns)
		_ = c.connect(fmt.Sprint(conns)).Close()
		_ = c.connect(fmt.Sprint(conns)).Close()
		c.checkNetwork(conns+1, conns+1)
		if n := len(c.services); n != maxUnused {
			t.Errorf("remembers %d services, want %d", n, maxUnused)
		}
	})
}

// TestClientKeepsServicesInUse checks that the limit on unused services leaves
// those with open streams alone.
func TestClientKeepsServicesInUse(t *testing.T) {
	testClient(t, 1, func(c *clientTest) {
		var conns []io.ReadWriteCloser
		for i := range maxUnused + 5 {
			conns = append(conns, c.connect(fmt.Sprint(i)))
		}
		for i, conn := range conns {
			c.checkWorks(conn, "hello")
			_ = c.connect(fmt.Sprint(i)).Close()
		}
		c.checkNetwork(len(conns), len(conns))
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
}

// TestClientLogsNoSecrets checks that the log does not tell which services were
// visited, or the credentials that an isolation token is made from.
func TestClientLogsNoSecrets(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		var log bytes.Buffer
		c.logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
		const isolation = "hunter2"
		_ = c.connect(isolation).Close()
		_ = c.connect(isolation).Close()
		c.network.destroyCircuits()
		synctest.Wait()
		_ = c.connect(isolation).Close()
		if strings.Contains(log.String(), "level=INFO") {
			t.Errorf("normal visits are logged above debug level:\n%s", log.String())
		}
		c.network.destroyCircuits()
		synctest.Wait()
		c.network.introduce = func(int) simDelivery { return simRefused }
		_, err := c.Connect(c.svc.addr, 80, isolation)
		if err == nil {
			t.Error("connected although every introduction was refused")
		}
		synctest.Wait()

		text := fmt.Sprint(log.String(), err)
		if !strings.Contains(text, "fetching the descriptor again") {
			t.Errorf("the log does not cover all steps:\n%s", text)
		}
		pubkey, _ := DecodeOnion(c.svc.addr)
		for _, secret := range [][]byte{pubkey[:], c.svc.blinded[:]} {
			for _, s := range []string{hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret)[:40], fmt.Sprintf("%d", secret)} {
				if strings.Contains(strings.ToLower(text), strings.ToLower(s)) {
					t.Errorf("the log contains %s", s)
				}
			}
		}
		relays := []string{"10.1.0.", "192.0.2.", "10.9.9.9"} // HSDirs, introduction and rendezvous points
		for _, s := range append(relays, strings.TrimSuffix(c.svc.addr, ".onion"), isolation) {
			if strings.Contains(text, s) {
				t.Errorf("the log contains %s", s)
			}
		}
	})
}
