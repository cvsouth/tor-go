package main

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/pathselect"
	"github.com/cvsouth/tor-go/stream"
)

// memConn is one end of a connection in memory. Unlike with net.Pipe, writes do not
// wait for the other end, and data takes a while to arrive.
type memConn struct {
	net.Conn // nil; for the methods that are not used
	in, out  chan memPacket
	rest     []byte // what Read has yet to return of the last packet
	closed   chan struct{}
	close    func()
}

type memPacket struct {
	data []byte
	due  time.Time
}

func newMemConn() (client, server *memConn) {
	a, b, closed := make(chan memPacket, 10000), make(chan memPacket, 10000), make(chan struct{})
	closeBoth := sync.OnceFunc(func() { close(closed) })
	return &memConn{in: a, out: b, closed: closed, close: closeBoth}, &memConn{in: b, out: a, closed: closed, close: closeBoth}
}

func (c *memConn) Read(p []byte) (int, error) {
	if len(c.rest) == 0 {
		select {
		case packet := <-c.in:
			time.Sleep(time.Until(packet.due))
			c.rest = packet.data
		case <-c.closed:
			return 0, io.EOF
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *memConn) Write(p []byte) (int, error) {
	select {
	case c.out <- memPacket{bytes.Clone(p), time.Now().Add(25 * time.Millisecond)}:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *memConn) Close() error                     { c.close(); return nil }
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }

// stallNet is a client with five guards that can stop answering on a link that is open.
// It is for a synctest bubble, so its connections are in memory.
type stallNet struct {
	cb     *circuitBuilder
	relays map[string]*loopbackRelay // the guards by address

	mu     sync.Mutex
	conns  []net.Conn
	opened map[string]time.Time // links by guard and number
	closed bool
	stalls func(guard string, age time.Duration) bool // whether a link of that age gets no answers; never if nil
	late   time.Time                                  // when the relays get what the client sends until then
}

// testWithStallNet runs f in a bubble. The relays are made outside, as they also
// listen on real ports, which would stop the simulated clock.
func testWithStallNet(t *testing.T, f func(t *testing.T, n *stallNet)) {
	relays := make([]*loopbackRelay, 5)
	for i := range relays {
		relays[i] = newLoopbackRelay(t)
		relays[i].ntorPriv, relays[i].ntorPub = relays[0].ntorPriv, relays[0].ntorPub // also of the relays after the guard
	}
	synctest.Test(t, func(t *testing.T) {
		n := &stallNet{cb: relays[0].circuitBuilder(), relays: make(map[string]*loopbackRelay), opened: make(map[string]time.Time)}
		t.Cleanup(func() {
			n.close()
			time.Sleep(time.Minute) // for everything to end, as the clock stops after this
		})
		consensus := n.cb.consensus
		consensus.ValidUntil = time.Now().Add(365 * 24 * time.Hour)
		template := consensus.Relays[0]
		consensus.Relays = consensus.Relays[1:]
		for i, r := range relays {
			guard := template
			guard.Address = fmt.Sprintf("10.%d.0.1", 100+i)
			guard.Identity, guard.Ed25519ID = r.identity, [32]byte(r.edID)
			consensus.Relays = append(consensus.Relays, guard)
			addr := fmt.Sprintf("%s:%d", guard.Address, guard.ORPort)
			n.relays[addr] = r
			r.onCell = func(conn int32, c cell.Cell) bool { return n.onCell(addr, conn, c) }
		}
		n.cb.links.Dial = func(addr string) (net.Conn, error) { return n.dial(t, addr) }
		f(t, n)
	})
}

func (n *stallNet) dial(t *testing.T, addr string) (net.Conn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, net.ErrClosed
	}
	client, server := newMemConn()
	n.conns = append(n.conns, client)
	go func() {
		defer func() { _ = server.Close() }()
		if err := n.relays[addr].serve(server); err != nil {
			t.Errorf("relay: %v", err)
		}
	}()
	return client, nil
}

func (n *stallNet) close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.closed = true
	for _, conn := range n.conns {
		_ = conn.Close()
	}
}

func (n *stallNet) stall(stalls func(guard string, age time.Duration) bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.stalls = stalls
}

// pause is about the client's own connection: nothing gets through for a while, and then
// everything does.
func (n *stallNet) pause(d time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.late = time.Now().Add(d)
}

// onCell is the onCell of all guards.
func (n *stallNet) onCell(guard string, conn int32, c cell.Cell) bool {
	n.mu.Lock()
	late := n.late
	n.mu.Unlock()
	time.Sleep(time.Until(late))

	n.mu.Lock()
	defer n.mu.Unlock()
	link := fmt.Sprint(guard, conn)
	if c.Command() == cell.CmdNetInfo { // the first cell
		n.opened[link] = time.Now()
	}
	return n.stalls != nil && n.stalls(guard, time.Since(n.opened[link]))
}

// request makes a circuit and opens a stream on it. It returns the address of the
// guard, or nothing if that failed.
func (n *stallNet) request() string {
	built, err := n.cb.BuildCircuit(nil)
	if err != nil {
		return ""
	}
	defer func() { _ = built.LinkCloser.Close() }()
	built.Circuit.StartReadLoop()
	s, err := stream.Begin(built.Circuit, "example.com:80")
	if err != nil {
		return ""
	}
	_ = s.Close()
	return built.Circuit.Link.RelayAddr
}

// contacted returns how many guards the client has connected to.
func (n *stallNet) contacted() int {
	count := 0
	for _, r := range n.relays {
		if r.conns.Load() > 0 {
			count++
		}
	}
	return count
}

// TestStallingGuardIsLeft is about a guard that accepts connections and creates
// circuits, but then goes silent, on every new link. The client has to turn to another
// guard, and must not lose much time when it tries the first one again.
func TestStallingGuardIsLeft(t *testing.T) {
	for name, works := range map[string]time.Duration{"after one circuit": 60 * time.Millisecond, "after a few": 5 * time.Second} {
		t.Run(name, func(t *testing.T) {
			testWithStallNet(t, func(t *testing.T, n *stallNet) {
				first := n.request()
				time.Sleep(time.Hour)
				n.stall(func(guard string, age time.Duration) bool { return guard == first && age >= works })

				start := time.Now()
				for guard := ""; guard == "" || guard == first; time.Sleep(time.Second) {
					if guard = n.request(); time.Since(start) > 40*time.Second {
						t.Fatalf("after %v the client still uses the guard", time.Since(start))
					}
				}
				// Each time that it tries the guard again, one link must be enough.
				before := n.relays[first].conns.Load()
				switches, last := int32(0), ""
				for start = time.Now(); time.Since(start) < 5*time.Minute; time.Sleep(time.Second) {
					guard := n.request()
					if guard == "" {
						t.Errorf("a request failed after %v", time.Since(start))
					}
					if guard != last && last == first {
						switches++
					}
					last = guard
				}
				if conns := n.relays[first].conns.Load() - before; conns > 10 || works > time.Second && conns > switches+1 {
					t.Errorf("client connected to the guard %d times and left it %d times", conns, switches)
				}
				if n.contacted() != 2 {
					t.Errorf("client connected to %d guards, want 2", n.contacted())
				}
			})
		})
	}
}

// idleClient is a client with a pool that opens a page now and then.
func (n *stallNet) idleClient(t *testing.T) (page func() (guard string, took time.Duration)) {
	pool := circpool.NewPool(&poolBuilder{cb: n.cb}, circpool.PoolConfig{Logger: slog.New(slog.DiscardHandler)})
	t.Cleanup(pool.Close)
	return func() (string, time.Duration) {
		t.Helper()
		for start := time.Now(); ; {
			circ, err := pool.Get()
			if err != nil {
				t.Fatal(err)
			}
			s, err := stream.Begin(circ, "example.com:80")
			if err == nil {
				_ = s.Close()
			}
			pool.Return(circ)
			if err == nil {
				return circ.Link.RelayAddr, time.Since(start)
			}
		}
	}
}

// TestPagesOnStallingGuard is about a guard that goes silent soon after each new link was
// opened, and somebody who opens a page every few minutes. The client has to find out
// between the pages that its link is dead, or each page has to wait for that.
func TestPagesOnStallingGuard(t *testing.T) {
	testWithStallNet(t, func(t *testing.T, n *stallNet) {
		page := n.idleClient(t)
		page()
		n.stall(func(_ string, age time.Duration) bool { return age >= 3*time.Second })
		for range 30 {
			time.Sleep(3*time.Minute + 7*time.Second)
			if _, took := page(); took > 2*time.Second {
				t.Errorf("a page took %v", took)
			}
		}
	})
}

// TestIdleClientSendsPadding checks that the client pads the link to its guard, as the
// consensus says, once it has made a circuit there that goes on to other relays.
func TestIdleClientSendsPadding(t *testing.T) {
	testWithStallNet(t, func(t *testing.T, n *stallNet) {
		consensus := *n.cb.consensus
		consensus.Params = map[string]int64{"nf_ito_low": 20000, "nf_ito_high": 20000}
		n.cb.setConsensus(&consensus)
		var padding atomic.Int32
		for _, r := range n.relays {
			onCell := r.onCell
			r.onCell = func(conn int32, c cell.Cell) bool {
				if c.Command() == cell.CmdPadding {
					padding.Add(1)
				}
				return onCell(conn, c)
			}
		}

		guard := &consensus.Relays[len(consensus.Relays)-1]
		hop, err := n.cb.createFirstHop(&pathselect.FirstHop{Relay: guard, Addr: guard.IPv4AddrPort()})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if got := padding.Load(); got != 0 {
			t.Errorf("client sent %d PADDING cells before it extended a circuit", got)
		}
		_ = hop.Close()

		page := n.idleClient(t)
		page()
		padding.Store(0)
		time.Sleep(20 * time.Minute)
		if got := padding.Load(); got < 50 || got > 60 {
			t.Errorf("client sent %d PADDING cells in 20 minutes, want at most one every 20 seconds", got)
		}
	})
}

// TestIdleClientInOutage checks that a client that nobody uses does nothing about an
// outage, and goes on with the same link.
func TestIdleClientInOutage(t *testing.T) {
	testWithStallNet(t, func(t *testing.T, n *stallNet) {
		page := n.idleClient(t)
		first, _ := page()
		n.pause(5 * time.Minute)
		time.Sleep(6 * time.Minute)
		if guard, took := page(); guard != first || took > 2*time.Second {
			t.Errorf("after the outage, a page took %v on guard %s, want guard %s", took, guard, first)
		}
		if conns := n.relays[first].conns.Load(); conns != 1 || n.contacted() != 1 {
			t.Errorf("client made %d connections to its guard and contacted %d guards, want one each", conns, n.contacted())
		}
	})
}

// TestSilenceIsNoticedBeforeTimeout checks that the guard has been blamed for a silent
// link by the time that a circuit on the link fails, so that the next one can get
// another guard.
func TestSilenceIsNoticedBeforeTimeout(t *testing.T) {
	testWithStallNet(t, func(t *testing.T, n *stallNet) {
		built, err := n.cb.BuildCircuit(nil)
		if err != nil {
			t.Fatal(err)
		}
		n.stall(func(string, time.Duration) bool { return true })
		l, start := built.Circuit.Link, time.Now()
		l.ExpectAnswer()
		<-l.Silent()
		if took := time.Since(start); took >= reusedLinkTimeout {
			t.Errorf("the link counted as silent after %v, but the wait for a circuit ends after %v", took, reusedLinkTimeout)
		}
		_ = built.LinkCloser.Close()
	})
}

// TestStallingConnection checks that the client stays with its first guard if the
// client's own connection stalls once, and soon returns to it after an outage.
func TestStallingConnection(t *testing.T) {
	testWithStallNet(t, func(t *testing.T, n *stallNet) {
		first := n.request()
		for range 5 {
			n.pause(12 * time.Second)
			if guard := n.request(); guard != first || n.contacted() != 1 {
				t.Fatalf("after a short stall, the client used %q and contacted %d guards; want %q only", guard, n.contacted(), first)
			}
			for range 5 {
				time.Sleep(time.Minute)
				n.request()
			}
		}

		start := time.Now()
		n.pause(3 * time.Minute)
		used := make(map[string]bool)
		for ; time.Since(start) < 4*time.Minute; time.Sleep(time.Second) {
			used[n.request()] = true
		}
		delete(used, "") // it failed
		if guard := n.request(); guard != first {
			t.Errorf("a minute after the outage, the client uses %q, want its first guard %q", guard, first)
		}
		if len(used) > 3 {
			t.Errorf("client used %d guards", len(used))
		}
	})
}
