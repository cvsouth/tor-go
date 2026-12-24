package link

import (
	"bufio"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

// line is a connection to a relay on which bytes take time.
type line struct {
	delay time.Duration // in each direction
	rate  int           // bytes per second in each direction; unlimited if 0
	queue time.Duration // how long the line is busy with other data before it sends ours
	relay time.Duration // how long the relay is busy with something else at first
}

// carry passes on what arrives at one end, until that is closed.
func (l line) carry(to, from net.Conn, queue time.Duration) {
	type packet struct {
		data []byte
		due  time.Time
	}
	packets := make(chan packet, 1000)
	go func() {
		defer func() { _ = to.Close() }()
		for p := range packets {
			time.Sleep(time.Until(p.due))
			if _, err := to.Write(p.data); err != nil {
				_ = from.Close()
			}
		}
	}()
	defer close(packets)
	free := time.Now()
	for {
		data := make([]byte, 1400)
		n, err := from.Read(data)
		if err != nil {
			return
		}
		if at := time.Now().Add(queue); at.After(free) {
			free = at
		}
		if l.rate > 0 {
			free = free.Add(time.Duration(n) * time.Second / time.Duration(l.rate))
		}
		packets <- packet{data[:n], free.Add(l.delay)}
	}
}

// dial connects to a relay that runs serve on its end.
func (l line) dial(serve func(net.Conn)) func(string) (net.Conn, error) {
	return func(string) (net.Conn, error) {
		time.Sleep(l.queue + 2*l.delay)
		client, a := net.Pipe()
		b, relay := net.Pipe()
		go l.carry(b, a, l.queue)
		go l.carry(a, b, 0)
		go func() {
			defer func() { _ = relay.Close() }()
			time.Sleep(l.relay)
			serve(relay)
		}()
		return client, nil
	}
}

const testAddr = "10.0.0.1:9001"

// serveHandshake does the relay's side of the handshake, but sends only so many cells.
func (r *fakeRelay) serveHandshake(conn net.Conn, cells int) (*tls.Conn, bool) {
	tc := tls.Server(conn, r.tls)
	if _, err := cell.NewReader(bufio.NewReader(tc)).ReadVersionsCell(); err != nil {
		return tc, false
	}
	w := cell.NewWriter(tc)
	for _, c := range r.cells[:cells] {
		if w.WriteCell(c) != nil {
			return tc, false
		}
	}
	return tc, true
}

func waitForClose(conn net.Conn) {
	for b := make([]byte, 1000); ; {
		if _, err := conn.Read(b); err != nil {
			return
		}
	}
}

// TestSilentRelayInHandshake is about relays that accept a connection, but then stop to
// answer at some point of the handshake.
func TestSilentRelayInHandshake(t *testing.T) {
	relay := newFakeRelay(t)
	serve := map[string]func(net.Conn){"at once": waitForClose}
	for cells, name := range []string{"after TLS", "after VERSIONS", "after CERTS", "after AUTH_CHALLENGE"} {
		serve[name] = func(conn net.Conn) {
			tc, _ := relay.serveHandshake(conn, cells)
			waitForClose(tc)
		}
	}
	for name, serve := range serve {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				_, err := handshake(line{delay: 50 * time.Millisecond}.dial(serve), testAddr, nil, 0, newTestLogger())
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("got %v, want a timeout", err)
				}
				if took := time.Since(start); took < answerTimeout || took > answerTimeout+2*time.Second {
					t.Errorf("the relay was given up after %v", took)
				}
				time.Sleep(time.Minute) // for the line to end
			})
		})
	}
}

// TestSlowHandshakeEnds checks that a relay cannot draw out the handshake.
func TestSlowHandshakeEnds(t *testing.T) {
	for name, dial := range map[string]func(string) (net.Conn, error){
		"sends a little now and then": line{}.dial(func(conn net.Conn) {
			go waitForClose(conn)
			for _, b := range append([]byte{22, 3, 3, 16, 0}, make([]byte, 100)...) { // a long TLS record
				time.Sleep(answerTimeout / 2)
				if _, err := conn.Write([]byte{b}); err != nil {
					return
				}
			}
		}),
		"does not read": func(string) (net.Conn, error) {
			client, _ := net.Pipe()
			return client, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				_, err := handshake(dial, testAddr, nil, 0, newTestLogger())
				if took := time.Since(start); !errors.Is(err, os.ErrDeadlineExceeded) || took != handshakeTimeout {
					t.Errorf("the handshake ended after %v with %v, want a timeout after %v", took, err, handshakeTimeout)
				}
				time.Sleep(time.Minute) // for the line to end
			})
		})
	}
}

// TestHandshakeTimeout checks that a relay behind a pluggable transport gets the time that the
// caller sets, also if nothing arrives for most of it.
func TestHandshakeTimeout(t *testing.T) {
	const limit = 2 * time.Minute
	relay := newFakeRelay(t)
	for name, tc := range map[string]struct {
		answersAfter time.Duration
		works        bool
	}{
		"in time": {limit - 5*time.Second, true},
		"never":   {time.Hour, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				got, err := handshakeWithRelay(line{relay: tc.answersAfter}.dial(func(conn net.Conn) {
					tc, _ := relay.serveHandshake(conn, len(relay.cells))
					waitForClose(tc)
				}), Relay{Addr: testAddr, Ed25519ID: [32]byte(relay.identity), HandshakeTimeout: limit}, newTestLogger())
				if (err == nil) != tc.works {
					t.Errorf("after %v: %v", time.Since(start), err)
				}
				if err == nil {
					_ = got.Close()
				} else if took := time.Since(start); took != limit {
					t.Errorf("the relay was given up after %v, want %v", took, limit)
				}
				time.Sleep(2 * time.Hour) // for the line to end
			})
		})
	}
}

// lateConn is a connection whose first read comes after its deadline.
type lateConn struct {
	net.Conn
	reads int
}

func (c *lateConn) SetReadDeadline(time.Time) error { return nil }

func (c *lateConn) Read(p []byte) (int, error) {
	if c.reads++; c.reads == 1 {
		return 0, os.ErrDeadlineExceeded
	}
	return copy(p, "answer"), nil
}

// TestLateReadInHandshake is about a computer that is so busy that it gets to a read only
// after the time for it is over. The answer may have arrived long before.
func TestLateReadInHandshake(t *testing.T) {
	c := &deadlineConn{Conn: new(lateConn), handshakeEnd: time.Now().Add(time.Hour)}
	if n, err := c.Read(make([]byte, 100)); n == 0 || err != nil {
		t.Errorf("got %d bytes and %v, want the answer", n, err)
	}
	c = &deadlineConn{Conn: new(lateConn), handshakeEnd: time.Now().Add(-time.Second)}
	if n, err := c.Read(make([]byte, 100)); n != 0 || err == nil {
		t.Errorf("got %d bytes after the end of the handshake", n)
	}
}

// TestSlowLine checks that a relay which works is not given up because the connection is
// slow, and that its link has no deadline later.
func TestSlowLine(t *testing.T) {
	relay := newFakeRelay(t)
	const kbit = 1000 / 8
	for name, l := range map[string]line{
		"64 kbit/s":                  {rate: 64 * kbit, delay: 500 * time.Millisecond},
		"64 kbit/s, uplink busy":     {rate: 64 * kbit, delay: 500 * time.Millisecond, queue: 6 * time.Second},
		"9 kbit/s":                   {rate: 9 * kbit, delay: 500 * time.Millisecond},
		"answers that take 9 second": {delay: 4500 * time.Millisecond},
		"busy uplink and relay":      {delay: 500 * time.Millisecond, queue: 8 * time.Second, relay: 12 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				got, err := handshake(l.dial(func(conn net.Conn) {
					tc, ok := relay.serveHandshake(conn, len(relay.cells))
					if ok {
						time.Sleep(time.Hour)
						_ = cell.NewWriter(tc).WriteCell(cell.NewFixedCell(0, cell.CmdPadding))
					}
					waitForClose(tc)
				}), testAddr, nil, 0, newTestLogger())
				if err != nil {
					t.Fatalf("after %v: %v", time.Since(start), err)
				}
				t.Logf("took %v", time.Since(start))
				if _, err := got.Reader.ReadCell(); err != nil {
					t.Errorf("an hour later: %v", err)
				}
				_ = got.Close()
				time.Sleep(time.Minute) // for the line to end
			})
		})
	}
}
