package link

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

// linkNet is a network of relays that accept every connection and then only send padding.
type linkNet struct {
	t         *testing.T
	links     Links
	handshake time.Duration // How long one takes
	err       error         // Makes handshakes fail
	mu        sync.Mutex
	dialed    []*Link
	relays    []net.Conn    // The other ends of dialed
	padding   []*time.Timer // Sends the next padding of each relay
}

// padAfter is the longest time after which relays send padding on a link without cells.
const padAfter = 9500 * time.Millisecond

func newLinkNet(t *testing.T) *linkNet {
	n := &linkNet{t: t}
	n.links.dial = func(relay Relay, _ *slog.Logger) (*Link, error) {
		time.Sleep(n.handshake)
		n.mu.Lock()
		defer n.mu.Unlock()
		client, server := net.Pipe()
		l := NewTestLink(cell.NewReader(bufio.NewReader(client)), nil)
		l.padder, l.Version = newPadder(client), minPaddingVersion
		l.Writer = cell.NewWriter(l.padder)
		l.conn = tls.Client(client, &tls.Config{MinVersion: tls.VersionTLS12})
		t.Cleanup(func() { _ = l.Close(); _ = server.Close() })
		n.dialed, n.relays = append(n.dialed, l), append(n.relays, server)
		var padding *time.Timer
		padding = time.AfterFunc(padAfter, func() {
			if cell.NewWriter(server).WriteCell(cell.NewFixedCell(0, cell.CmdPadding)) == nil {
				n.mu.Lock()
				defer n.mu.Unlock()
				padding.Reset(padAfter)
			}
		})
		n.padding = append(n.padding, padding)
		if n.err != nil {
			_ = l.Close()
			return nil, n.err
		}
		return l, nil
	}
	return n
}

func (n *linkNet) get(relay Relay) *Share {
	n.t.Helper()
	share, err := n.links.Get(relay, slog.New(slog.DiscardHandler))
	if err != nil {
		n.t.Fatalf("Get: %v", err)
	}
	return share
}

func isOpen(l *Link) bool {
	synctest.Wait()
	select {
	case <-l.done:
		return false
	default:
		return true
	}
}

var testRelay = Relay{Addr: "192.0.2.1:443", Identity: [20]byte{1}, Ed25519ID: [32]byte{1}}

func TestLinksShareOneHandshake(t *testing.T) {
	for name, wantErr := range map[string]error{"success": nil, "failure": errors.New("no route to host")} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newLinkNet(t)
				n.handshake, n.err = 5*time.Second, wantErr
				var shares [20]*Share
				var wg sync.WaitGroup
				for i := range shares {
					wg.Go(func() {
						time.Sleep(time.Duration(i) * 100 * time.Millisecond)
						var err error
						shares[i], err = n.links.Get(testRelay, slog.New(slog.DiscardHandler))
						if !errors.Is(err, wantErr) {
							t.Errorf("Get: %v, want %v", err, wantErr)
						}
					})
				}
				wg.Wait()
				if len(n.dialed) != 1 {
					t.Fatalf("%d handshakes for circuits begun at the same time, want 1", len(n.dialed))
				}
				if wantErr == nil {
					for _, share := range shares {
						if share.Link != n.dialed[0] || share.Reused {
							t.Error("circuit did not get the link it waited for")
						}
					}
					if share := n.get(testRelay); !share.Reused {
						t.Error("the link was open before, but Reused is false")
					}
					return
				}
				n.err = nil
				if share := n.get(testRelay); share.Link != n.dialed[1] {
					t.Error("a later circuit did not get a new link")
				}
			})
		})
	}
}

func TestLinksCloseUnusedLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		a, b := n.get(testRelay), n.get(testRelay)
		l := a.Link
		a.Release()
		a.Release() // Must not count again
		time.Sleep(48 * time.Hour)
		if !isOpen(l) {
			t.Fatal("link was closed while it had a circuit")
		}

		// A circuit now and then keeps it open.
		b.Release()
		for range 100 {
			time.Sleep(idleTimeout - time.Second)
			if !isOpen(l) {
				t.Fatalf("link was closed less than %v after its last circuit", idleTimeout)
			}
			share := n.get(testRelay)
			time.Sleep(time.Minute)
			share.Release()
		}
		if len(n.dialed) != 1 {
			t.Errorf("client opened %d links, want 1", len(n.dialed))
		}
		time.Sleep(idleTimeout + idleTimeout/2)
		if isOpen(l) {
			t.Error("unused link was not closed")
		}
		if share := n.get(testRelay); share.Link == l {
			t.Error("a circuit got the closed link")
		}
	})
}

// TestLinksIdleTimeVaries checks that the time does not identify this client.
func TestLinksIdleTimeVaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		times := make(map[time.Duration]bool)
		for range 20 {
			share := n.get(testRelay)
			share.Release()
			start := time.Now()
			<-share.Link.done
			idle := time.Since(start)
			if idle < 3*time.Minute || idle > 270*time.Second {
				t.Errorf("link was closed after %v, want 3 to 4.5 minutes", idle)
			}
			times[idle] = true
		}
		if len(times) < 10 {
			t.Errorf("only %d different times out of 20", len(times))
		}
	})
}

func TestLinksKeepRelaysApart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		first := n.get(testRelay)
		for name, change := range map[string]func(r *Relay){
			"address":          func(r *Relay) { r.Addr = "192.0.2.2:443" },
			"port":             func(r *Relay) { r.Addr = "192.0.2.1:9001" },
			"RSA identity":     func(r *Relay) { r.Identity[0]++ },
			"Ed25519 identity": func(r *Relay) { r.Ed25519ID[0]++ },
		} {
			relay := testRelay
			change(&relay)
			other := n.get(relay)
			if other.Link == first.Link {
				t.Errorf("relay with another %s shares the link", name)
			}
			other.Release()
		}

		// The client only uses the other ones from now on, so the first one goes.
		first.Release()
		time.Sleep(idleTimeout + idleTimeout/2)
		if isOpen(first.Link) {
			t.Error("link to a relay that is no longer used stays open")
		}
	})
}

func TestLinksReplaceOldLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		old := n.get(testRelay)
		time.Sleep(maxLinkAge - time.Second)
		if share := n.get(testRelay); share.Link != old.Link {
			t.Error("link was replaced too early")
		} else {
			share.Release()
		}
		time.Sleep(time.Second)
		if share := n.get(testRelay); share.Link == old.Link {
			t.Error("a week-old link was given a new circuit")
		}
		if !isOpen(old.Link) {
			t.Fatal("the old link was closed while it had a circuit")
		}
		old.Release()
		if isOpen(old.Link) {
			t.Error("the old link stays open without circuits")
		}
	})
}

func TestLinksReplaceDeadLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		a, b := n.get(testRelay), n.get(testRelay)
		recv, err := a.Link.RegisterCircuit(0x80000001)
		if err != nil {
			t.Fatal(err)
		}
		a.Link.destroy() // As the read loop and a write that times out do
		if share := n.get(testRelay); share.Link == a.Link {
			t.Error("a circuit got the dead link just after it died")
		} else {
			share.Release()
		}
		if _, err := n.relays[0].Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("relay's end of the dead link: %v, want EOF", err)
		}
		if _, err := recv.ReadCell(); err == nil {
			t.Error("circuit on the dead link goes on")
		}

		c := n.get(testRelay)
		if c.Link == a.Link {
			t.Error("a circuit got the dead link")
		}
		a.Release()
		b.Release()
		if !isOpen(c.Link) {
			t.Error("the end of circuits on the dead link closed the new one")
		}
	})
}

// TestShareCreateFailedAtOnce has everything happen at the same time, as it can with
// a clock that ticks coarsely, like that of Windows.
func TestShareCreateFailedAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		a, b := n.get(testRelay), n.get(testRelay)
		a.Created()
		if b.CreateFailed() {
			t.Error("failure counts against a relay that creates other circuits")
		}
		c := n.get(testRelay)
		if c.Link != a.Link {
			t.Fatal("link was replaced although it works")
		}

		// The relay has created no circuit since this one began.
		_ = c.CreateFailed()
		if d := n.get(testRelay); d.Link == a.Link {
			t.Error("circuit was put on a link that no longer works")
		}
	})
}

func TestShareCreateFailed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		n.handshake = time.Second

		// Two circuits wait for a new link, and the relay creates neither.
		var a, b *Share
		var wg sync.WaitGroup
		wg.Go(func() { a = n.get(testRelay) })
		wg.Go(func() { b = n.get(testRelay) })
		wg.Wait()
		time.Sleep(time.Second)
		if !a.CreateFailed() || !b.CreateFailed() {
			t.Error("failure on a new link does not count against the relay")
		}
		c := n.get(testRelay)
		if c.Link == a.Link {
			t.Fatal("circuit was put on a link that does not work")
		}
		if !isOpen(a.Link) {
			t.Error("link was closed while it had circuits")
		}
		a.Release()
		b.Release()
		if isOpen(a.Link) {
			t.Error("link that does not work stays open without circuits")
		}

		// The relay creates one circuit but not the next, which was begun before.
		d := n.get(testRelay)
		time.Sleep(time.Second)
		c.Created()
		time.Sleep(time.Second)
		if d.CreateFailed() {
			t.Error("failure counts against a relay that creates other circuits")
		}
		e := n.get(testRelay)
		if e.Link != c.Link {
			t.Fatal("link was replaced although it works")
		}

		// The link has died since, but its TCP connection does not know.
		time.Sleep(time.Second)
		if e.CreateFailed() {
			t.Error("failure on an old link counts against the relay")
		}
		if f := n.get(testRelay); f.Link == e.Link {
			t.Error("circuit was put on a link that no longer works")
		}
		if !isOpen(c.Link) {
			t.Error("link was closed while it had circuits")
		}
	})
}
