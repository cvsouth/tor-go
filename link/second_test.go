package link

import (
	"crypto/tls"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

// TestMayBeSecond checks when a relay may count another connection next to the current
// link: if it was not told of the end of an earlier one, or if that is still open.
func TestMayBeSecond(t *testing.T) {
	tests := map[string]struct {
		end func(n *linkNet, share *Share)
		// for how long after end a new link to the relay may be the second one
		want time.Duration
	}{
		"closed by the relay":     {func(n *linkNet, _ *Share) { _ = n.relays[0].Close() }, 0},
		"closed when unused":      {func(_ *linkNet, s *Share) { s.Release(); time.Sleep(2 * idleTimeout) }, 0},
		"error on the connection": {func(_ *linkNet, s *Share) { _ = s.Link.conn.NetConn().Close() }, lostLinkTime},
		"dead while nobody needs it": {func(n *linkNet, s *Share) {
			n.serve(false)
			n.stopPadding()
			time.Sleep(quietAfter + silentAfter + time.Second)
			_ = s.Link.Close()
		}, lostLinkTime},
		"quiet for a while": {func(n *linkNet, s *Share) {
			n.serve(false)
			n.stopPadding()
			time.Sleep(quietAfter + silentAfter + time.Second)
			s.Link.heard()
			_ = s.Link.Close()
		}, 0},
		"silent": {func(n *linkNet, s *Share) {
			n.serve(false)
			n.stopPadding()
			s.Link.ExpectAnswer()
			time.Sleep(testAfter + silentAfter + deadAfter)
		}, lostLinkTime},
		"older one still in use": {func(n *linkNet, s *Share) { s.links.mu.Lock(); defer s.links.mu.Unlock(); s.links.retire(s.shared) }, time.Hour},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newLinkNet(t)
				check := func(when string, want bool) {
					t.Helper()
					synctest.Wait()
					if got := n.links.MayBeSecond(); got != want {
						t.Errorf("%s: %v, want %v", when, got, want)
					}
				}
				check("without a link", false)
				share := n.get(testRelay)
				check("with one link", false)
				tt.end(n, share)
				ended := time.Now()
				check("before the next link", tt.want > 0)
				_ = n.get(testRelay)
				check("with a new link", tt.want > 0)

				if tt.want > 0 {
					time.Sleep(tt.want - time.Since(ended) - 2*time.Second)
					check("before the relay gives up", true)
				}
				time.Sleep(3 * time.Second)
				check("later", tt.want == time.Hour)
				share.Release()
				time.Sleep(10 * time.Second) // It waits for the relay to read its goodbye
				check("when the older one is closed too", false)
			})
		})
	}
}

// TestMayBeSecondOtherRelay checks that an earlier link does not matter once the client
// uses another relay.
func TestMayBeSecondOtherRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		share := n.get(testRelay)
		share.Link.lost.Store(true)
		share.Link.destroy()
		synctest.Wait()
		other := testRelay
		other.Identity[0]++
		inUse := n.get(other)
		if n.links.MayBeSecond() {
			t.Error("the lost link was to another relay")
		}
		n.links.mu.Lock()
		n.links.retire(inUse.shared)
		n.links.mu.Unlock()
		third := other
		third.Identity[0]++
		_ = n.get(third)
		if n.links.MayBeSecond() {
			t.Error("the older link that is in use is to another relay")
		}
		_ = n.get(testRelay)
		if !n.links.MayBeSecond() {
			t.Error("the client is back at the relay that was not told")
		}
	})
}

// TestWriteTimeoutLosesLink checks that the relay counts as not told when a write to it
// times out. Here is no read loop that could notice the loss.
func TestWriteTimeoutLosesLink(t *testing.T) {
	l := dialFakeRelay(t, func(*tls.Conn, *cell.Reader) { <-t.Context().Done() })
	conn := l.conn.NetConn().(*deadlineConn)
	conn.timeout = 50 * time.Millisecond
	_ = conn.Conn.(*net.TCPConn).SetWriteBuffer(4096) // so that it fills up quickly
	for l.Writer.WriteCell(cell.NewFixedCell(1<<31, cell.CmdRelay)) == nil {
	}
	if !l.lost.Load() {
		t.Error("the relay counts as told that the link has ended")
	}
}
