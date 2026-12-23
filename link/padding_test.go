package link

import (
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

func TestPaddingParams(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name      string
		consensus map[string]int64
		want      paddingParams
	}{
		{"defaults", nil, paddingParams{1500 * ms, 9500 * ms, true}},
		{"other values", map[string]int64{"nf_ito_low": 2000, "nf_ito_high": 3000, "nf_pad_before_usage": 0}, paddingParams{2000 * ms, 3000 * ms, false}},
		{"off", map[string]int64{"nf_ito_low": 0, "nf_ito_high": 0}, paddingParams{0, 0, true}},
		{"too low", map[string]int64{"nf_ito_low": -1, "nf_ito_high": -1, "nf_pad_before_usage": -1}, paddingParams{0, 0, false}},
		{"too high", map[string]int64{"nf_ito_low": 60001, "nf_ito_high": 70000, "nf_pad_before_usage": 2}, paddingParams{60000 * ms, 60000 * ms, true}},
		{"high below low", map[string]int64{"nf_ito_low": 9600}, paddingParams{9600 * ms, 9600 * ms, true}},
	} {
		if got := *newPaddingParams(tc.consensus); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestPaddingWait checks the distribution of the wait: the larger of two random numbers.
func TestPaddingWait(t *testing.T) {
	const n = 100000
	params := newPaddingParams(nil)
	waits := make([]time.Duration, n)
	for i := range waits {
		waits[i] = params.wait()
	}
	slices.Sort(waits)
	if waits[0] < params.low || waits[n-1] >= params.high {
		t.Errorf("waits of %v to %v, want %v to %v", waits[0], waits[n-1], params.low, params.high)
	}
	for _, tc := range []struct{ share, want float64 }{{0.04, 0.2}, {0.25, 0.5}, {0.49, 0.7}, {0.81, 0.9}} { // want is the root of share
		got := float64(waits[int(tc.share*n)]-params.low) / float64(params.high-params.low)
		if got < tc.want-0.02 || got > tc.want+0.02 {
			t.Errorf("a share of %v of the waits ends at %.3f of the range, want %v", tc.share, got, tc.want)
		}
	}
}

// fixedWait makes links send PADDING after exactly this time.
const fixedWait = 10 * time.Second

func fixedParams(beforeUsage int64) map[string]int64 {
	ms := fixedWait.Milliseconds()
	return map[string]int64{"nf_ito_low": ms, "nf_ito_high": ms, "nf_pad_before_usage": beforeUsage}
}

// testPadding runs f with a link whose relay sends nothing by itself, and with the cells
// that the relay gets.
func testPadding(t *testing.T, consensus map[string]int64, f func(n *linkNet, share *Share, cells <-chan cell.Cell)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		n.links.SetParams(consensus)
		share := n.get(testRelay)
		n.stopPadding()
		f(n, share, n.serve(false))
	})
}

// wantPadding checks that the relay gets one PADDING after d, and nothing before.
func wantPadding(t *testing.T, cells <-chan cell.Cell, d time.Duration) {
	t.Helper()
	time.Sleep(d - time.Millisecond)
	synctest.Wait()
	if len(cells) != 0 {
		t.Fatalf("got a cell with command %d too early", (<-cells).Command())
	}
	time.Sleep(time.Millisecond)
	synctest.Wait()
	if len(cells) != 1 {
		t.Fatalf("got %d cells, want 1", len(cells))
	}
	if c := <-cells; c.Command() != cell.CmdPadding || c.CircID() != 0 || len(c) != cell.FixedCellLen {
		t.Fatalf("got %x, want PADDING", c)
	}
}

// wantNoPadding checks that the relay gets nothing for longer than any wait.
func wantNoPadding(t *testing.T, cells <-chan cell.Cell) {
	t.Helper()
	time.Sleep(3 * fixedWait)
	synctest.Wait()
	if len(cells) != 0 {
		t.Fatalf("got %d cells, the first with command %d", len(cells), (<-cells).Command())
	}
}

func (n *linkNet) sendCell(command uint8) {
	n.t.Helper()
	if err := cell.NewWriter(n.relays[len(n.relays)-1]).WriteCell(cell.NewFixedCell(1, command)); err != nil {
		n.t.Fatal(err)
	}
	synctest.Wait()
}

func TestIdleLinkIsPadded(t *testing.T) {
	testPadding(t, nil, func(n *linkNet, share *Share, cells <-chan cell.Cell) {
		share.Link.StartPadding()
		last := time.Now()
		for range 1000 {
			c := <-cells
			if wait := time.Since(last); wait < 1500*time.Millisecond || wait >= 9500*time.Millisecond {
				t.Errorf("PADDING after %v", wait)
			}
			last = time.Now()
			if c.Command() != cell.CmdPadding {
				t.Fatalf("got a cell with command %d", c.Command())
			}
			n.sendCell(cell.CmdDestroy) // so that the relay is not tested
		}
	})
}

// brokenConn is a connection that has ended.
type brokenConn struct{ writes int }

func (c *brokenConn) Write([]byte) (int, error) {
	c.writes++
	return 0, net.ErrClosed
}

func TestPaddingEndsWithLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := new(brokenConn)
		p := newPadder(conn)
		(&Link{Version: minPaddingVersion, padder: p}).StartPadding()
		time.Sleep(time.Hour)
		synctest.Wait()
		if conn.writes != 1 {
			t.Errorf("tried to send PADDING %d times", conn.writes)
		}
	})
}

// TestCellsStartWaitAgain checks that PADDING is only sent if there was no other cell, in
// either direction.
func TestCellsStartWaitAgain(t *testing.T) {
	testPadding(t, fixedParams(1), func(n *linkNet, share *Share, cells <-chan cell.Cell) {
		share.Link.StartPadding()
		wantPadding(t, cells, fixedWait)
		wantPadding(t, cells, fixedWait)

		time.Sleep(fixedWait - time.Millisecond)
		if err := share.Link.Writer.WriteCell(cell.NewFixedCell(1, cell.CmdRelay)); err != nil {
			t.Fatal(err)
		}
		if c := <-cells; c.Command() != cell.CmdRelay {
			t.Fatalf("got a cell with command %d", c.Command())
		}
		wantPadding(t, cells, fixedWait)

		for _, command := range []uint8{cell.CmdRelay, cell.CmdPadding} {
			time.Sleep(fixedWait - time.Millisecond)
			n.sendCell(command)
			wantPadding(t, cells, fixedWait)
		}
	})
}

func TestUnpaddedLinks(t *testing.T) {
	t.Run("no circuit was extended", func(t *testing.T) {
		testPadding(t, fixedParams(1), func(n *linkNet, _ *Share, cells <-chan cell.Cell) {
			n.sendCell(cell.CmdRelay)
			wantNoPadding(t, cells)
		})
	})
	t.Run("old protocol", func(t *testing.T) {
		testPadding(t, fixedParams(1), func(_ *linkNet, share *Share, cells <-chan cell.Cell) {
			share.Link.Version = 4
			share.Link.StartPadding()
			wantNoPadding(t, cells)
		})
	})
	t.Run("off", func(t *testing.T) {
		testPadding(t, map[string]int64{"nf_ito_low": 0, "nf_ito_high": 0}, func(_ *linkNet, share *Share, cells <-chan cell.Cell) {
			share.Link.StartPadding()
			wantNoPadding(t, cells)
		})
	})
}

// TestPaddingFollowsConsensus checks that open links follow a new consensus.
func TestPaddingFollowsConsensus(t *testing.T) {
	testPadding(t, fixedParams(1), func(n *linkNet, share *Share, cells <-chan cell.Cell) {
		share.Link.StartPadding()
		wantPadding(t, cells, fixedWait)
		n.links.SetParams(map[string]int64{"nf_ito_low": 0, "nf_ito_high": 0})
		wantPadding(t, cells, fixedWait) // This wait had begun
		wantNoPadding(t, cells)
		n.links.SetParams(fixedParams(1))
		n.sendCell(cell.CmdRelay)
		wantPadding(t, cells, fixedWait)
		n.links.SetParams(map[string]int64{"nf_ito_low": 0, "nf_ito_high": 0})
		n.sendCell(cell.CmdRelay)
		wantNoPadding(t, cells)
	})
}

func TestPaddingAfterUsage(t *testing.T) {
	testPadding(t, fixedParams(0), func(n *linkNet, share *Share, cells <-chan cell.Cell) {
		n.sendCell(cell.CmdRelay) // for a circuit that is not extended
		share.Link.StartPadding()
		n.sendCell(cell.CmdCreated2)
		wantNoPadding(t, cells)
		n.sendCell(cell.CmdRelay)
		wantPadding(t, cells, fixedWait)
		n.sendCell(cell.CmdPadding)
		wantPadding(t, cells, fixedWait)
	})
}

// slowConn is a connection on which RELAY cells take a while.
type slowConn struct {
	delay time.Duration
	cells chan cell.Cell
}

func (c *slowConn) Write(b []byte) (int, error) {
	if cell.Cell(b).Command() == cell.CmdRelay {
		time.Sleep(c.delay)
	}
	c.cells <- slices.Clone(b)
	return len(b), nil
}

// TestNoPaddingOnBusyLink checks that no PADDING is added while cells wait because the
// connection is slow.
func TestNoPaddingOnBusyLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &slowConn{delay: 5 * fixedWait / 2, cells: make(chan cell.Cell, 100)}
		p := newPadder(conn)
		p.params.Store(newPaddingParams(fixedParams(1)))
		(&Link{Version: minPaddingVersion, padder: p}).StartPadding()
		for range 2 {
			go func() { _, _ = p.Write(cell.NewFixedCell(1, cell.CmdRelay)) }()
		}
		time.Sleep(conn.delay)
		synctest.Wait()
		for range 2 {
			if c := <-conn.cells; c.Command() != cell.CmdRelay {
				t.Errorf("got a cell with command %d", c.Command())
			}
		}
		wantPadding(t, conn.cells, fixedWait)
	})
}

// TestPaddedLinkCloses checks that a link is padded after its last circuit, but not kept
// open by that.
func TestPaddedLinkCloses(t *testing.T) {
	testPadding(t, fixedParams(1), func(_ *linkNet, share *Share, cells <-chan cell.Cell) {
		share.Link.StartPadding()
		share.Release()
		wantPadding(t, cells, fixedWait)
		time.Sleep(idleTimeout - fixedWait - time.Millisecond)
		if !isOpen(share.Link) {
			t.Error("unused link was closed too early")
		}
		time.Sleep(idleTimeout / 2)
		if isOpen(share.Link) {
			t.Error("unused link was not closed")
		}
	})
}

// TestPaddingIsNoSignOfLife checks that PADDING from this end does not hide that the
// relay has gone silent, whether an answer is due or not.
func TestPaddingIsNoSignOfLife(t *testing.T) {
	for name, due := range map[string]bool{"answer due": true, "no answer due": false} {
		t.Run(name, func(t *testing.T) {
			testPadding(t, map[string]int64{"nf_ito_low": 1000, "nf_ito_high": 1000}, func(_ *linkNet, share *Share, cells <-chan cell.Cell) {
				share.Link.StartPadding()
				if !due {
					time.Sleep(quietAfter + silentAfter)
					if isSilent(share.Link) {
						t.Error("PADDING made an answer due")
					}
					share.Link.ExpectAnswer() // Now the link is known to be dead
				} else {
					share.Link.ExpectAnswer()
					time.Sleep(testAfter + silentAfter)
				}
				if !isSilent(share.Link) {
					t.Error("silent relay was not noticed")
				}
				if len(cells) < 8 {
					t.Errorf("relay got %d cells, want PADDING too", len(cells))
				}
			})
		})
	}
}

// TestPaddingFromBothEnds checks that a relay which sends PADDING like this end does is
// hardly ever tested.
func TestPaddingFromBothEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		share := n.get(testRelay)
		n.stopPadding()
		cells := n.serve(false)
		relay := newPadder(n.relays[0])
		relay.extended = true
		share.Link.StartPadding()

		tests, padding := 0, 0
		for start := time.Now(); time.Since(start) < 4*24*time.Hour; {
			c := <-cells
			relay.received(c.Command())
			switch c.Command() {
			case cell.CmdPadding:
				padding++
			case cell.CmdCreateFast:
				tests++
				answer := cell.NewFixedCell(c.CircID(), cell.CmdCreatedFast)
				if _, err := relay.Write(answer); err != nil {
					t.Fatal(err)
				}
			}
		}
		if tests > 10 { // 1 on average
			t.Errorf("relay was tested %d times in 4 days", tests)
		}
		if perDay := padding / 4; perDay < 7000 || perDay > 8000 {
			t.Errorf("sent %d cells per day", perDay)
		}
	})
}
