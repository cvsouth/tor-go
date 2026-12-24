package link

import (
	"bufio"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

// serve has the relay behind the newest link read cells and pass them on. If answer
// is set, it also creates the circuits that it is asked for.
func (n *linkNet) serve(answer bool) <-chan cell.Cell {
	conn := n.relays[len(n.relays)-1]
	cells := make(chan cell.Cell, 1000)
	go func() {
		r, w := cell.NewReader(bufio.NewReader(conn)), cell.NewWriter(conn)
		for {
			c, err := r.ReadCell()
			if err != nil {
				return
			}
			cells <- c
			if answer && c.Command() == cell.CmdCreateFast {
				_ = w.WriteCell(cell.NewFixedCell(c.CircID(), cell.CmdCreatedFast))
			}
		}
	}()
	return cells
}

// stopPadding has the relay behind the newest link send nothing more by itself.
func (n *linkNet) stopPadding() {
	synctest.Wait()
	n.mu.Lock()
	defer n.mu.Unlock()
	n.padding[len(n.padding)-1].Stop()
}

func (n *linkNet) sendPadding() {
	n.t.Helper()
	if err := cell.NewWriter(n.relays[len(n.relays)-1]).WriteCell(cell.NewFixedCell(0, cell.CmdPadding)); err != nil {
		n.t.Fatal(err)
	}
	synctest.Wait()
}

func isSilent(l *Link) bool {
	synctest.Wait()
	select {
	case <-l.Silent():
		return true
	default:
		return false
	}
}

func TestDeadLinkIsReplacedAndClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		share := n.get(testRelay)
		l, cells := share.Link, n.serve(false)
		time.Sleep(24 * time.Hour)
		if isSilent(l) {
			t.Fatal("link counts as silent although padding arrives")
		}

		n.stopPadding()
		l.ExpectAnswer()
		time.Sleep(testAfter - time.Millisecond)
		l.ExpectAnswer() // Must not start again
		synctest.Wait()
		if len(cells) != 0 {
			t.Fatal("relay was tested too early")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if len(cells) != 1 {
			t.Fatalf("relay got %d cells, want a test", len(cells))
		}
		if c := <-cells; c.Command() != cell.CmdCreateFast || c.CircID()&(1<<31) == 0 || [20]byte(c.Payload()) == [20]byte{} {
			t.Errorf("relay was tested with %x", c[:30])
		}

		time.Sleep(silentAfter - time.Millisecond)
		if isSilent(l) {
			t.Error("link was given up too early")
		}
		time.Sleep(time.Millisecond)
		if !isSilent(l) {
			t.Fatal("link still takes streams")
		}
		if other := n.get(testRelay); other.Link == l {
			t.Error("a new circuit got the silent link")
		}

		time.Sleep(deadAfter - time.Millisecond)
		if !isOpen(l) {
			t.Error("link was closed too early")
		}
		time.Sleep(time.Millisecond)
		if isOpen(l) {
			t.Error("dead link was not closed")
		}
		if !isOpen(n.get(testRelay).Link) {
			t.Error("the new link was closed too")
		}
	})
}

// TestSilentLinkIsReported checks that the report comes before anything that waits on the
// link is told, as that may make a new attempt at once.
func TestSilentLinkIsReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		n.handshake = time.Second
		var l *Link
		reports := 0
		var want time.Time
		n.links.OnSilent = func(relay Relay, opened time.Time) {
			reports++
			if relay != testRelay || !opened.Equal(want) {
				t.Errorf("got relay %v, opened %v; want %v, %v", relay, opened, testRelay, want)
			}
			select {
			case <-l.Silent():
				t.Error("the link's circuits were told first")
			default:
			}
			if other := n.get(testRelay); other.Link == l {
				t.Error("a new circuit got the silent link")
			}
		}
		l = n.get(testRelay).Link
		want = time.Now()
		n.serve(false)
		n.handshake = 0 // OnSilent must not block
		time.Sleep(time.Hour)
		n.stopPadding()
		l.ExpectAnswer()
		time.Sleep(testAfter + silentAfter)
		if !isSilent(l) || reports != 1 {
			t.Errorf("link is silent: %v, reports: %d; want one", isSilent(l), reports)
		}
		time.Sleep(time.Hour)
		if reports != 1 {
			t.Errorf("%d reports, want 1", reports)
		}
	})
}

// TestAnsweredTestKeepsLink is about an answer that does not come although the guard
// is fine, for example because an exit cannot reach a website.
func TestAnsweredTestKeepsLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		l, cells := n.get(testRelay).Link, n.serve(true)
		n.stopPadding()
		for range 3 {
			l.ExpectAnswer()
			time.Sleep(time.Hour)
			if isSilent(l) {
				t.Fatal("link was given up although the relay answered")
			}
			if len(cells) != 2 {
				t.Fatalf("relay got %d cells, want 2", len(cells))
			}
			create, destroy := <-cells, <-cells
			if create.Command() != cell.CmdCreateFast || destroy.Command() != cell.CmdDestroy || destroy.CircID() != create.CircID() {
				t.Errorf("relay got %x and %x, want CREATE_FAST and then DESTROY for the same circuit", create[:5], destroy[:5])
			}
			if len(l.CircIDs) != 0 || len(l.circuits) != 0 {
				t.Error("the test left a circuit behind")
			}
		}
	})
}

// TestAnyCellKeepsLink checks that a slow link is not given up: what counts is that
// something arrives, not whether it is the answer.
func TestAnyCellKeepsLink(t *testing.T) {
	const ms = time.Millisecond
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		l, cells := n.get(testRelay).Link, n.serve(false)
		n.stopPadding()
		for range 100 {
			l.ExpectAnswer()
			time.Sleep(testAfter + silentAfter - ms)
			n.sendPadding()
		}
		if isSilent(l) {
			t.Fatal("link was given up although cells arrive")
		}
		if len(cells) != 1 {
			t.Errorf("relay was tested %d times without having answered, want once", len(cells))
		}

		// A stall that ends in time costs new streams, but not those that are open.
		for range 3 {
			l.ExpectAnswer()
			time.Sleep(testAfter + silentAfter + deadAfter - ms)
			if !isSilent(l) {
				t.Error("silent link still takes streams")
			}
			n.sendPadding()
			time.Sleep(time.Hour)
			if !isOpen(l) {
				t.Fatal("link was closed although a cell arrived in time")
			}
		}
		l.ExpectAnswer()
		time.Sleep(testAfter + silentAfter + deadAfter)
		if isOpen(l) {
			t.Error("link was not closed when it stalled again and did not recover")
		}
	})
}

// TestBlockedWriteOnDeadLink checks that the steps are taken in time when the
// connection does not even take the cells any more.
func TestBlockedWriteOnDeadLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		l := n.get(testRelay).Link
		n.stopPadding()
		blocked := make(chan error)
		// The test cell would wait for a lock of net.Pipe, which stops the clock.
		l.watch.testing = true
		l.ExpectAnswer()
		go func() { blocked <- l.Writer.WriteCell(cell.NewFixedCell(1<<31, cell.CmdRelay)) }()
		time.Sleep(testAfter + silentAfter)
		if !isSilent(l) {
			t.Error("link still takes streams")
		}
		time.Sleep(deadAfter)
		if err := <-blocked; err == nil {
			t.Error("write on a dead link succeeded")
		}
	})
}

// TestQuietLinkIsGivenUpAtOnce is about a link that dies while no answer is due. Nothing
// may come of it until somebody needs the link, who must then not have to wait.
func TestQuietLinkIsGivenUpAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		reports := 0
		n.links.OnSilent = func(Relay, time.Time) { reports++ }
		l, cells := n.get(testRelay).Link, n.serve(false)
		time.Sleep(24*time.Hour - 24*time.Hour%padAfter) // until padding arrives
		n.stopPadding()
		time.Sleep(quietAfter - time.Millisecond)
		synctest.Wait()
		if len(cells) != 0 {
			t.Fatal("relay was tested although it sent padding")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if len(cells) != 1 || (<-cells).Command() != cell.CmdCreateFast {
			t.Fatal("relay was not tested")
		}
		time.Sleep(24 * time.Hour)
		if isSilent(l) || reports != 0 || !isOpen(l) || len(cells) != 0 {
			t.Fatalf("link is silent: %v, reports: %d, open: %v, more cells: %d; want it left alone", isSilent(l), reports, isOpen(l), len(cells))
		}

		l.ExpectAnswer()
		if !isSilent(l) || reports != 1 {
			t.Fatalf("link is silent: %v, reports: %d; want one", isSilent(l), reports)
		}
		if other := n.get(testRelay); other.Link == l {
			t.Error("a new circuit got the silent link")
		}
		time.Sleep(deadAfter - time.Millisecond)
		if !isOpen(l) {
			t.Error("link was closed too early")
		}
		time.Sleep(time.Millisecond)
		if isOpen(l) || reports != 1 {
			t.Errorf("link is open: %v, reports: %d; want it closed without another report", isOpen(l), reports)
		}
	})
}

// TestQuietLinkRecovers is about a connection that stalls while nobody needs it.
func TestQuietLinkRecovers(t *testing.T) {
	for _, stall := range []time.Duration{quietAfter + silentAfter/2, time.Hour} {
		synctest.Test(t, func(t *testing.T) {
			n := newLinkNet(t)
			l, cells := n.get(testRelay).Link, n.serve(false)
			n.stopPadding()
			time.Sleep(stall)
			n.sendPadding()
			l.ExpectAnswer()
			time.Sleep(testAfter)
			if isSilent(l) || len(cells) != 1 {
				t.Errorf("after %v: link is silent: %v, relay was tested %d times; want one test only", stall, isSilent(l), len(cells))
			}
		})
	}
}

// TestRelayWithoutPadding checks that a relay that does not send padding is not tested
// over and over, but only once after it has sent something else.
func TestRelayWithoutPadding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		l, cells := n.get(testRelay).Link, n.serve(true)
		n.stopPadding()
		for i := range 3 {
			time.Sleep(24 * time.Hour)
			if isSilent(l) {
				t.Fatal("link was given up although the relay answers")
			}
			if len(cells) != 2 { // CREATE_FAST and DESTROY
				t.Fatalf("day %d: relay got %d cells, want 2", i, len(cells))
			}
			<-cells
			<-cells
			n.sendPadding()
		}
	})
}

// TestAnswerDueOnQuietLink checks that an answer that becomes due during the test of a
// quiet link does not start the wait again, and that the link is then closed as well.
func TestAnswerDueOnQuietLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newLinkNet(t)
		l := n.get(testRelay).Link
		n.serve(false)
		n.stopPadding()
		time.Sleep(quietAfter + silentAfter/2)
		l.ExpectAnswer()
		time.Sleep(silentAfter / 2)
		if !isSilent(l) {
			t.Error("the wait for the test was started again")
		}
		time.Sleep(deadAfter)
		if isOpen(l) {
			t.Error("dead link was not closed")
		}
	})
}

// TestHadTime checks that a relay only counts as having had time to answer if it answers a
// test before that time and one after it.
func TestHadTime(t *testing.T) {
	for _, end := range []string{"second test is answered", "link ends", "not needed any more"} {
		t.Run(end, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newLinkNet(t)
				l, cells := n.get(testRelay).Link, n.serve(false)
				done, result := make(chan struct{}), make(chan bool, 1)
				go func() { result <- l.HadTime(done) }()
				test := func() cell.Cell { // The next one that has arrived, or nil
					synctest.Wait()
					for len(cells) > 0 {
						if c := <-cells; c.Command() == cell.CmdCreateFast {
							return c
						}
					}
					return nil
				}
				answer := func(test cell.Cell) {
					t.Helper()
					if test == nil {
						t.Fatal("relay was not tested")
					}
					_, _ = n.relays[0].Write(cell.NewFixedCell(test.CircID(), cell.CmdCreatedFast))
				}

				first := test()
				time.Sleep(20 * time.Second) // Something holds the test up, and what was sent before it
				if test() != nil {
					t.Error("relay got a second test before it answered the first")
				}
				answer(first)
				time.Sleep(10*time.Second - time.Millisecond)
				if test() != nil || len(result) != 0 {
					t.Error("relay had less than 10 seconds")
				}
				if end == "not needed any more" {
					close(done)
				}
				time.Sleep(time.Millisecond)
				switch second := test(); end {
				case "second test is answered":
					answer(second)
				case "link ends":
					time.Sleep(time.Hour)
					if second == nil || len(result) != 0 {
						t.Error("relay counts as having had time without an answer")
					}
					_ = l.Close()
				default:
					if second != nil {
						t.Error("relay was tested although nobody needs it")
					}
				}
				if got := <-result; got != (end == "second test is answered") {
					t.Errorf("HadTime returned %v", got)
				}
			})
		})
	}
}
