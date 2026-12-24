package link

import (
	"crypto/rand"
	"encoding/binary"
	"log/slog"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

// A connection can die without either end being told, for example while the computer
// is suspended or when a router forgets it. TCP takes many minutes to notice. So a
// link is watched while an answer is due on it. If nothing at all arrives, not even
// for another circuit, it goes through these steps, each of which adds to the time of
// the one before. Any cell that arrives takes it back to the start.
const (
	// quietAfter is when the relay is tested although no answer is due. If it does not
	// answer, the link is given up as soon as somebody needs it, without another wait.
	// Until then it is left alone, as it may recover. Relays send a client PADDING after
	// at most 9.5 seconds without other cells, unless the consensus says otherwise
	// (nf_ito_high). The padding of this end starts their wait again, so which end sends
	// the next cell is a matter of chance. On a link that works, a relay sends nothing
	// for 90 seconds about once in 3 days, for 30 seconds 13 times an hour.
	quietAfter = 90 * time.Second
	// testAfter is when the relay is asked for a sign of life. The answer that is
	// due may have to come from further away, such as a website that is down.
	testAfter = 5 * time.Second
	// silentAfter is when the link gets no new circuits or streams. Those that wait
	// for an answer on it give up, so that they can be tried on a new link. Open
	// streams go on: a mobile connection can stall for longer and then recover.
	silentAfter = 5 * time.Second
	// deadAfter is when the link is closed, with all that is still on it.
	deadAfter = 50 * time.Second
)

// watch is the state of a link that is watched.
type watch struct {
	logger   *slog.Logger
	silent   chan struct{} // Closed after silentAfter
	onSilent func()        // Called just before that, if set

	mu      sync.Mutex
	next    *time.Timer // Takes the next step; nil if there is none
	due     bool        // Whether an answer is due
	testing bool        // Whether the relay still has to answer a test
	quiet   bool        // Whether the relay has not answered one when no answer was due
	last    time.Time   // When the last cell arrived; zero if that was the answer to a test
}

// Watch makes the link notice when it has died. Call it before StartReadLoop.
func (l *Link) Watch(logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	l.watch = &watch{logger: logger, silent: make(chan struct{}), last: time.Now()}
	time.AfterFunc(quietAfter, l.checkQuiet)
}

// checkQuiet tests the relay if nothing has arrived for quietAfter. It calls itself
// again until the link is closed.
func (l *Link) checkQuiet() {
	w := l.watch
	w.mu.Lock()
	defer w.mu.Unlock()
	select {
	case <-l.done:
		return
	default:
	}
	wait := quietAfter
	// If the relay sent nothing after its answer to a test, it does not send padding.
	// Then there is no point in testing it over and over.
	if w.next == nil && !w.last.IsZero() {
		if wait -= time.Since(w.last); wait <= 0 {
			l.startTest()
			wait = quietAfter
		}
	}
	time.AfterFunc(wait, l.checkQuiet)
}

// Silent returns a channel that is closed once the link has not delivered anything
// for some time although it should have. It must not be given new streams then.
// It is nil if the link is not watched.
func (l *Link) Silent() <-chan struct{} {
	if l.watch == nil {
		return nil
	}
	return l.watch.silent
}

// ExpectAnswer notes that a cell is about to be sent that has to be answered.
func (l *Link) ExpectAnswer() {
	w := l.watch
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.due {
		return // Already waiting for one
	}
	w.due = true
	switch {
	case w.quiet:
		l.goSilent()
	case w.next == nil: // Otherwise the relay is being tested already
		l.unlessHeard(testAfter, l.startTest)
	}
}

// startTest asks the relay for a sign of life. The caller must hold watch.mu.
func (l *Link) startTest() {
	if w := l.watch; !w.testing {
		w.testing = true
		go func() {
			l.test()
			w.mu.Lock()
			defer w.mu.Unlock()
			w.testing = false
		}()
	}
	l.unlessHeard(silentAfter, l.goSilent)
}

// goSilent ends the use of the link for new circuits and streams, unless nobody needs
// an answer. The caller must hold watch.mu.
func (l *Link) goSilent() {
	w := l.watch
	w.next = nil
	w.quiet = !w.due
	if w.quiet {
		l.lost.Store(true) // if it ends now
		return
	}
	select {
	case <-w.silent: // It was silent before, and then recovered
	default:
		w.logger.Debug("relay does not answer", "addr", l.RelayAddr)
		w.logger.Info("relay does not answer, using a new link from now on")
		if w.onSilent != nil {
			w.onSilent()
		}
		close(w.silent)
	}
	l.unlessHeard(deadAfter, func() {
		w.logger.Info("relay still does not answer, closing the link")
		go func() { _ = l.Close() }()
	})
}

// unlessHeard calls step if nothing arrives on the link for d. The caller must hold
// watch.mu, and so does step.
func (l *Link) unlessHeard(d time.Duration, step func()) {
	w := l.watch
	var timer *time.Timer
	timer = time.AfterFunc(d, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.next != timer {
			return
		}
		select {
		case <-l.done:
		default:
			step()
		}
	})
	w.next = timer
}

// heard notes that a cell has arrived.
func (l *Link) heard() {
	w := l.watch
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last = time.Now()
	if w.testing {
		w.last = time.Time{}
	}
	if w.quiet {
		l.lost.Store(false)
	}
	w.due, w.quiet = false, false
	if w.next != nil {
		w.next.Stop()
		w.next = nil
	}
}

// test has the relay create a circuit, which it does without contacting anybody, and
// ends that circuit again. Its answer counts like any other cell. It returns whether there
// was one before the link ended.
func (l *Link) test() bool {
	var random [24]byte
	_, _ = rand.Read(random[:])
	circID := binary.BigEndian.Uint32(random[20:]) | 1<<31
	if !l.ClaimCircID(circID) {
		return false
	}
	defer l.ReleaseCircID(circID)
	answer, err := l.RegisterCircuit(circID)
	if err != nil {
		return false
	}
	defer l.UnregisterCircuit(circID)

	create := cell.NewFixedCell(circID, cell.CmdCreateFast)
	copy(create.Payload(), random[:20])
	if err := l.Writer.WriteCell(create); err != nil {
		return false
	}
	c, err := answer.ReadCell()
	if err == nil && c.Command() != cell.CmdDestroy {
		_ = l.Writer.WriteCell(cell.NewFixedCell(circID, cell.CmdDestroy))
	}
	return err == nil
}

// HadTime takes 10 seconds, and returns whether the relay had them to answer what was sent
// to it before. For this it must answer a test before and one after that time. Somebody on
// the way who holds cells back cannot feign that, as cells arrive in order: the answers to
// the tests come after the one that they hold back. It gives up when done is closed.
func (l *Link) HadTime(done <-chan struct{}) bool {
	if !l.test() {
		return false
	}
	select {
	case <-done:
		return false
	case <-time.After(10 * time.Second):
		return l.test()
	}
}
