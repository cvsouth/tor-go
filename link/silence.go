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
	next    *time.Timer // Takes the next step; nil if no answer is due
	testing bool        // Whether the relay still has to answer a test
}

// Watch makes the link notice when it has died. Call it before StartReadLoop.
func (l *Link) Watch(logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	l.watch = &watch{logger: logger, silent: make(chan struct{})}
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
	if w.next != nil {
		return // Already waiting for one
	}
	l.unlessHeard(testAfter, func() {
		if !w.testing {
			w.testing = true
			go l.test()
		}
		l.unlessHeard(silentAfter, func() {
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
		})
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
	if w.next != nil {
		w.next.Stop()
		w.next = nil
	}
}

// test has the relay create a circuit, which it does without contacting anybody, and
// ends that circuit again. Its answer counts like any other cell.
func (l *Link) test() {
	defer func() {
		l.watch.mu.Lock()
		defer l.watch.mu.Unlock()
		l.watch.testing = false
	}()

	var random [24]byte
	_, _ = rand.Read(random[:])
	circID := binary.BigEndian.Uint32(random[20:]) | 1<<31
	if !l.ClaimCircID(circID) {
		return
	}
	defer l.ReleaseCircID(circID)
	answer, err := l.RegisterCircuit(circID)
	if err != nil {
		return
	}
	defer l.UnregisterCircuit(circID)

	create := cell.NewFixedCell(circID, cell.CmdCreateFast)
	copy(create.Payload(), random[:20])
	if err := l.Writer.WriteCell(create); err != nil {
		return
	}
	if c, err := answer.ReadCell(); err == nil && c.Command() != cell.CmdDestroy {
		_ = l.Writer.WriteCell(cell.NewFixedCell(circID, cell.CmdDestroy))
	}
}
