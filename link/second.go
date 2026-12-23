package link

import (
	"errors"
	"io"
	"slices"
	"time"
)

// lostLinkTime is how long a relay can go on counting a connection that has died
// without a word to it. It sends something at least every 5 minutes (KeepalivePeriod of
// C Tor). From then on it takes Linux 15.4 minutes to give up, or up to 2 more, as that
// is the time between its last attempts (tcp_retries2).
const lostLinkTime = 23 * time.Minute

// countedLink is a connection that its relay may count.
type countedLink struct {
	relay  Relay
	shared *sharedLink // nil once the connection is lost
	lostAt time.Time
}

// noteReadError notes the error that ends the read loop. Unless one side has closed the
// link, the relay may not know that it has ended.
func (l *Link) noteReadError(err error) {
	select {
	case <-l.done:
	default:
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			l.lost.Store(true)
		}
	}
}

// opened notes a new link. Caller must hold ls.mu.
func (ls *Links) opened(s *sharedLink) {
	ls.counted = append(ls.counted, countedLink{relay: s.relay, shared: s})
}

// ended notes the end of a link. Caller must hold ls.mu.
func (ls *Links) ended(s *sharedLink) {
	ls.counted = slices.DeleteFunc(ls.counted, func(c countedLink) bool {
		return c.shared == s || c.shared == nil && time.Since(c.lostAt) >= lostLinkTime
	})
	if s.link.lost.Load() {
		ls.counted = append(ls.counted, countedLink{relay: s.relay, lostAt: time.Now()})
	}
}

// MayBeSecond reports whether a relay may count another connection from this client
// next to the link that new circuits use. That can be an older link that still has
// circuits, or one that was lost less than 23 minutes ago, so that the relay was not
// told of its end. Relays limit how many circuits such a client can create (the
// DoSCircuitCreation parameters of the consensus).
func (ls *Links) MayBeSecond() bool {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return slices.ContainsFunc(ls.counted, func(c countedLink) bool {
		if c.shared == nil && time.Since(c.lostAt) >= lostLinkTime {
			return false
		}
		current := ls.open[c.relay]
		return current != nil && current != c.shared || len(ls.open) == 0 // The next one is likely to the same relay
	})
}
