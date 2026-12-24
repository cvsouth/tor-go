package link

import (
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Limits on the life of a shared link. C Tor uses the same for clients.
const (
	// idleTimeout is how long a link stays open without circuits, plus up to
	// half of that at random.
	idleTimeout = 3 * time.Minute
	// maxLinkAge is how old a link may be to be given new circuits.
	maxLinkAge = 7 * 24 * time.Hour
)

// Relay is what a link leads to. Circuits only share a link if all of it is equal.
type Relay struct {
	Addr      string   // IP:port
	Identity  [20]byte // RSA identity, which the relay has to prove if Ed25519ID is zero
	Ed25519ID [32]byte // Ed25519 identity, which the relay has to prove; zero if not known
	// AnyIdentity accepts whoever answers at Addr if neither of them is known, for a bridge
	// that the user knows only the address of. The link says who it was.
	AnyIdentity bool
	// HandshakeTimeout is how long the handshake may take when there is a connection; 30
	// seconds if zero. A pluggable transport can say much too early that there is one.
	HandshakeTimeout time.Duration
}

// Links lets the circuits to a relay share one link, as tor-spec asks for in
// "Channels". A link is closed some minutes after its last circuit has ended.
// The zero value is ready for use.
type Links struct {
	// Dial opens a TCP connection to a relay, for example through a proxy. If it is
	// nil, the connection is direct. Set it before the first call of Get.
	Dial func(addr string) (net.Conn, error)
	// OnSilent, if set, is called when a link that was opened at the given time goes
	// silent (see Link.Silent), before its circuits are told. It must not block. Set it
	// before the first call of Get.
	OnSilent func(relay Relay, opened time.Time)

	mu      sync.Mutex
	open    map[Relay]*sharedLink // The links that take new circuits
	counted []countedLink         // See MayBeSecond

	padding atomic.Pointer[paddingParams] // See SetParams

	dial func(Relay, *slog.Logger) (*Link, error) // Set by tests; HandshakeWithRelay if nil
}

// sharedLink is a link and its use by circuits.
type sharedLink struct {
	relay Relay
	ready chan struct{} // Closed when the handshake is over and link or err is set
	link  *Link
	err   error

	// Guarded by Links.mu.
	shares   int
	openedAt time.Time
	created  int         // How many circuits were created on the link
	idle     *time.Timer // Closes the link; nil if it has circuits
}

// Share is the part that one circuit has in a link. The circuit must not close
// the link, but call Release when it has ended.
type Share struct {
	Link *Link
	// Reused is whether the link was open before. Such a link can have died
	// unnoticed, for example while the computer was suspended.
	Reused bool

	links   *Links
	shared  *sharedLink
	created int // shared.created when the circuit began
	release sync.Once
}

// Get returns a share in the link to the relay, for one circuit. It opens a link if
// there is none. Calls at the same time wait for the same handshake, and all get
// its error if it fails.
func (ls *Links) Get(relay Relay, logger *slog.Logger) (*Share, error) {
	share := &Share{links: ls}

	ls.mu.Lock()
	s := ls.open[relay]
	if s != nil && s.expired() {
		ls.retire(s)
		s = nil
	}
	first := s == nil
	if first {
		s = &sharedLink{relay: relay, ready: make(chan struct{})}
		if ls.open == nil {
			ls.open = make(map[Relay]*sharedLink)
		}
		ls.open[relay] = s
	}
	s.shares++
	s.stopIdle()
	share.shared, share.Reused, share.created = s, s.link != nil, s.created
	ls.mu.Unlock()

	if first {
		ls.connect(s, logger)
	}
	<-s.ready
	if s.err != nil {
		return nil, s.err
	}
	share.Link = s.link
	return share, nil
}

// connect opens the link, and watches it from then on.
func (ls *Links) connect(s *sharedLink, logger *slog.Logger) {
	dial := ls.dial
	if dial == nil {
		dial = func(relay Relay, logger *slog.Logger) (*Link, error) {
			if ls.Dial != nil {
				return handshakeWithRelay(ls.Dial, relay, logger)
			}
			return HandshakeWithRelay(relay, logger)
		}
	}
	l, err := dial(s.relay, logger)

	ls.mu.Lock()
	defer ls.mu.Unlock()
	defer close(s.ready)
	if err != nil {
		s.err = err
		delete(ls.open, s.relay)
		return
	}
	s.link, s.openedAt = l, time.Now()
	ls.opened(s)
	if l.padder != nil {
		ls.padding.CompareAndSwap(nil, newPaddingParams(nil))
		l.padder.params = &ls.padding
	}
	l.Watch(logger)
	l.watch.onSilent = func() { ls.silent(s) }
	l.StartReadLoop()
	go func() {
		<-l.LinkDone()
		_ = l.Close()
		ls.mu.Lock()
		defer ls.mu.Unlock()
		ls.retire(s)
		ls.ended(s)
	}()
}

// silent handles a link that has gone silent.
func (ls *Links) silent(s *sharedLink) {
	s.link.lost.Store(true)
	ls.mu.Lock()
	ls.retire(s)
	opened := s.openedAt
	ls.mu.Unlock()
	if ls.OnSilent != nil {
		ls.OnSilent(s.relay, opened)
	}
}

// expired reports whether the link is dead or too old for new circuits. Caller
// must hold Links.mu.
func (s *sharedLink) expired() bool {
	if s.link == nil {
		return false // Still being opened
	}
	select {
	case <-s.link.LinkDone():
		return true
	default:
		return time.Since(s.openedAt) >= maxLinkAge
	}
}

// retire stops new circuits from using the link. The circuits that it has go on,
// and it is closed when they have ended. Caller must hold ls.mu.
func (ls *Links) retire(s *sharedLink) {
	if ls.open[s.relay] != s {
		return
	}
	delete(ls.open, s.relay)
	s.stopIdle()
	if s.shares == 0 {
		go func() { _ = s.link.Close() }() // Can block if the relay does not read
	}
}

// stopIdle keeps the link from being closed. Caller must hold Links.mu.
func (s *sharedLink) stopIdle() {
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
	}
}

// Created reports that the relay created the circuit.
func (sh *Share) Created() {
	sh.links.mu.Lock()
	defer sh.links.mu.Unlock()
	sh.shared.created++
}

// CreateFailed reports that the relay did not create the circuit. Unless it has
// created another one in the meantime, no more circuits are put on the link. The
// result is whether this says something about the relay itself: only a new link
// does, because one that was open before may have died.
func (sh *Share) CreateFailed() bool {
	sh.links.mu.Lock()
	defer sh.links.mu.Unlock()
	if sh.shared.created != sh.created { // Not times: they can be equal, as some clocks tick coarsely
		return false
	}
	sh.links.retire(sh.shared)
	return !sh.Reused
}

// Release gives the share up. It can be called more than once.
func (sh *Share) Release() {
	sh.release.Do(func() { sh.links.release(sh.shared) })
}

func (ls *Links) release(s *sharedLink) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	s.shares--
	if s.shares > 0 {
		return
	}
	if ls.open[s.relay] != s {
		go func() { _ = s.link.Close() }() // Can block if the relay does not read
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(idleTimeout+rand.N(idleTimeout/2), func() {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		if s.idle == timer { // Otherwise the link was used again just now
			ls.retire(s)
		}
	})
	s.idle = timer
}
