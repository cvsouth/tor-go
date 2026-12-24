package socks

import (
	"cmp"
	"net"
	"time"
)

// When all places are taken and another connection needs one, the server looks for those
// that nobody uses any more. A web page can leave behind as many as it likes, by starting
// uploads and ending them again.
//
// But an application that has closed its connection may still want the rest of the upload to
// arrive: an FTP client closes it at the end of a file, and waits on another connection for the
// server to say that it has the file. If the rest is lost, neither of them notices. So a few such
// uploads have as much time as others.
const (
	// manyClosed is how many a user can have before they make room. FTP clients send up to 10
	// files at once.
	manyClosed = 20
	// requestPatience is how long a connection can go without a complete request then.
	// Applications send it at once, but browsers also open connections that they may need.
	requestPatience = 3 * time.Second
	// closedPatience is how long one of many such uploads can have stood still before it makes
	// room at once. Before others do, the server looks for one that has.
	closedPatience = time.Second

	// lookSize is how much further than usual the server reads to find out whether an
	// application is still there. If that has closed the connection, the system still keeps
	// what it had sent: on Linux 1.6 to 1.9 MB from a browser, and up to 2.6 MB if a program
	// writes it all at once.
	lookSize = 3 << 20
	// maxLook is the limit for one connection, if it is looked at several times.
	maxLook = 3 * lookSize
	// maxFurther is the limit for all connections together.
	maxFurther = 64 << 20
	// lookTime is when the server looks at another connection as well. A look takes a
	// millisecond, but it has no result if the application is there and sends nothing.
	lookTime = 5 * time.Millisecond
	// lookAgain is when a connection can be looked at again. The application may have closed
	// it just after the last look.
	lookAgain = time.Second
)

// waitForSlot takes one of the slots, which limit the number of connections. While there is
// none, new connections wait, and makeRoom looks for one. It returns false if the server is
// closed.
func (s *Server) waitForSlot(slots chan<- struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
	}
	const reason = "too many connections: new ones wait until another ends"
	if s.refusals.Allow(reason) {
		s.Logger.Warn(reason, "limit", cap(slots))
	}
	for {
		select {
		case slots <- struct{}{}:
			return true
		case <-time.After(s.makeRoom()):
		case <-s.done:
			return false
		}
	}
}

// makeRoom ends a connection that nobody uses any more. If it knows of none, it tries to find
// one. A connection whose application is there is left alone, except for an upload that has
// stalled. It returns when to call it again if there is no slot by then.
func (s *Server) makeRoom() (wait time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var known [appStates]waits
	for i := range known {
		known[i] = make(waits)
	}
	for u := range s.uploads {
		state, since := u.appState()
		known[state][u] = since
	}
	surplus := known[appClosed].surplus(known[appThere])
	if surplus != nil && known[appClosed][surplus] >= closedPatience {
		s.endUpload(surplus)
		return lookTime
	}
	if conn := s.withoutRequest(); conn != nil {
		_ = conn.Close()
		return lookTime
	}
	wait, ok := s.findClosed(known[appUnknown])
	if ok {
		return wait
	}
	if surplus != nil {
		s.endUpload(surplus)
		return lookTime
	}
	waiting := make(waits)
	for u := range s.uploads {
		waiting[u] = u.waited()
	}
	if u := waiting.worst(stalledLimit); waiting[u] >= stalledLimit {
		s.endUpload(u)
		s.Logger.Debug("ended a connection whose upload had stalled, to make room for another")
		return time.Second
	}
	return wait
}

// findClosed finds out which applications have closed their connections, or begins to, and
// returns when to call makeRoom again. It is not ok if it has found nothing. The caller holds
// s.mu, which is free in the meantime.
func (s *Server) findClosed(unknown waits) (wait time.Duration, ok bool) {
	start := time.Now()
	switch {
	case len(unknown) == 0:
		return time.Second, false
	case start.Before(s.nextCheck):
		return min(time.Second, s.nextCheck.Sub(start)), false
	}
	s.mu.Unlock()
	untold, found := checkSockets(unknown)
	s.mu.Lock()
	// That can take 50 ms if the computer has many sockets, so spend a tenth of the time on it.
	s.nextCheck = time.Now().Add(9 * time.Since(start))
	switch {
	case found:
		return 0, true
	case len(untold) > 0 && s.further.Load() <= maxFurther-lookSize:
		untold.worst(1).look()
		return lookTime, true
	}
	return time.Second, false
}

// endUpload ends a connection. The caller holds s.mu.
func (s *Server) endUpload(u *upload) {
	delete(s.uploads, u) // so that it is not chosen again
	u.end()
}

// withoutRequest returns the oldest connection without a complete request, if it has had
// enough time for that. The caller holds s.mu.
func (s *Server) withoutRequest() (oldest net.Conn) {
	since := time.Now().Add(-requestPatience)
	for conn, accepted := range s.asking {
		if !accepted.After(since) {
			oldest, since = conn, accepted
		}
	}
	return oldest
}

// appState is what is known about an application.
type appState int

const (
	appThere   appState = iota
	appUnknown          // more is waiting from it than the server reads, so nobody knows
	appClosed           // it has closed the connection
	appStates  = iota
)

// appState returns what is known about the application. If it has closed the connection, it
// also returns for how long the rest of the upload has not got on, and if that is unknown, when
// the last look was. It counts as there if it has been looked at not long ago.
func (u *upload) appState() (appState, time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	looked := time.Since(u.looked)
	switch {
	case u.gone.Err() != nil:
		return appClosed, time.Since(u.gotOn)
	case u.full && u.held <= maxLook-lookSize && looked >= lookAgain:
		return appUnknown, looked
	}
	return appThere, 0
}

// look has read go on further than usual. If the application has closed the connection,
// that shows then.
func (u *upload) look() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.looked = time.Now()
	u.limit = u.held + lookSize
	u.changed.Broadcast()
}

// waits is for how long some uploads have been in a state.
type waits map[*upload]time.Duration

// worst returns the upload that has waited longest: of those of the user, and then of the
// host, whose uploads have waited longest in all. So uploads of others are left out of it,
// even if that means that a new connection has to wait. How long one has waited beyond the
// limit makes no difference to the sum, as that can be hours.
func (w waits) worst(limit time.Duration) *upload {
	users, hosts := make(map[string]time.Duration), make(map[owner]time.Duration)
	for u, waited := range w {
		users[u.owner.user] += min(waited, limit)
		hosts[u.owner] += min(waited, limit)
	}
	var worst *upload
	for u := range w {
		if worst == nil || cmp.Or(
			cmp.Compare(users[u.owner.user], users[worst.owner.user]),
			cmp.Compare(hosts[u.owner], hosts[worst.owner]),
			cmp.Compare(w[u], w[worst])) > 0 {
			worst = u
		}
	}
	return worst
}

// surplus returns one of the uploads whose applications have closed the connection, if a user
// has more than manyClosed of them: one for a host that has so many too, or else for one to
// which nobody has another connection, on which an application could wait for the end of the
// upload. Of these, it is the one that has not got on for longest.
func (w waits) surplus(there waits) *upload {
	users, hosts, used := make(map[string]int), make(map[owner]int), make(map[owner]int)
	for u := range w {
		users[u.owner.user]++
		hosts[u.owner]++
	}
	for u := range there {
		used[u.owner] = 1
	}
	var surplus *upload
	for u := range w {
		if users[u.owner.user] > manyClosed && (surplus == nil || cmp.Or(
			cmp.Compare(users[u.owner.user], users[surplus.owner.user]),
			cmp.Compare(max(hosts[u.owner], manyClosed), max(hosts[surplus.owner], manyClosed)),
			cmp.Compare(used[surplus.owner], used[u.owner]),
			cmp.Compare(w[u], w[surplus])) > 0) {
			surplus = u
		}
	}
	return surplus
}
