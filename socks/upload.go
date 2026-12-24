package socks

import (
	"cmp"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
)

// A destination can stop taking data, or a relay can stop acknowledging it. An upload then
// waits for as long as the application wants it to. These are the exceptions, without
// which connections that nobody uses any more would take all places in the server.
const (
	// closedLimit is how long an upload can wait after the application has closed its
	// connection.
	closedLimit = 5 * time.Minute
	// stalledLimit is how long it can wait if all places are taken and another connection
	// needs one.
	stalledLimit = 20 * time.Second
)

// maxReadAhead is how much of an upload can be read before it can be sent.
const maxReadAhead = 32 << 10

// uploadPiece is how much the stream is given at once: what it sends together. Whether it
// takes that shows whether an upload is only slow.
const uploadPiece = 8 * circuit.MaxRelayDataLen

// upload passes on what an application sends to a Tor stream. It reads ahead, because only
// that shows that the application has closed its connection while the stream takes
// nothing. If the application had sent more than maxReadAhead, that does not show.
type upload struct {
	conn    net.Conn
	stream  io.WriteCloser
	closing sync.Once // of stream
	owner   owner

	mu      sync.Mutex
	changed sync.Cond // for data, eof and over
	data    []byte    // read, but not yet given to the stream
	eof     bool      // nothing follows data
	closed  bool      // the application has closed the connection, which can show before eof
	over    bool      // the stream takes nothing any more
	since   time.Time // when the stream was given the piece it has not taken, zero if it has

	allRead, allSent chan struct{} // closed when read and send are done
}

// owner is who an upload is for: a user, as told apart by credentials, and a host.
type owner struct{ user, host string }

// startUpload begins to pass on early, and then what arrives on conn. When the application
// has closed its connection and the stream has taken everything, it closes the stream.
func startUpload(conn net.Conn, stream io.ReadWriteCloser, req circpool.Request, early []byte) *upload {
	u := &upload{
		conn:    conn,
		stream:  stream,
		owner:   owner{req.Isolation, req.Host},
		data:    early,
		allRead: make(chan struct{}),
		allSent: make(chan struct{}),
	}
	u.changed.L = &u.mu
	go u.read()
	go u.send()
	return u
}

// read reads from the connection until it is closed.
func (u *upload) read() {
	buf := make([]byte, maxReadAhead/2)
	room := len(buf)
	for err := error(nil); err == nil; {
		var n int
		n, err = u.conn.Read(buf[:room])
		u.mu.Lock()
		if !u.over { // otherwise take it anyway: the application may not read before it has sent everything
			u.data = append(u.data, buf[:n]...)
		}
		u.eof = err != nil
		u.changed.Broadcast()
		for len(u.data) >= maxReadAhead && !u.over {
			u.changed.Wait()
		}
		room = min(len(buf), maxReadAhead-len(u.data))
		u.mu.Unlock()
	}
	close(u.allRead)
	u.appClosed()
}

// appClosed notes that the application has closed the connection. The rest of the upload
// has only so much time from then on.
func (u *upload) appClosed() {
	u.mu.Lock()
	known := u.closed
	u.closed = true
	u.mu.Unlock()
	if !known {
		go u.limitRest()
	}
}

// limitRest closes the stream if it does not take the rest of the upload.
func (u *upload) limitRest() {
	for {
		left := closedLimit - u.waited()
		if left <= 0 {
			u.closeStream()
			return
		}
		select {
		case <-u.allSent:
			return
		case <-time.After(left):
		}
	}
}

// send gives the stream what is read.
func (u *upload) send() {
	defer close(u.allSent)
	var data []byte
	for {
		if data = u.next(data); len(data) == 0 {
			// The application closed, and all it sent has been passed on. Tor
			// streams have no half-close, so end the stream, as C Tor does.
			u.closeStream()
			return
		}
		if err := u.write(data); err != nil {
			u.takeNoMore()
			// If the relay has ended the stream, the end of the response may still be
			// waiting to be read, and closing the stream would discard it. Leave that to
			// relay, which sees the end too.
			if !errors.Is(err, io.ErrClosedPipe) {
				u.closeStream()
			}
			return
		}
	}
}

// next waits for data and returns it, or nothing after the last. It reuses the memory of
// what it returned before, unless there is nothing to do.
func (u *upload) next(sent []byte) []byte {
	u.mu.Lock()
	defer u.mu.Unlock()
	for len(u.data) == 0 && !u.eof {
		sent, u.data = nil, nil
		u.changed.Wait()
	}
	data := u.data
	u.data = sent[:0]
	u.changed.Broadcast()
	return data
}

// write gives data to the stream, piece by piece.
func (u *upload) write(data []byte) error {
	defer u.setSince(time.Time{})
	for piece := range slices.Chunk(data, uploadPiece) {
		u.setSince(time.Now())
		if _, err := u.stream.Write(piece); err != nil {
			return err
		}
	}
	return nil
}

func (u *upload) setSince(t time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.since = t
}

// waited returns for how long the stream has taken nothing.
func (u *upload) waited() time.Duration {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.since.IsZero() {
		return 0
	}
	return time.Since(u.since)
}

// takeNoMore has read go on without waiting for the stream.
func (u *upload) takeNoMore() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.over, u.data = true, nil
	u.changed.Broadcast()
}

// closeStream closes the stream. A Write that waits for the line to the relay can go on
// for minutes after that, so nothing else may wait for it.
func (u *upload) closeStream() {
	u.takeNoMore()
	u.closing.Do(func() { _ = u.stream.Close() })
}

// end closes the connection and the stream.
func (u *upload) end() {
	_ = u.conn.Close()
	u.closeStream()
}

// endStalled ends an upload that has stalled, if there is one. It is one of the user, and
// then of the host, whose uploads have waited longest in all. So those of others stay, even
// if that means that a new connection has to wait.
func (s *Server) endStalled() {
	s.mu.Lock()
	defer s.mu.Unlock()
	waited := make(map[*upload]time.Duration)
	users, hosts := make(map[string]time.Duration), make(map[owner]time.Duration)
	for u := range s.uploads {
		waited[u] = u.waited()
		// Beyond the limit it makes no difference: a single upload can wait for hours.
		counts := min(waited[u], stalledLimit)
		users[u.owner.user] += counts
		hosts[u.owner] += counts
	}
	var worst *upload
	for u := range waited {
		if worst == nil || cmp.Or(
			cmp.Compare(users[u.owner.user], users[worst.owner.user]),
			cmp.Compare(hosts[u.owner], hosts[worst.owner]),
			cmp.Compare(waited[u], waited[worst])) > 0 {
			worst = u
		}
	}
	if worst == nil || waited[worst] < stalledLimit {
		return
	}
	delete(s.uploads, worst) // so that it is not chosen again
	go worst.end()           // takes up to a second if the line to the relay is blocked
	s.Logger.Debug("ended a connection whose upload had stalled, to make room for another")
}
