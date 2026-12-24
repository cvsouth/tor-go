package socks

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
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

// upload reads what an application sends, and passes it on once there is a Tor stream. It
// reads ahead, because only that shows that the application has closed its connection while
// nothing can be passed on. If the application had sent more than maxReadAhead, that only
// shows when the server reads further, see look.
type upload struct {
	conn    net.Conn
	owner   owner
	gone    context.Context // done when the application has closed the connection
	setGone context.CancelFunc
	further *atomic.Int64 // how much is in the more of all uploads
	closing sync.Once     // of stream
	ended   atomic.Bool   // to make room for another connection

	mu       sync.Mutex
	changed  sync.Cond      // for data, eof, over and limit
	stream   io.WriteCloser // nil until it is open
	data     []byte         // read, but not yet given to the stream
	more     [][]byte       // what follows data, if the server has read further than usual
	held     int            // how much is in data and more
	limit    int            // of held. It is only above maxReadAhead during a look
	full     bool           // read waits because of the limit
	looked   time.Time      // when the last look began
	eof      bool           // nothing follows
	over     bool           // the stream takes nothing any more
	closed   time.Time      // when the application closed the connection, which can show before eof
	leftover bool           // there was more than usual left to send then
	since    time.Time      // when the stream was given the piece it has not taken, zero if it has
	gotOn    time.Time      // when it was given a piece or took one

	allRead, allSent chan struct{} // closed when read and send are done
}

// owner is who an upload is for: a user, as told apart by credentials, and a host.
type owner struct{ user, host string }

// startReading begins to read what the application sends after its request. The caller has
// to call untrackUpload when the connection has ended.
func (s *Server) startReading(conn net.Conn, req circpool.Request) *upload {
	u := &upload{
		conn:    conn,
		owner:   owner{req.Isolation, req.Host},
		further: &s.further,
		limit:   maxReadAhead,
		allRead: make(chan struct{}),
		allSent: make(chan struct{}),
	}
	u.gone, u.setGone = context.WithCancel(context.Background())
	u.changed.L = &u.mu
	s.trackUpload(u)
	_ = conn.SetReadDeadline(time.Time{}) // how long the request can take is limited elsewhere
	go u.read()
	return u
}

// stop ends the reading, so that the caller can read from the connection.
func (u *upload) stop() {
	u.takeNoMore()
	_ = u.conn.SetReadDeadline(time.Unix(1, 0)) // makes the read return
	<-u.allRead
}

// start begins to pass on what is read. When the application has closed its connection and
// the stream has taken everything, that closes the stream.
func (u *upload) start(stream io.WriteCloser) {
	u.mu.Lock()
	u.stream = stream
	u.mu.Unlock()
	go u.send()
	context.AfterFunc(u.gone, u.limitRest)
}

// read reads from the connection until it is closed.
func (u *upload) read() {
	buf := make([]byte, maxReadAhead/2)
	for room := len(buf); room > 0; {
		n, err := u.conn.Read(buf[:room])
		room = min(u.add(buf[:n], err), len(buf))
	}
	close(u.allRead)
}

// add adds what was read, and waits until there is room for more. It returns how much, or
// 0 if nothing more can be read.
func (u *upload) add(data []byte, err error) (room int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	defer u.changed.Broadcast()
	switch {
	case u.over: // take it anyway: the application may not read before it has sent everything
	case u.held < maxReadAhead && len(u.more) == 0:
		u.data = append(u.data, data...)
		u.held += len(data)
	default:
		last := len(u.more) - 1
		if last < 0 || cap(u.more[last])-len(u.more[last]) < len(data) {
			u.more = append(u.more, make([]byte, 0, maxReadAhead/2))
			last++
		}
		u.more[last] = append(u.more[last], data...)
		u.held += len(data)
		u.further.Add(int64(len(data)))
	}
	if err != nil {
		u.eof = true
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			u.noteClosed()
		}
		return 0
	}
	u.changed.Broadcast()
	for u.held >= u.limit || u.held >= maxReadAhead && u.further.Load() >= maxFurther {
		if u.limit > maxReadAhead { // The application goes on sending, so it is there
			u.limit = maxReadAhead
		}
		u.full = true
		u.changed.Wait()
		u.full = false
	}
	return u.limit - u.held
}

// noteClosed notes that the application has closed the connection. The caller holds mu.
func (u *upload) noteClosed() {
	if !u.closed.IsZero() {
		return
	}
	u.closed, u.leftover = time.Now(), u.leftover || u.held > maxReadAhead
	u.setGone()
}

// leftBehind notes that the application has closed the connection and that there is more to
// read from it than usual.
func (u *upload) leftBehind() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.leftover = true
	u.noteClosed()
}

// appClosed is noteClosed for a caller that does not hold mu.
func (u *upload) appClosed() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.noteClosed()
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
	u.held -= len(data)
	if u.data = sent[:0]; len(u.more) > 0 {
		u.data, u.more[0] = u.more[0], nil
		u.more = u.more[1:]
		u.further.Add(-int64(len(u.data)))
	}
	if u.held < maxReadAhead {
		u.limit = maxReadAhead
	}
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
	u.since, u.gotOn = t, time.Now()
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
	for _, data := range u.more {
		u.further.Add(-int64(len(data)))
	}
	u.over, u.data, u.more, u.held = true, nil, nil, 0
	u.changed.Broadcast()
}

// closeStream closes the stream, if there is one. A Write that waits for the line to the
// relay can go on for minutes after that, so nothing else may wait for it.
func (u *upload) closeStream() {
	u.takeNoMore()
	u.mu.Lock()
	stream := u.stream
	u.mu.Unlock()
	if stream != nil {
		u.closing.Do(func() { _ = stream.Close() })
	}
}

// end closes the connection and the stream, for which it does not wait: if the line to the
// relay is blocked, that takes up to a second.
func (u *upload) end() {
	u.ended.Store(true)
	_ = u.conn.Close()
	go u.closeStream()
}
