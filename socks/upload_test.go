package socks

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circpool"
)

// slowStream is a stream that needs some time for each Write, or for ever if that is 0.
type slowStream struct {
	*fakeRemote
	each  time.Duration
	taken atomic.Int64  // bytes
	calls atomic.Int64  // of Write that took something
	stuck chan struct{} // if not nil, Write only returns when this is closed, whatever else happens
}

func newSlowStream(each time.Duration) *slowStream {
	return &slowStream{fakeRemote: &fakeRemote{closed: make(chan struct{})}, each: each}
}

func (s *slowStream) Write(p []byte) (int, error) {
	if s.stuck != nil {
		<-s.stuck
		return 0, net.ErrClosed
	}
	var done <-chan time.Time
	if s.each > 0 {
		done = time.After(s.each)
	}
	select {
	case <-done:
		s.taken.Add(int64(len(p)))
		s.calls.Add(1)
		return len(p), nil
	case <-s.closed:
		return 0, net.ErrClosed
	}
}

func isDone(done <-chan struct{}) bool {
	synctest.Wait()
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// halfConn is a net.Pipe that looks as if it could be closed on one side, like TCP.
type halfConn struct{ net.Conn }

func (halfConn) CloseWrite() error { return nil }

// startPipeRelay is startRelay for use with synctest. early is what the application has sent
// before there was a stream.
func startPipeRelay(s *Server, stream io.ReadWriteCloser, req circpool.Request, early []byte) (app net.Conn, done chan struct{}) {
	app, pipe := net.Pipe()
	conn := halfConn{pipe}
	done = make(chan struct{})
	go func() {
		defer close(done)
		up := s.startReading(conn, req)
		defer s.untrackUpload(up)
		up.add(early, nil)
		_ = s.relay(stream, up)
		_ = conn.Close()
	}()
	return app, done
}

// TestUploadAfterApplicationHasClosed checks for how long a connection goes on that the
// application has closed.
func TestUploadAfterApplicationHasClosed(t *testing.T) {
	const size = 10 * uploadPiece
	for _, tt := range []struct {
		name  string
		each  time.Duration // that the stream needs for a piece
		early int           // how much of the upload came before the stream was open
		taken int
	}{
		{"nothing is taken", 0, 0, 0},
		{"nothing is taken, early data", 0, uploadPiece / 10, 0},
		{"slow", closedLimit - time.Second, 0, size},
	} {
		synctest.Test(t, func(t *testing.T) {
			stream := newSlowStream(tt.each)
			app, done := startPipeRelay(&Server{}, stream, circpool.Request{}, make([]byte, tt.early))
			_ = app.SetWriteDeadline(time.Now().Add(time.Millisecond)) // takes no more than maxReadAhead
			_, _ = app.Write(make([]byte, maxReadAhead-tt.early))
			sent := time.Now()
			_ = app.SetWriteDeadline(time.Time{})
			if tt.each > 0 {
				_, _ = app.Write(make([]byte, size-maxReadAhead))
			}
			_ = app.Close()

			for !isDone(done) && time.Since(sent) < 24*time.Hour {
				time.Sleep(time.Second)
			}
			want := closedLimit
			if tt.each > 0 {
				want = time.Duration(stream.calls.Load()) * tt.each // as soon as all is sent
			}
			if d := time.Since(sent); d < want-time.Second || d > want+time.Second {
				t.Errorf("%s: the connection ended after %v, want %v", tt.name, d, want)
			}
			if got := int(stream.taken.Load()); got != tt.taken {
				t.Errorf("%s: the stream took %d bytes, want %d", tt.name, got, tt.taken)
			}
			_, _ = stream.Close(), app.Close()
			<-done
		})
	}
}

// TestStalledUploadStays checks that an upload that waits is left alone as long as the
// application is there, and that the server does not read all of it meanwhile.
func TestStalledUploadStays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream := newSlowStream(0)
		app, done := startPipeRelay(&Server{}, stream, circpool.Request{}, nil)
		_ = app.SetWriteDeadline(time.Now().Add(24 * time.Hour))
		if n, _ := app.Write(make([]byte, 10*maxReadAhead)); n > 2*maxReadAhead {
			t.Errorf("the server has read %d bytes", n)
		}
		if isDone(done) {
			t.Error("the connection has ended")
		}
		_, _ = stream.Close(), app.Close()
		<-done
	})
}

// TestBlockedLineKeepsNoSlot checks that a connection ends although a write to its stream
// goes on, as it can for minutes while the line to the relay is blocked.
func TestBlockedLineKeepsNoSlot(t *testing.T) {
	for _, tt := range []struct {
		name string
		size int // of the upload
		end  func(s *Server, stream *slowStream, app net.Conn)
		want time.Duration
	}{
		{"application closes", maxReadAhead, func(_ *Server, _ *slowStream, app net.Conn) { _ = app.Close() }, closedLimit},
		{"destination closes", 10 * maxReadAhead, func(_ *Server, stream *slowStream, _ net.Conn) { _ = stream.Close() }, lingerTimeout},
		{"slot is needed", 10 * maxReadAhead, func(s *Server, _ *slowStream, _ net.Conn) {
			needPlace(s)
		}, stalledLimit + 2*time.Second}, // it first finds out whether the application is there
	} {
		synctest.Test(t, func(t *testing.T) {
			s, stream := &Server{Logger: slog.New(slog.DiscardHandler)}, newSlowStream(0)
			stream.stuck = make(chan struct{})
			app, done := startPipeRelay(s, stream, circpool.Request{}, nil)
			go func() { _, _ = app.Write(make([]byte, tt.size)) }()
			synctest.Wait()

			start := time.Now()
			tt.end(s, stream, app)
			for !isDone(done) && time.Since(start) < time.Hour {
				time.Sleep(time.Second)
			}
			if d := time.Since(start); d > tt.want {
				t.Errorf("%s: the connection ended after %v, want %v", tt.name, d, tt.want)
			}
			close(stream.stuck)
			_, _ = stream.Close(), app.Close()
			<-done
		})
	}
}

// resetConn is a connection that the application has reset although it had sent more than
// the server has read.
type resetConn struct {
	net.Conn
	unread int
}

func (c *resetConn) Read(p []byte) (int, error) {
	n := min(len(p), c.unread)
	if c.unread -= n; n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

func (*resetConn) Write([]byte) (int, error)       { return 0, syscall.ECONNRESET }
func (*resetConn) SetReadDeadline(time.Time) error { return nil }

// TestResetShowsWhenResponseArrives checks that the server notices a reset by writing if it
// cannot read.
func TestResetShowsWhenResponseArrives(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream := newSlowStream(0)
		stream.response = io.MultiReader(strings.NewReader("a response"), readerFunc(func([]byte) (int, error) {
			<-stream.closed
			return 0, net.ErrClosed
		}))
		start := time.Now()
		s := new(Server)
		_ = s.relay(stream, s.startReading(&resetConn{unread: 10 * maxReadAhead}, circpool.Request{}))
		if d := time.Since(start); d != closedLimit {
			t.Errorf("the connection ended after %v, want %v", d, closedLimit)
		}
	})
}

// slotServer has a server with a few slots handle uploads.
type slotServer struct {
	t *testing.T
	Server
	slots chan struct{}
}

// upload waits for a slot, and then starts an upload that the application does not end. It
// returns the stream, which takes a piece in the given time.
func (s *slotServer) upload(user, host string, each time.Duration) *slowStream {
	s.t.Helper()
	if !s.waitForSlot(s.slots) {
		s.t.Fatal("the server is closed")
	}
	stream := newSlowStream(each)
	app, done := startPipeRelay(&s.Server, stream, circpool.Request{Host: host, Isolation: user}, nil)
	go func() {
		<-done
		<-s.slots
	}()
	go func() { _, _ = app.Write(make([]byte, 100*maxReadAhead)) }()
	return stream
}

// TestStalledUploadsMakeRoom checks that new connections get a slot if somebody has taken
// them all for uploads that do not get on, and that nobody else pays for that.
func TestStalledUploadsMakeRoom(t *testing.T) {
	for _, users := range [][2]string{{"page", "program"}, {"", ""}} { // told apart by user, or only by host
		synctest.Test(t, func(t *testing.T) {
			s := &slotServer{t: t, Server: Server{Logger: slog.New(slog.DiscardHandler)}, slots: make(chan struct{}, 20)}
			page, program := users[0], users[1]
			var good, bad []*slowStream
			good = append(good, s.upload(program, "paused.example", 0))
			good = append(good, s.upload(program, "idle.example", time.Millisecond)) // soon has all
			time.Sleep(10 * time.Hour)
			for i := range 6 {
				good = append(good, s.upload(program, fmt.Sprintf("%d.example", i), 2*time.Second))
			}
			time.Sleep(time.Minute)
			for i := range 12 {
				host := "page.example"
				if page != program {
					host = fmt.Sprintf("page%d.example", i)
				}
				bad = append(bad, s.upload(page, host, 0))
			}
			time.Sleep(5 * time.Second) // by now they have waited longer in all than the good ones

			for i := range 10 {
				start := time.Now()
				good = append(good, s.upload("another", "another.example", time.Second))
				if d := time.Since(start); i == 0 && d < stalledLimit-6*time.Second || d > stalledLimit {
					t.Errorf("connection %d had to wait %v", i, d)
				}
			}
			for i, stream := range good {
				if isDone(stream.closed) {
					t.Errorf("users %q: upload %d was ended for another one", users, i)
				}
			}
			for _, stream := range append(good, bad...) {
				_ = stream.Close()
			}
			time.Sleep(time.Minute)
			s.mu.Lock()
			defer s.mu.Unlock()
			if n := len(s.uploads); n > 0 {
				t.Errorf("users %q: %d uploads are still counted", users, n)
			}
		})
	}
}

// TestSlowUploadsAreNotEnded checks that uploads which get on, or have nothing to send for
// now, keep their slots, even if a new connection has to wait for that.
func TestSlowUploadsAreNotEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &slotServer{t: t, Server: Server{Logger: slog.New(slog.DiscardHandler)}, slots: make(chan struct{}, 3)}
		streams := []*slowStream{s.upload("", "idle.example", time.Millisecond)}
		for range 2 {
			streams = append(streams, s.upload("", "slow.example", stalledLimit-time.Second))
		}
		time.AfterFunc(time.Hour, func() { _ = streams[1].Close() })
		start := time.Now()
		streams = append(streams, s.upload("", "new.example", 0))
		if d := time.Since(start); d < time.Hour {
			t.Errorf("an upload was ended after %v", d)
		}
		for _, stream := range streams {
			_ = stream.Close()
		}
		time.Sleep(time.Minute)
	})
}

// needPlace does what waitForSlot does until it ends a connection.
func needPlace(s *Server) {
	uploads := func() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.uploads) }
	for before := uploads(); uploads() == before; {
		time.Sleep(s.makeRoom())
	}
}

// TestStalledUploadIsEndedOnce checks that a stream which cannot be closed at once does not
// keep the next stalled upload from being ended.
func TestStalledUploadIsEndedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Server{Logger: slog.New(slog.DiscardHandler)}
		closing := make(chan struct{})
		var ended []chan struct{}
		for range 2 {
			app, done := startPipeRelay(s, hangingStream{newSlowStream(0), closing}, circpool.Request{}, nil)
			ended = append(ended, done)
			go func() { _, _ = app.Write(make([]byte, 10*maxReadAhead)) }()
			time.Sleep(time.Second) // so that the first is the one that has waited longest
		}
		needPlace(s)
		needPlace(s)
		close(closing)
		if !isDone(ended[0]) || !isDone(ended[1]) {
			t.Error("not both uploads were ended")
			time.Sleep(time.Hour)
		}
	})
}

// hangingStream is a stream that does not close until a channel is closed.
type hangingStream struct {
	*slowStream
	closing chan struct{}
}

func (s hangingStream) Close() error {
	<-s.closing
	return s.slowStream.Close()
}

// TestFailuresDoNotFillLog checks that requests which fail all the time are logged now and
// then, and those for which there is no slot too.
func TestFailuresDoNotFillLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		s := &Server{Logger: slog.New(slog.NewTextHandler(&log, nil))}
		s.OnionHandler = func(string, uint16) (io.ReadWriteCloser, error) { return nil, errors.New("not found") }
		start := time.Now()
		for time.Since(start) < 150*time.Second {
			app, conn := net.Pipe()
			go func() { _, _ = io.Copy(io.Discard, app) }()
			req := circpool.Request{Host: "a.onion"}
			up := s.startReading(conn, req)
			s.handleOnion(up, req)
			s.untrackUpload(up)
			s.logFailure("connect failed", replyRefused, errors.New("refused"))
			s.logFailure("connect failed", replyFailure, errAppGone)
			_, _ = conn.Close(), app.Close()

			slots := make(chan struct{}, 1)
			slots <- struct{}{}
			time.AfterFunc(100*time.Millisecond, func() { <-slots })
			s.waitForSlot(slots)
		}
		for text, want := range map[string]int{"onion connect failed": 3, "connect failed\" error=refused": 3, "too many connections": 3, errAppGone.Error(): 0} {
			if n := strings.Count(log.String(), text); n != want {
				t.Errorf("%q was logged %d times in 150 s, want %d", text, n, want)
			}
		}
	})
}
