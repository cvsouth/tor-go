package socks

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circpool"
)

// startSmallServer starts a server that can handle only some connections at once. What the
// site does depends on its name.
func startSmallServer(t *testing.T, places int, file []byte) (proxy string) {
	old := maxConns
	t.Cleanup(func() { maxConns = old })
	maxConns = places
	s := &Server{
		OnionDialContext: func(ctx context.Context, req circpool.Request) (io.ReadWriteCloser, error) {
			stream := newSlowStream(100 * time.Millisecond)
			switch req.Host {
			case "silent.onion":
				<-ctx.Done()
				return nil, ctx.Err()
			case "file.onion":
				stream.response = bytes.NewReader(file)
			}
			return stream, nil
		},
	}
	t.Cleanup(func() { _ = s.Close() }) // or what is left of uploads takes much memory
	return startServer(t, newFakeNetwork(acceptAll), circpool.PoolConfig{Size: 1}, s)
}

// withoutSocketTable has the server do without the table for the rest of the test, as on
// systems that have none.
func withoutSocketTable(t *testing.T) {
	old := socketTable
	t.Cleanup(func() { socketTable = old })
	socketTable = ""
}

// leaveOutOfTable has the server use a copy of the table without the socket at addr.
func leaveOutOfTable(t *testing.T, addr net.Addr) {
	table, err := os.ReadFile(socketTable)
	if err != nil {
		t.Fatal(err)
	}
	var others []string
	for line := range strings.Lines(string(table)) {
		if f := strings.Fields(line); f[1] != inTable(addr) {
			others = append(others, line)
		}
	}
	withoutSocketTable(t)
	socketTable = filepath.Join(t.TempDir(), "tcp")
	if err := os.WriteFile(socketTable, []byte(strings.Join(others, "")), 0o600); err != nil {
		t.Fatal(err)
	}
}

// dialSite asks the proxy for a connection to a site.
func dialSite(proxy, site string) (net.Conn, error) {
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = fmt.Fprintf(c, "\x05\x01\x00\x05\x01\x00\x03%c%s\x00\x50", len(site), site)
	reply := make([]byte, 12)
	if _, err = io.ReadFull(c, reply); err == nil && reply[3] != replySuccess {
		err = fmt.Errorf("reply %d", reply[3])
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// TestGoneApplicationsMakeRoom checks that a new connection does not have to wait for those
// that nobody uses any more, in the states in which this is hard to tell.
func TestGoneApplicationsMakeRoom(t *testing.T) {
	const places = manyClosed + 10
	hosts := 0
	for name, leave := range map[string]func(t *testing.T, proxy string){
		"a long request without an answer": func(t *testing.T, proxy string) {
			c, err := net.Dial("tcp", proxy)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = fmt.Fprintf(c, "POST http://silent.onion/ HTTP/1.1\r\nContent-Length: 100000\r\n\r\n%s", make([]byte, 100_000))
			time.Sleep(10 * time.Millisecond)
			_ = c.Close()
		},
		"an upload that gets on": func(t *testing.T, proxy string) {
			hosts++
			c, err := dialSite(proxy, fmt.Sprintf("slow%d.onion", hosts))
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
			sent, start := 0, time.Now()
			for err == nil { // in pieces, as browsers do
				var n int
				n, err = c.Write(make([]byte, 64<<10))
				sent += n
			}
			_ = c.Close()
			if took := time.Since(start); took > 5*time.Second {
				t.Fatalf("it took %v to send %d bytes and close the connection", took, sent)
			}
		},
		"no request": func(t *testing.T, proxy string) {
			c, err := net.Dial("tcp", proxy)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
		},
	} {
		for _, table := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, socket table %v", name, table), func(t *testing.T) {
				if !table {
					withoutSocketTable(t)
				}
				proxy := startSmallServer(t, places, nil)
				for range places {
					leave(t, proxy)
				}
				start := time.Now()
				for range 5 {
					c, err := dialSite(proxy, "site.onion")
					if err != nil {
						t.Fatalf("after %v: %v", time.Since(start), err)
					}
					defer func() { _ = c.Close() }()
				}
				if took := time.Since(start); took > requestPatience+5*time.Second {
					t.Errorf("new connections had to wait %v", took)
				}
			})
		}
	}
}

// TestGoneApplicationsMakeRoomBeforeStart checks that this is also so for connections that were
// closed while their requests waited for the server to be ready.
func TestGoneApplicationsMakeRoomBeforeStart(t *testing.T) {
	const places = 3
	defer func(n int) { maxConns = n }(maxConns)
	maxConns = places
	ready := make(chan struct{})
	addr, _ := serve(t, &Server{OnionHandler: echo, WaitReadyContext: func(ctx context.Context) error {
		select {
		case <-ready:
		case <-ctx.Done():
		}
		return ctx.Err()
	}}, nil)

	for _, size := range []int{0, 100_000} {
		for range places {
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			_, _ = fmt.Fprintf(c, "\x05\x01\x00\x05\x01\x00\x03\x0aname.onion\x00\x50%s", make([]byte, size))
			if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
				t.Fatalf("a connection has no place, although others that sent %d bytes are closed: %v", size, err)
			}
			_ = c.Close()
		}
	}
	time.AfterFunc(100*time.Millisecond, func() { close(ready) })
	if _, reply := connect(t, addr, nil, "name.onion", 80); reply != replySuccess {
		t.Errorf("reply %d to an application that has waited", reply)
	}
}

// TestSocketTable checks what the server learns from the system about applications that have
// sent more than it reads.
func TestSocketTable(t *testing.T) {
	if len(readSockets()) == 0 {
		t.Skip("this system has no table of its sockets")
	}
	for name, tt := range map[string]struct {
		app        func(c *net.TCPConn)
		gone, told bool
		elsewhere  bool // the application is on another computer
	}{
		"stays":                {func(*net.TCPConn) {}, false, true, false},
		"closes":               {func(c *net.TCPConn) { _ = c.Close() }, true, true, false},
		"closes only one side": {func(c *net.TCPConn) { _ = c.CloseWrite() }, false, true, false},
		"is elsewhere":         {func(*net.TCPConn) {}, false, false, true},
		"resets":               {func(c *net.TCPConn) { _, _ = c.SetLinger(0), c.Close() }, false, false, false}, // closes this end too
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			app, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = app.Close() }()
			conn, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			s := &Server{Logger: slog.New(slog.DiscardHandler)}
			up := s.startReading(conn, circpool.Request{})
			defer up.end()
			_ = app.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			_, _ = app.Write(make([]byte, 10_000_000))
			tt.app(app.(*net.TCPConn))
			if tt.elsewhere {
				leaveOutOfTable(t, app.LocalAddr())
			}

			untold, gone := checkSockets(waits{up: 0})
			if gone != tt.gone || (up.gone.Err() != nil) != tt.gone || (len(untold) == 0) != tt.told {
				t.Errorf("gone: %v, told: %v, want %v and %v", gone, len(untold) == 0, tt.gone, tt.told)
			}
			s.makeRoom()
			if looked := !up.looked.IsZero(); looked == tt.told {
				t.Errorf("the server reads further: %v, although the system has told: %v", looked, tt.told)
			}
		})
	}
}

// TestDownloadsWaitForEachOther checks that a program which wants more connections than there
// are places gets them one after the other.
func TestDownloadsWaitForEachOther(t *testing.T) {
	file := bytes.Repeat([]byte("0123456789"), 30_000)
	proxy := startSmallServer(t, 50, file)
	var program sync.WaitGroup
	for range 200 {
		program.Go(func() {
			c, err := dialSite(proxy, "file.onion")
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = c.Close() }()
			if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, file) {
				t.Errorf("got %d of %d bytes: %v", len(got), len(file), err)
			}
		})
	}
	program.Wait()
}

// TestApplicationsWithoutRequestHaveTime checks when connections without a request make room.
func TestApplicationsWithoutRequestHaveTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Server{Logger: slog.New(slog.DiscardHandler)}
		var apps []net.Conn
		handled := make(chan struct{})
		for range 3 {
			app, conn := net.Pipe()
			go func() { s.handleConn(conn); handled <- struct{}{} }()
			apps = append(apps, app)
			time.Sleep(time.Second)
		}
		for range 10 { // now one after the other becomes 3 seconds old
			before := time.Now()
			s.makeRoom()
			select {
			case <-handled:
			case <-time.After(time.Second):
				continue
			}
			if _, err := apps[0].Write([]byte{5}); err == nil {
				t.Errorf("another connection than the oldest was ended")
			}
			if time.Since(before) > 0 {
				t.Errorf("it took %v", time.Since(before))
			}
			apps = apps[1:]
			time.Sleep(time.Second)
		}
		if len(apps) > 0 {
			t.Errorf("%d connections were not ended", len(apps))
		}
	})
}

// TestOldestWithoutRequestIsEnded checks which connection makes room if several could.
func TestOldestWithoutRequestIsEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, handled := &Server{Logger: slog.New(slog.DiscardHandler)}, make(chan int, 10)
		for i := range cap(handled) {
			app, conn := net.Pipe()
			defer func() { _ = app.Close() }()
			go func() { s.handleConn(conn); handled <- i }()
			time.Sleep(time.Second)
		}
		time.Sleep(requestPatience)
		for want := range cap(handled) {
			s.makeRoom()
			if got := <-handled; got != want {
				t.Fatalf("connection %d was ended before connection %d", got, want)
			}
		}
	})
}

// TestFTPUploadArrives checks that an upload arrives whole if the application closes the
// connection at its end and waits on another one, although all places are taken and others need
// one: both if nobody leaves uploads behind, and if a web page leaves many.
func TestFTPUploadArrives(t *testing.T) {
	old := maxConns
	t.Cleanup(func() { maxConns = old })
	maxConns = manyClosed + 20
	const size = 3_000_000
	for _, tt := range []struct{ page, table bool }{{false, true}, {false, false}, {true, true}, {true, false}} {
		t.Run(fmt.Sprintf("page %v, socket table %v", tt.page, tt.table), func(t *testing.T) {
			if !tt.table {
				withoutSocketTable(t)
			}
			ftp := make(chan *slowStream, 2)
			s := &Server{
				OnionDialContext: func(_ context.Context, req circpool.Request) (io.ReadWriteCloser, error) {
					if req.Host == "ftp.onion" {
						stream := newSlowStream(time.Millisecond)
						ftp <- stream
						return stream, nil
					}
					return newSlowStream(100 * time.Millisecond), nil
				},
			}
			t.Cleanup(func() { _ = s.Close() })
			proxy := startServer(t, newFakeNetwork(acceptAll), circpool.PoolConfig{Size: 1}, s)
			dial := func(site string) net.Conn {
				c, err := dialSite(proxy, site)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })
				return c
			}
			dial("ftp.onion") // on which the application waits for the answer
			<-ftp
			for i := range maxConns - 2 {
				c := dial(fmt.Sprintf("site%d.onion", i))
				if tt.page {
					_, _ = c.Write(make([]byte, 300_000))
					_ = c.Close()
				}
			}
			data := dial("ftp.onion")
			stream := <-ftp
			if _, err := data.Write(make([]byte, size)); err != nil {
				t.Fatal(err)
			}
			_ = data.Close()

			others := make(chan error, 10)
			for range cap(others) {
				go func() {
					c, err := dialSite(proxy, "another.onion")
					if err == nil {
						_ = c.Close()
					}
					others <- err
				}()
			}
			if tt.page {
				for range cap(others) {
					if err := <-others; err != nil {
						t.Errorf("another connection: %v", err)
					}
				}
			}
			<-stream.closed
			if n := stream.taken.Load(); n != size {
				t.Errorf("%d of %d bytes arrived", n, size)
			}
		})
	}
}

// TestFewClosedUploadsHaveTime checks that uploads whose applications have closed the
// connection have as much time as others if they are not many.
func TestFewClosedUploadsHaveTime(t *testing.T) {
	const size = 100_000
	for _, each := range []time.Duration{stalledLimit / 2, 0} {
		synctest.Test(t, func(t *testing.T) {
			s, start := &Server{Logger: slog.New(slog.DiscardHandler)}, time.Now()
			var streams []*slowStream
			for range manyClosed {
				streams = append(streams, newSlowStream(each))
				relayEndless(s, streams[len(streams)-1], &endlessConn{size: size}, "")
			}
			for _, stream := range streams {
				for !isDone(stream.closed) {
					time.Sleep(s.makeRoom())
				}
				took, taken := time.Since(start), stream.taken.Load()
				if each > 0 && taken != size {
					t.Errorf("%d of %d bytes arrived", taken, size)
				}
				if each == 0 && took < stalledLimit {
					t.Errorf("one that has stalled was ended after %v", took)
				}
			}
		})
	}
}

// TestSurplus checks which of many uploads makes room if their applications have closed the
// connection.
func TestSurplus(t *testing.T) {
	page, other, ftp := owner{"", "page.example"}, owner{"", "other.example"}, owner{"", "ftp.example"}
	hosts := func(n int) (all []owner) {
		for i := range n {
			all = append(all, owner{"", fmt.Sprintf("%d.example", i)})
		}
		return all
	}
	for name, tt := range map[string]struct {
		closed []owner // the first has waited longest
		there  []owner
		want   int // of closed, or -1
	}{
		"few":                       {hosts(manyClosed), nil, -1},
		"few of each user":          {append(hosts(manyClosed), owner{"alice", "a.example"}), nil, -1},
		"many":                      {hosts(manyClosed + 1), nil, 0},
		"another user has few":      {append([]owner{{"alice", "0.example"}}, hosts(manyClosed+1)...), nil, 1},
		"somebody waits":            {append([]owner{ftp, ftp, ftp}, hosts(manyClosed)...), []owner{ftp}, 3},
		"somebody waits everywhere": {append(hosts(manyClosed), ftp), append(hosts(manyClosed), ftp), 0},
		"many for one host":         {append([]owner{ftp, other}, slices.Repeat([]owner{page}, manyClosed+1)...), []owner{ftp, page}, 2},
		"another user has more":     {append(slices.Repeat([]owner{{"alice", "a.example"}}, manyClosed+1), hosts(manyClosed+2)...), nil, manyClosed + 1},
		"another user waits":        {append([]owner{ftp}, hosts(manyClosed)...), []owner{{"alice", "ftp.example"}}, 0},
	} {
		uploads := func(owners []owner) (list []*upload, w waits) {
			w = make(waits)
			for i, o := range owners {
				list = append(list, &upload{owner: o})
				w[list[i]] = time.Hour - time.Duration(i)*time.Second
			}
			return list, w
		}
		list, closed := uploads(tt.closed)
		_, there := uploads(tt.there)
		if got := slices.Index(list, closed.surplus(there)); got != tt.want {
			t.Errorf("%s: upload %d makes room, want %d", name, got, tt.want)
		}
	}
}

// TestClosedUploadThatGetsOnGoesLast checks which of many closed uploads makes room first: one
// that does not get on, even if the server has to find out that its application has closed it.
// Only if there are none left does one make room that gets on.
func TestClosedUploadThatGetsOnGoesLast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Server{Logger: slog.New(slog.DiscardHandler)}
		var getOn []*slowStream
		for i := range manyClosed + 1 {
			getOn = append(getOn, newSlowStream(100*time.Millisecond))
			up := relayEndless(s, getOn[i], &endlessConn{size: 1 << 20}, fmt.Sprintf("%d.example", i))
			synctest.Wait()
			up.look()
		}
		ended := func() (n int) {
			for _, stream := range getOn {
				if isDone(stream.closed) {
					n++
				}
			}
			return n
		}
		stuck := newSlowStream(0)
		relayEndless(s, stuck, &endlessConn{size: 1 << 20}, "stuck.example")
		time.Sleep(2 * closedPatience)
		for range 2 { // look and end
			s.makeRoom()
			synctest.Wait()
		}
		if n := ended(); !isDone(stuck.closed) || n > 0 {
			t.Errorf("ended: the one that has stood still %v, others %d", isDone(stuck.closed), n)
		}
		s.makeRoom()
		s.makeRoom()
		if n := ended(); n != 1 {
			t.Errorf("%d that get on were ended, want 1", n)
		}
		time.Sleep(time.Minute)
	})
}

// TestClosedGoesBeforeStalled checks that an upload whose application is there is not ended
// while there are many whose applications have closed the connection.
func TestClosedGoesBeforeStalled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Server{Logger: slog.New(slog.DiscardHandler)}
		app, stalled := startPipeRelay(s, newSlowStream(0), circpool.Request{}, []byte("some data"))
		defer func() { _ = app.Close() }()
		time.Sleep(2 * stalledLimit)
		for range manyClosed + 2 {
			app, _ := startPipeRelay(s, newSlowStream(0), circpool.Request{}, []byte("goodbye"))
			_ = app.Close()
		}
		synctest.Wait()
		for range 2 {
			if needPlace(s); isDone(stalled) {
				t.Fatal("the stalled upload was ended")
			}
		}
		needPlace(s)
		if !isDone(stalled) {
			t.Error("the stalled upload was not ended when there were not many others left")
		}
		time.Sleep(closedLimit)
	})
}

// slowTableConn is the connection of an application for which the socket table takes a second.
type slowTableConn struct{ *endlessConn }

func (slowTableConn) RemoteAddr() net.Addr { time.Sleep(time.Second); return nil }

// TestSocketTableTakesLittleTime checks that the server does not read the table all the time,
// nor keeps others waiting meanwhile.
func TestSocketTableTakesLittleTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Server{Logger: slog.New(slog.DiscardHandler)}
		up := s.startReading(slowTableConn{&endlessConn{closed: make(chan struct{})}}, circpool.Request{})
		defer up.end()
		synctest.Wait()
		start := time.Now()
		go s.makeRoom()
		time.Sleep(time.Second / 2)
		if s.mu.TryLock() {
			s.mu.Unlock()
		} else {
			t.Error("the server is locked while it reads the table")
		}
		time.Sleep(time.Second)
		for read := false; !read; {
			before := time.Now()
			wait := s.makeRoom()
			read = time.Since(before) > 0
			time.Sleep(wait)
		}
		if took := time.Since(start).Round(time.Second); took != 11*time.Second {
			t.Errorf("the server has read the table twice in %v, want 11 seconds", took)
		}
	})
}

// slowlyClosedStream ends at once, but Close takes a second, as if the line to the relay
// were blocked.
type slowlyClosedStream struct{ *slowStream }

func (s slowlyClosedStream) Close() error {
	_ = s.slowStream.Close()
	time.Sleep(time.Second)
	return nil
}

// TestEndedConnectionFreesSlotAtOnce checks that making room does not take longer if the
// line to the relay is blocked.
func TestEndedConnectionFreesSlotAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, stream := &Server{Logger: slog.New(slog.DiscardHandler)}, newSlowStream(0)
		stream.stuck = make(chan struct{})
		app, done := startPipeRelay(s, slowlyClosedStream{stream}, circpool.Request{}, []byte("some data"))
		defer func() { _ = app.Close() }()
		time.Sleep(stalledLimit)
		s.makeRoom()
		if !isDone(done) {
			t.Error("the connection still has its place")
		}
		time.Sleep(time.Second)
		close(stream.stuck)
	})
}

// TestReadingOutlastsRequest checks that what an application sends is still read when the
// time for its request is over: it can take longer to connect.
func TestReadingOutlastsRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		app, conn := net.Pipe()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		up := new(Server).startReading(conn, circpool.Request{})
		time.Sleep(time.Minute)
		if _, err := app.Write([]byte("hello")); err != nil || heldBy(up) != 5 {
			t.Errorf("%d bytes were read: %v", heldBy(up), err)
		}
		_ = app.Close()
		<-up.allRead
	})
}

// TestServerForgetsConnections checks that nothing is left of connections that have ended.
func TestServerForgetsConnections(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	n.resolve = func(int, string) []byte { return resolved("192.0.2.1") }
	s := &Server{OnionHandler: func(string, uint16) (io.ReadWriteCloser, error) { return newSlowStream(0), nil }}
	proxy := startServer(t, n, circpool.PoolConfig{Size: 1}, s)
	ask(t, proxy, nil, cmdResolve, name("site.example"))
	for _, host := range []string{"site.example", "site.onion"} {
		conn, reply := connect(t, proxy, nil, host, 80)
		if _ = conn.Close(); reply != replySuccess {
			t.Fatalf("%s: reply %d", host, reply)
		}
	}
	left := func() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.uploads) + len(s.asking) }
	for start := time.Now(); left() > 0; time.Sleep(time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatalf("%d are still there", left())
		}
	}
}

// TestLooksLoseNothing checks that an upload arrives as it was sent if the server reads
// further than usual now and then, and that it gives the memory back.
func TestLooksLoseNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sent := make([]byte, 5<<20)
		random := rand.New(rand.NewPCG(1, 2))
		for i := range sent {
			sent[i] = byte(random.Uint32())
		}
		pauses := rand.New(rand.NewPCG(3, 4))
		var got bytes.Buffer
		stream := &fakeRemote{closed: make(chan struct{}), onWrite: func(p []byte) error {
			time.Sleep(time.Millisecond)
			got.Write(p)
			return nil
		}}
		s := &Server{Logger: slog.New(slog.DiscardHandler)}
		app, conn := net.Pipe()
		up := s.startReading(conn, circpool.Request{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = s.relay(stream, up)
		}()
		go func() {
			for rest := sent; len(rest) > 0; {
				n := min(1+random.IntN(40_000), len(rest))
				_, _ = app.Write(rest[:n])
				rest = rest[n:]
				time.Sleep(time.Duration(random.IntN(5)) * time.Millisecond)
			}
			_ = app.Close()
		}()
		furthest := int64(0)
		for !isDone(done) {
			time.Sleep(time.Duration(pauses.IntN(100)) * time.Millisecond)
			up.look()
			synctest.Wait()
			furthest = max(furthest, s.further.Load())
		}
		if !bytes.Equal(got.Bytes(), sent) {
			t.Errorf("%d bytes arrived, not the %d that were sent", got.Len(), len(sent))
		}
		if furthest < maxReadAhead || s.further.Load() != 0 {
			t.Errorf("read %d bytes further, and %d are left over", furthest, s.further.Load())
		}
	})
}

// TestOrderAfterLook checks that new data comes after what was read further than usual.
func TestOrderAfterLook(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := new(Server).startReading(&endlessConn{size: 1, closed: make(chan struct{})}, circpool.Request{})
		<-up.allRead
		up.look()
		var want, got []byte
		for i, size := range []int{maxReadAhead, 10_000, 10_000, 1} {
			data := bytes.Repeat([]byte{byte(i)}, size)
			if want = append(want, data...); i == 3 {
				got = append(got, up.next(nil)...) // so that there is less than usual again
			}
			up.add(data, nil)
		}
		for up.held > 0 {
			got = append(got, up.next(nil)...)
		}
		if !bytes.Equal(got[1:], want) { // the first is from the connection
			t.Error("the data is not in order")
		}
	})
}

// endlessConn is the connection of an application that has much to send.
type endlessConn struct {
	net.Conn
	size   int           // after which the application closes it, or 0 if it never does
	gate   chan struct{} // if not nil, not much more than maxReadAhead comes before it is closed
	read   int
	closed chan struct{}
	once   sync.Once
}

func (c *endlessConn) Read(p []byte) (int, error) {
	if c.gate != nil && c.read >= 2*maxReadAhead {
		<-c.gate
	}
	if c.size > 0 {
		p = p[:min(len(p), c.size-c.read)]
	}
	c.read += len(p)
	switch {
	case isClosed(c.closed):
		return 0, net.ErrClosed
	case len(p) == 0:
		return 0, io.EOF
	}
	return len(p), nil
}
func (c *endlessConn) Close() error                  { c.once.Do(func() { close(c.closed) }); return nil }
func (*endlessConn) SetReadDeadline(time.Time) error { return nil }
func (*endlessConn) LocalAddr() net.Addr             { return nil }
func (*endlessConn) RemoteAddr() net.Addr            { return nil }

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// relayEndless relays the upload of an endlessConn. The caller has to end it.
func relayEndless(s *Server, stream *slowStream, conn *endlessConn, host string) *upload {
	conn.closed = make(chan struct{})
	up := s.startReading(conn, circpool.Request{Host: host})
	go func() {
		defer s.untrackUpload(up)
		_ = s.relay(stream, up)
		_ = conn.Close()
	}()
	return up
}

// heldBy returns how much is read of an upload, but not yet sent.
func heldBy(up *upload) int {
	synctest.Wait()
	up.mu.Lock()
	defer up.mu.Unlock()
	return up.held
}

// TestLookIsOver checks how much the server reads of one upload whose application is there,
// and that it stops that when no place is needed any more.
func TestLookIsOver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, stream := &Server{Logger: slog.New(slog.DiscardHandler)}, newSlowStream(10*time.Millisecond)
		up := relayEndless(s, stream, &endlessConn{}, "")
		defer up.end()
		synctest.Wait()
		most := 0
		for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(lookTime) {
			s.makeRoom()
			limit := maxLook
			if time.Since(start) < lookAgain {
				limit = maxReadAhead + lookSize
			}
			n := heldBy(up)
			if most = max(most, n); n > limit {
				t.Fatalf("after %v it has read %d bytes, want at most %d", time.Since(start), n, limit)
			}
		}
		if most < 2*lookSize {
			t.Errorf("it has never read more than %d bytes", most)
		}
		time.Sleep(time.Minute)
		if n := heldBy(up); n > maxReadAhead {
			t.Errorf("a minute later it still reads %d bytes ahead", n)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		s, stream, gate := &Server{Logger: slog.New(slog.DiscardHandler)}, newSlowStream(time.Second), make(chan struct{})
		up := relayEndless(s, stream, &endlessConn{gate: gate}, "")
		defer up.end()
		synctest.Wait()
		s.makeRoom()
		time.Sleep(time.Minute) // the application sends nothing, and all is passed on
		close(gate)
		if n := heldBy(up); n > maxReadAhead {
			t.Errorf("a minute after a look without a result it reads %d bytes ahead", n)
		}
	})
}

// TestStalledUploadIsFoundAmongOthers checks that an upload that has stalled makes room
// although there are always others for which the server could read further.
func TestStalledUploadIsFoundAmongOthers(t *testing.T) {
	withoutSocketTable(t)
	synctest.Test(t, func(t *testing.T) {
		s, stalled := &Server{Logger: slog.New(slog.DiscardHandler)}, newSlowStream(0)
		relayEndless(s, stalled, &endlessConn{}, "")
		for i := range 300 {
			up := relayEndless(s, newSlowStream(time.Second), &endlessConn{}, fmt.Sprintf("%d.example", i))
			defer up.end()
		}
		for start := time.Now(); !isDone(stalled.closed); {
			if time.Since(start) > 2*stalledLimit {
				t.Fatal("it was not ended")
			}
			time.Sleep(s.makeRoom())
		}
	})
}

// TestLooksAtOnceTakeLimitedMemory checks how much the server reads if many applications
// send nothing when it looks at them, and then all at once.
func TestLooksAtOnceTakeLimitedMemory(t *testing.T) {
	withoutSocketTable(t)
	synctest.Test(t, func(t *testing.T) {
		const uploads = 40
		s, gate := &Server{Logger: slog.New(slog.DiscardHandler)}, make(chan struct{})
		for range uploads {
			up := relayEndless(s, newSlowStream(time.Hour), &endlessConn{gate: gate}, "")
			defer up.end()
		}
		for range 2 * uploads {
			synctest.Wait()
			s.makeRoom()
		}
		close(gate)
		synctest.Wait()
		if n := s.further.Load(); n < maxFurther || n > maxFurther+uploads*maxReadAhead {
			t.Errorf("the server has read %d bytes further than usual, want %d", n, maxFurther)
		}
	})
}

// TestLooksTakeLimitedMemory checks how much the server reads if all places are taken by
// uploads that get on, whose applications are there. None of them may be ended.
func TestLooksTakeLimitedMemory(t *testing.T) {
	withoutSocketTable(t)
	synctest.Test(t, func(t *testing.T) {
		s := &Server{Logger: slog.New(slog.DiscardHandler)}
		var uploads []*upload
		var streams []*slowStream
		for i := range 40 {
			stream := newSlowStream(10 * time.Second)
			up := relayEndless(s, stream, &endlessConn{}, fmt.Sprintf("%d.example", i))
			uploads, streams = append(uploads, up), append(streams, stream)
		}
		for start := time.Now(); time.Since(start) < 5*time.Minute; {
			time.Sleep(s.makeRoom())
			if n := s.further.Load(); n > maxFurther {
				t.Fatalf("the server has read %d bytes further than usual", n)
			}
		}
		if n := s.further.Load(); n < maxFurther-lookSize {
			t.Errorf("the server has only read %d bytes further than usual", n)
		}
		for i, up := range uploads {
			up.mu.Lock()
			if up.held > maxLook {
				t.Errorf("it has read %d bytes of upload %d", up.held, i)
			}
			up.mu.Unlock()
			if isDone(streams[i].closed) {
				t.Errorf("upload %d was ended", i)
			}
			_ = streams[i].Close()
			up.end()
		}
		time.Sleep(time.Minute)
		if n := s.further.Load(); n != 0 {
			t.Errorf("%d bytes are still counted", n)
		}
	})
}
