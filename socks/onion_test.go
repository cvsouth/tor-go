package socks

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circpool"
)

// onionRequest asks for port 80 of slow.onion without credentials.
var onionRequest = append([]byte{5, 1, 0, 5, 1, 0, 3, 10}, "slow.onion\x00\x50"...)

// TestGoneApplicationFreesSlot checks that an application which gives up on an onion
// service no longer counts against the limit on connections.
func TestGoneApplicationFreesSlot(t *testing.T) {
	defer func(n int) { maxConns = n }(maxConns)
	maxConns = 1
	var log syncBuffer
	started := make(chan struct{})
	s := &Server{
		Logger: slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})),
		OnionDialContext: func(ctx context.Context, req circpool.Request) (io.ReadWriteCloser, error) {
			if req.Host != "slow.onion" {
				return echo(req.Host, req.Port)
			}
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		},
		OnionDialer: func(circpool.Request) (io.ReadWriteCloser, error) {
			t.Error("the function without a context was used")
			return nil, errors.New("not used")
		},
	}
	addr, _ := serve(t, s, nil)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(onionRequest)
	waitDone(t, started, "the attempt")
	_ = conn.Close()

	if _, reply := connect(t, addr, nil, "name.onion", 80); reply != 0 {
		t.Errorf("reply %d for the next connection", reply)
	}
	if got := log.String(); strings.Contains(got, "level=ERROR") || !strings.Contains(got, errAppGone.Error()) {
		t.Errorf("an application that gave up is no error, but should be in the debug log:\n%s", got)
	}
}

// TestOnionConnection checks that what an application sends before it has a reply reaches
// the onion service, and that the connection is closed with that of the application, even
// if it was made too late.
func TestOnionConnection(t *testing.T) {
	const request, response = "GET / HTTP/1.0\n", "HTTP/1.0 200 OK\n"
	for name, gone := range map[string]bool{"early data": false, "gone": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				app, conn := net.Pipe()
				service, stream := net.Pipe()
				s := &Server{Logger: slog.New(slog.DiscardHandler), OnionHandler: func(string, uint16) (io.ReadWriteCloser, error) {
					time.Sleep(time.Second)
					return stream, nil
				}}
				go s.handleConn(conn)
				go func() {
					_, _ = app.Write(onionRequest[:3])
					_, _ = io.ReadFull(app, make([]byte, 2))
					_, _ = app.Write(append(onionRequest[3:len(onionRequest):len(onionRequest)], request...))
					if gone {
						_ = app.Close()
						return
					}
					reply := make([]byte, 10+len(response))
					if _, err := io.ReadFull(app, reply); err != nil || reply[1] != replySuccess || string(reply[10:]) != response {
						t.Errorf("the application received %q, %v", reply, err)
					}
					_ = app.Close()
				}()

				got := make([]byte, len(request))
				if _, err := io.ReadFull(service, got); err != nil || string(got) != request {
					t.Errorf("the service received %q, %v", got, err)
				}
				if !gone {
					_, _ = service.Write([]byte(response))
				}
				if _, err := service.Read(got); err != io.EOF {
					t.Errorf("the connection to the service was not closed: %v", err)
				}
				_ = service.Close()
			})
		})
	}
}
