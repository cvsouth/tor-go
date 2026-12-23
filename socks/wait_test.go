package socks

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
)

// slowNetwork is a fakeNetwork that takes some time to build its first circuit, and
// some for each of the others.
type slowNetwork struct {
	*fakeNetwork
	delays [2]time.Duration
	builds atomic.Int32
}

func (n *slowNetwork) Build() (*circuit.Circuit, io.Closer, error) {
	time.Sleep(n.delays[min(n.builds.Add(1), 2)-1])
	return n.fakeNetwork.Build()
}

// TestWaitForCircuit checks how long a request waits: long enough for a guard that does
// not answer for a minute, but not longer if it is the destination that does not work.
func TestWaitForCircuit(t *testing.T) {
	const s, never = time.Second, 24 * time.Hour
	for _, tt := range []struct {
		name     string
		circuits [2]time.Duration // how long the first one takes, and each of the others
		exits    [2]int           // what they answer
		giveUp   time.Duration
		took     time.Duration
		err      string // part of the error, empty if it should work
	}{
		{"guard stalls", [2]time.Duration{70 * s, 70 * s}, [2]int{0, 0}, never, 70 * s, ""},
		{"guard stalls, then a circuit dies", [2]time.Duration{70 * s, 5 * s}, [2]int{destroyCircuit, 0}, never, 75 * s, ""},
		{"no circuits at all", [2]time.Duration{never, never}, [2]int{0, 0}, never, circuitWindow, "builds in progress"},
		{"exit refuses, and no other circuit", [2]time.Duration{0, never}, [2]int{endReasonExitPolicy, 0}, never, otherExitWait, "reason=4"},
		{"circuit dies, and no other", [2]time.Duration{0, never}, [2]int{destroyCircuit, 0}, never, circuitWindow, "builds in progress"},
		{"exits do not answer", [2]time.Duration{0, 0}, [2]int{noAnswer, noAnswer}, never, 60 * s, "timeout"},
		{"guard stalls, exits do not answer", [2]time.Duration{80 * s, 80 * s}, [2]int{noAnswer, noAnswer}, never, 110 * s, "timeout"},
		{"application gives up", [2]time.Duration{never, never}, [2]int{0, 0}, 5 * s, 5 * s, errAppGone.Error()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newFakeNetwork(func(n int, _ string) int { return tt.exits[min(n, 2)-1] })
				pool := circpool.NewPool(&slowNetwork{fakeNetwork: n, delays: tt.circuits}, circpool.PoolConfig{Size: 1})
				defer pool.Close()
				server := &Server{Assigner: circpool.NewAssigner(pool)}
				ctx, cancel := context.WithTimeout(context.Background(), tt.giveUp)
				defer cancel()

				start := time.Now()
				_, reply, err := server.openStream(ctx, circpool.Request{Host: "a.example", Port: 80}, "a.example:80")
				if took := time.Since(start); took < tt.took || took > tt.took+time.Second {
					t.Errorf("took %v, want %v", took, tt.took)
				}
				switch {
				case tt.err == "":
					if err != nil {
						t.Error(err)
					}
				case err == nil || !strings.Contains(err.Error(), tt.err):
					t.Errorf("error %v, want one with %q", err, tt.err)
				case reply == replySuccess:
					t.Error("reply says that it worked")
				}
			})
		})
	}
}

// TestWaitReady verifies that all requests wait until the server is ready, which can
// take as long as a request itself, and what the application is told if it is not.
func TestWaitReady(t *testing.T) {
	const onion = "\x03\x3e" + "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
	for _, tt := range []struct {
		name    string
		cmd     byte
		address string
		err     error
		reply   byte
	}{
		{"ready", cmdConnect, onion, nil, replySuccess},
		{"connect", cmdConnect, name("a.example"), io.EOF, replyExpired},
		{"onion service", cmdConnect, onion, io.EOF, replyExpired},
		{"resolve", cmdResolve, name("a.example"), io.EOF, replyExpired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ready := false
				server := &Server{
					Logger: slog.New(slog.DiscardHandler),
					WaitReady: func() error {
						time.Sleep(requestTimeout)
						ready = tt.err == nil
						return tt.err
					},
					OnionHandler: func(string, uint16) (io.ReadWriteCloser, error) {
						if !ready {
							t.Error("the request did not wait")
						}
						time.Sleep(requestTimeout - time.Second)
						return &fakeRemote{response: strings.NewReader(""), closed: make(chan struct{})}, nil
					},
				}
				app, conn := net.Pipe()
				go server.handleConn(conn)
				_, _ = io.WriteString(app, "\x05\x01\x00")
				_, _ = io.ReadFull(app, make([]byte, 2))
				_, _ = io.WriteString(app, "\x05"+string([]byte{tt.cmd})+"\x00"+tt.address+"\x00\x50")
				var reply [10]byte
				if _, err := io.ReadFull(app, reply[:]); err != nil || reply[1] != tt.reply {
					t.Errorf("got reply %d, %v; want %d", reply[1], err, tt.reply)
				}
				_ = app.Close()
			})
		})
	}
}
