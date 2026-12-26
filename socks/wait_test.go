package socks

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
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

// TestWaitTimes checks how long a request waits: long enough for a guard that does not
// answer for a minute, and for a destination that is slow to answer, but not as long if
// it is clear that the destination does not work.
func TestWaitTimes(t *testing.T) {
	const s, never = time.Second, 24 * time.Hour
	const getTimeout = 90 * s // the default of circpool.PoolConfig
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
		{"no circuits at all", [2]time.Duration{never, never}, [2]int{0, 0}, never, getTimeout, "builds in progress"},
		{"exit refuses, and no other circuit", [2]time.Duration{0, never}, [2]int{endReasonExitPolicy, 0}, never, otherExitWait, "reason=4"},
		{"circuit dies, and no other", [2]time.Duration{0, never}, [2]int{destroyCircuit, 0}, never, getTimeout, "builds in progress"},
		{"exit does not answer", [2]time.Duration{0, 0}, [2]int{noAnswer, 0}, never, 10 * s, ""},
		{"destination is slow", [2]time.Duration{0, 0}, [2]int{answerLate, answerLate}, never, (10+10)*s + lateAnswer, ""},
		{"exit fails, destination is slow", [2]time.Duration{0, 0}, [2]int{endReasonResolveFailed, answerLate}, never, (10+10)*s + lateAnswer, ""},
		{"exits do not answer", [2]time.Duration{0, 0}, [2]int{noAnswer, noAnswer}, never, (10 + 10 + 6*15) * s, "no answer"},
		{"guard stalls, exits do not answer", [2]time.Duration{80 * s, 80 * s}, [2]int{noAnswer, noAnswer}, never, requestWindow - 10*s, "no answer"},
		{"application gives up", [2]time.Duration{never, never}, [2]int{0, 0}, 5 * s, 5 * s, errAppGone.Error()},
		{"application gives up on an exit", [2]time.Duration{0, 0}, [2]int{noAnswer, noAnswer}, 5 * s, 5 * s, errAppGone.Error()},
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

// TestGoneApplicationKeepsCircuit checks that a circuit is not given up because an
// application did not wait for the answer.
func TestGoneApplicationKeepsCircuit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNetwork(func(_ int, target string) int {
			if target == "slow.example:80" {
				return noAnswer
			}
			return 0
		})
		pool := circpool.NewPool(n, circpool.PoolConfig{Size: 1})
		defer pool.Close()
		server := &Server{Assigner: circpool.NewAssigner(pool)}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _, _ = server.openStream(ctx, circpool.Request{Host: "slow.example", Port: 80}, "slow.example:80")
		if _, _, err := server.openStream(context.Background(), circpool.Request{Host: "b.example", Port: 80}, "b.example:80"); err != nil {
			t.Fatal(err)
		}
		if slow, other := n.exits("slow.example:80"), n.exits("b.example:80"); !slices.Equal(slow, other) {
			t.Errorf("exits asked: %v, then %v; want the same", slow, other)
		}
	})
}

// request has an application ask for a connection, or for an address if lookup is set, and
// wait for it for the given time at most.
func (s *Server) request(req circpool.Request, lookup bool, limit time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if !lookup {
		conn, _, err := s.openStream(ctx, req, req.Host+":80")
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	}
	app, conn := net.Pipe()
	defer context.AfterFunc(ctx, func() { _ = app.Close() })()
	go s.handleResolve(s.startReading(conn, req), req)
	reply := make([]byte, 10)
	_, err := io.ReadFull(app, reply)
	return err == nil && reply[1] == replySuccess
}

// TestApplicationsLeaveSilentExit checks at which try an application connects if the exit
// that it is given first never answers, and that nobody else is given that exit then. The
// application gives up after some time and tries again 10 seconds later.
func TestApplicationsLeaveSilentExit(t *testing.T) {
	for _, tt := range []struct {
		name   string
		limit  time.Duration
		others bool // Whether it asks for another host each time
		lookup bool
		try    int
	}{
		{"5 seconds", 5 * time.Second, false, false, 3},
		{"8 seconds", 8 * time.Second, false, false, 3},
		{"longer than the exit has", 12 * time.Second, false, false, 1},
		{"lookups", 5 * time.Second, false, true, 3},
		{"always another host", 5 * time.Second, true, false, 4},
		{"always another lookup", 5 * time.Second, true, true, 4},
	} {
		for _, isolation := range []string{"", "alice"} {
			t.Run(tt.name+isolation, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					silent := 0
					n := newFakeNetwork(func(exit int, _ string) int {
						if silent == 0 {
							silent = exit
						}
						if exit == silent {
							return noAnswer
						}
						return 0
					})
					n.resolve = func(exit int, name string) []byte {
						if n.connect(exit, name) == noAnswer {
							return nil
						}
						return resolved("192.0.2.1")
					}
					pool := circpool.NewPool(n, circpool.PoolConfig{Size: 1})
					defer pool.Close()
					server := &Server{Assigner: circpool.NewAssigner(pool), Logger: slog.New(slog.DiscardHandler)}

					try := 1
					for ; try < 10; try++ {
						host := "a.example"
						if tt.others {
							host = fmt.Sprintf("a%d.example", try)
						}
						if server.request(circpool.Request{Host: host, Port: 80, Isolation: isolation}, tt.lookup, tt.limit) {
							break
						}
						time.Sleep(10 * time.Second)
					}
					if try != tt.try {
						t.Errorf("connected at try %d, want %d", try, tt.try)
					}
					for i := range 5 {
						host := fmt.Sprintf("b%d.example", i)
						if !server.request(circpool.Request{Host: host, Port: 80, Isolation: isolation}, false, time.Second) {
							t.Errorf("%s was given an exit that does not answer", host)
						}
					}
				})
			})
		}
	}
}

// TestDeadSiteMovesNobody checks that a site which no exit gets an answer from does not
// cost others their circuits, however often and for how long an application asks for it.
func TestDeadSiteMovesNobody(t *testing.T) {
	const size = 3
	for _, limit := range []time.Duration{5 * time.Second, time.Minute} {
		for _, isolation := range []string{"", "page"} {
			t.Run(limit.String()+isolation, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					n := newFakeNetwork(func(_ int, target string) int {
						if target == "dead.example:80" {
							return noAnswer
						}
						return 0
					})
					n.ended = make(chan struct{}, 1000)
					pool := circpool.NewPool(n, circpool.PoolConfig{Size: size})
					defer pool.Close()
					server := &Server{Assigner: circpool.NewAssigner(pool)}

					start := time.Now()
					var wg sync.WaitGroup
					ask := func(host string, limit, pause time.Duration) {
						for time.Since(start) < 8*time.Minute { // Circuits are replaced after 10
							server.request(circpool.Request{Host: host, Port: 80, Isolation: isolation}, false, limit)
							time.Sleep(pause)
						}
					}
					hosts := []string{"a.example", "b.example", "c.example", "d.example"}
					for _, host := range hosts {
						wg.Go(func() { ask(host, time.Second, 7*time.Second) })
					}
					wg.Go(func() { ask("dead.example", limit, 3*time.Second) })
					wg.Wait()

					for _, host := range hosts {
						all := n.exits(host + ":80")
						if exits := slices.Compact(slices.Clone(all)); len(all) < 50 || len(exits) != 1 {
							t.Errorf("%s was asked for %d times at exits %v, want one exit", host, len(all), exits)
						}
					}
					want := size + 1 // One is always ready
					if isolation != "" {
						want = maxAttempts + size // The session has only as many as a request is tried on
					}
					n.mu.Lock()
					defer n.mu.Unlock()
					if n.built > want {
						t.Errorf("built %d circuits, want at most %d", n.built, want)
					}
				})
			})
		}
	}
}

// TestSiteThatOneExitCannotReach checks that such a site is asked for at another exit from
// then on, and that the others stay with an exit that answers for them, if only with a no.
func TestSiteThatOneExitCannotReach(t *testing.T) {
	for _, answer := range []int{0, endReasonRefused} {
		synctest.Test(t, func(t *testing.T) {
			n := newFakeNetwork(func(exit int, target string) int {
				switch {
				case target == "b.example:80":
					return answer
				case exit == 1:
					return noAnswer
				}
				return 0
			})
			pool := circpool.NewPool(n, circpool.PoolConfig{Size: 1})
			defer pool.Close()
			server := &Server{Assigner: circpool.NewAssigner(pool)}
			a, b := circpool.Request{Host: "a.example", Port: 80}, circpool.Request{Host: "b.example", Port: 80}
			server.request(b, false, time.Second)
			time.AfterFunc(5*time.Second, func() { server.request(b, false, time.Second) })
			if !server.request(a, false, time.Minute) {
				t.Error("not connected although the second exit answers")
			}
			if !server.request(a, false, time.Second) {
				t.Error("the first exit was asked again")
			}
			server.request(b, false, time.Second)
			if exits := n.exits("b.example:80"); !slices.Equal(exits, []int{1, 1, 1}) {
				t.Errorf("the other site was asked for at exits %v, want only the first", exits)
			}
		})
	}
}

// TestSlowDestinationWithoutAssigner checks that a program with only one circuit can
// reach a destination that takes longer to answer than the first try with an Assigner.
func TestSlowDestinationWithoutAssigner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNetwork(func(int, string) int { return answerLate })
		circ, _, _ := n.Build()
		defer func() { _ = circ.Destroy() }()
		server := &Server{GetCirc: func(string) (*circuit.Circuit, error) { return circ, nil }}
		if _, _, err := server.openStream(context.Background(), circpool.Request{Host: "a.example", Port: 80}, "a.example:80"); err != nil {
			t.Error(err)
		}
	})
}

// TestNoAnswerWithoutAssigner checks that such a program does not ask on the same circuit
// again if there was no answer.
func TestNoAnswerWithoutAssigner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNetwork(func(int, string) int { return noAnswer })
		circ, _, _ := n.Build()
		defer func() { _ = circ.Destroy() }()
		server := &Server{GetCirc: func(string) (*circuit.Circuit, error) { return circ, nil }}
		if server.request(circpool.Request{Host: "a.example", Port: 80}, false, time.Hour) {
			t.Error("connected although the exit does not answer")
		}
		if exits := n.exits("a.example:80"); len(exits) != 1 {
			t.Errorf("asked %d times, want once", len(exits))
		}
	})
}

// TestResolveGoesOnWithoutAnswer checks that RESOLVE has the same times as CONNECT.
func TestResolveGoesOnWithoutAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNetwork(nil)
		n.resolve = func(exit int, _ string) []byte {
			if exit == 1 {
				return nil
			}
			return resolved("192.0.2.1")
		}
		pool := circpool.NewPool(n, circpool.PoolConfig{Size: 1})
		defer pool.Close()
		server := &Server{Assigner: circpool.NewAssigner(pool), Logger: slog.New(slog.DiscardHandler)}
		app, conn := net.Pipe()
		req := circpool.Request{Host: "a.example"}
		go server.handleResolve(server.startReading(conn, req), req)

		start := time.Now()
		reply := make([]byte, 10)
		if _, err := io.ReadFull(app, reply); err != nil || reply[1] != replySuccess {
			t.Errorf("reply % x, %v", reply, err)
		}
		if took := time.Since(start); took != 10*time.Second {
			t.Errorf("took %v, want 10s", took)
		}
		_ = app.Close()
	})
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
