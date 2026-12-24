package main

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/bridge"
	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/pathselect"
	"github.com/cvsouth/tor-go/pt"
)

// TestDeadEndBridge checks that a bridge which creates circuits that cannot be extended gets
// replaced by the next one, and that this stays so when the client is started again.
func TestDeadEndBridge(t *testing.T) {
	n, dir := newBridgeNet(t, 2), t.TempDir()
	c := n.client(dir, n.lines()...)
	first, second := n.bridges[0], n.bridges[1]
	if c.guards.DueBridges()[0].Addr != first.line().Addr {
		first, second = second, first
	}
	var asked atomic.Int32
	first.onExtend = func(uint32, [20]byte) extendAnswer {
		asked.Add(1)
		return extendRefused
	}
	if err := c.start(nil); err != nil {
		t.Fatal(err)
	}
	// It takes 4 different second relays, and the client chooses them at random.
	for tries := 1; c.use() != nil; tries++ {
		if tries == 100 {
			t.Fatal("the client does not turn to the second bridge")
		}
	}
	before := asked.Load()
	for range 5 {
		if err := c.use(); err != nil {
			t.Error(err)
		}
	}
	c = n.client(dir, n.lines()...)
	if err := errors.Join(c.start(nil), c.use()); err != nil {
		t.Errorf("after a restart: %v", err)
	}
	if got := asked.Load(); got != before || second.conns.Load() == 0 {
		t.Errorf("the client went on to extend circuits from the first bridge %d times", got-before)
	}
}

// TestCircuitsOverDeadEnd checks that circuits from before a bridge became a dead end get no
// new streams once another bridge works. Until then they are the only ones there are.
func TestCircuitsOverDeadEnd(t *testing.T) {
	n := newBridgeNet(t, 2)
	c := n.client(t.TempDir(), n.lines()...)
	first, second := n.bridges[0], n.bridges[1]
	if c.guards.DueBridges()[0].Addr != first.line().Addr {
		first, second = second, first
	}
	var firstEnds, secondEnds atomic.Bool
	answer := func(deadEnd *atomic.Bool) func(uint32, [20]byte) extendAnswer {
		return func(uint32, [20]byte) extendAnswer {
			if deadEnd.Load() {
				return extendRefused
			}
			return extendWorks
		}
	}
	first.onExtend, second.onExtend = answer(&firstEnds), answer(&secondEnds)
	if err := c.start(nil); err != nil {
		t.Fatal(err)
	}
	build := func() (circuits []*circuit.Circuit) {
		t.Helper()
		ordinary, closer, err := (&poolBuilder{cb: c.circuitBuilder}).Build()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = closer.Close() })
		forOnions, err := c.BuildCircuit(nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = forOnions.LinkCloser.Close() })
		return []*circuit.Circuit{ordinary, forOnions.Circuit}
	}
	check := func(when string, circuits []*circuit.Circuit, want bool) {
		t.Helper()
		for i, circ := range circuits {
			if got := circ.AcceptsStreams(); got != want {
				t.Errorf("%s: circuit %d takes streams: %v, want %v", when, i+1, got, want)
			}
		}
	}
	useUntil := func(done func(err error) bool) {
		t.Helper()
		for tries := 1; !done(c.use()); tries++ {
			if tries == 100 {
				t.Fatal("nothing changes")
			}
		}
	}

	over1 := build()
	check("the first bridge works", over1, true)
	firstEnds.Store(true)
	secondEnds.Store(true)
	useUntil(func(error) bool { return c.guards.BridgesFail() })
	check("no bridge works", over1, true)
	secondEnds.Store(false)
	for deadline := time.Now().Add(time.Minute); c.use() != nil; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the client does not return to the second bridge")
		}
	}
	over2 := build()
	check("the second bridge works, first one", over1, false)
	check("the second bridge works, second one", over2, true)
	secondEnds.Store(true)
	useUntil(func(error) bool { return c.guards.BridgesFail() })
	check("no bridge works any more", over2, true)
}

// TestWhatMakesDeadEnd checks for what a bridge counts as a dead end, and what the client says
// if it has no other one.
func TestWhatMakesDeadEnd(t *testing.T) {
	always := func(answer extendAnswer) func(int, [20]byte) extendAnswer {
		return func(int, [20]byte) extendAnswer { return answer }
	}
	for name, tt := range map[string]struct {
		answer func(n int, relay [20]byte) extendAnswer // for the nth circuit
		silent bool                                     // whether the link stops working with each circuit
		want   bool
	}{
		"bridge refuses":                 {always(extendRefused), false, true},
		"nothing comes back":             {always(extendIgnored), false, true},
		"nothing comes back at all":      {always(extendIgnored), true, false},
		"other relays refuse":            {always(extendRefusedByNext), false, false},
		"other relays refuse, old relay": {always(extendTruncatedByNext), false, false},
		"every fourth circuit works": {func(n int, _ [20]byte) extendAnswer {
			if n%4 == 3 {
				return extendWorks
			}
			return extendRefused
		}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now().Round(0)
			virtualOnionNet(t, func(t *testing.T, cb *circuitBuilder, log *pathLog) {
				time.Sleep(time.Until(now.Add(time.Minute))) // The bridge's certificate is of today
				relay := cb.consensus.Relays[0]
				addr := netip.MustParseAddrPort("192.0.2.77:443")
				cb.bridges = bridges{addr: {
					line: bridge.Line{Addr: addr, Identity: relay.Identity}, identity: relay.Identity, relay: &relay, asked: timeOfDay(),
				}}
				cb.guards.Bridges = []netip.AddrPort{addr}
				var broken atomic.Int32 // this link and those before it
				log.guard.onCell = func(link int32, _ cell.Cell) bool { return link <= broken.Load() }
				circuits := 0
				log.answer = func(path [][20]byte) extendAnswer {
					if len(path) > 1 {
						return extendWorks
					}
					if tt.silent {
						broken.Store(log.guard.conns.Load())
					}
					circuits++
					return tt.answer(circuits-1, path[0])
				}

				var err error
				const builds = 30 // so that all of the 4 second relays for onion services get their turn
				for range builds {
					built, buildErr := cb.BuildCircuit(nil)
					if buildErr != nil {
						err = cb.withAdvice(buildErr)
					} else {
						_ = built.LinkCloser.Close()
					}
					if time.Sleep(time.Minute); !tt.want && cb.guards.DeadEnds() {
						t.Fatalf("after %d circuits the bridge counts as a dead end", circuits)
					}
				}
				if got := cb.guards.DeadEnds(); got != tt.want || circuits < 4 {
					t.Errorf("after %d circuits the bridge counts as a dead end: %v", circuits, got)
				}
				if tt.want && circuits > 2*builds { // One is enough to see whether it still is one
					t.Errorf("the client has tried %d circuits in %d builds", circuits, builds)
				}
				const advice = "the bridge can be reached, but does not get through to the Tor network"
				if err == nil || strings.Contains(err.Error(), advice) != tt.want {
					t.Errorf("the client says %q", err)
				}
				synctest.Wait()
			})
		})
	}
}

// TestOutdatedBridges checks that the client asks all bridges before it uses an expired
// consensus or says that the clock is wrong.
func TestOutdatedBridges(t *testing.T) {
	for name, tt := range map[string]struct {
		ages []time.Duration // of what the bridges send, in the order in which the client asks them
		says string
	}{
		"of no use": {[]time.Duration{48 * time.Hour, 48 * time.Hour, time.Hour / 2}, ""},
		"expired":   {[]time.Duration{5 * time.Hour, 5 * time.Hour, time.Hour / 2}, ""},
		"all":       {[]time.Duration{48 * time.Hour, 48 * time.Hour, 48 * time.Hour}, "clock seems to be fast"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newBridgeNet(t, 3)
			c := n.client(t.TempDir(), n.lines()...)
			var asked atomic.Int32
			for i, hop := range c.guards.DueBridges() {
				b := n.bridges[slices.IndexFunc(n.bridges, func(b *loopbackRelay) bool { return b.line().Addr == hop.Addr })]
				consensus := n.consensusFrom(time.Now().Add(-tt.ages[i]), time.Hour)
				b.serveDir = func(path string) string {
					if strings.HasSuffix(path, "/consensus-microdesc") {
						asked.Add(1)
						return consensus
					}
					return n.serve(b, path)
				}
			}
			err := c.start(nil)
			if tt.says != "" {
				if err == nil || !strings.Contains(err.Error(), tt.says) {
					t.Errorf("all bridges are outdated, but the client says %v", err)
				}
			} else if err != nil || checkClock(c.currentConsensus()) != nil {
				t.Errorf("%v; the client uses a consensus that is valid until %v", err, c.currentConsensus())
			}
			if asked.Load() != 3 {
				t.Errorf("the client asked %d bridges, want 3", asked.Load())
			}
		})
	}
}

// TestSlowDescriptor checks that a bridge which sends its descriptor slowly does not hold up
// the client for long, and that one behind a pluggable transport gets more time.
func TestSlowDescriptor(t *testing.T) {
	for name, tt := range map[string]struct {
		program *pt.Program
		size    int           // more bytes than there are in the descriptor
		gives   time.Duration // when the client gives up; 0 if it does not
	}{
		"with transport":         {&pt.Program{}, 0, 0}, // 36 seconds
		"plain":                  {nil, 0, descriptorTimeout},
		"with transport, longer": {&pt.Program{}, 4000, 2 * descriptorTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now().Round(0)
			virtualOnionNet(t, func(t *testing.T, cb *circuitBuilder, log *pathLog) {
				time.Sleep(time.Until(now))
				addr := netip.MustParseAddrPort("192.0.2.77:443")
				cb.bridges = bridges{addr: {line: bridge.Line{Addr: addr, Identity: log.guard.identity}, identity: log.guard.identity, program: tt.program}}
				cb.guards.Bridges = []netip.AddrPort{addr}
				log.guard.pause = 9 * time.Second // before each cell; after twice as long without any the client gives up at once
				log.guard.serveDir = func(string) string { return log.guard.descriptor(t) + strings.Repeat("x", tt.size) }
				start := time.Now()
				_, err := cb.describe(&pathselect.FirstHop{Relay: &directory.Relay{}, Addr: addr})
				took := time.Since(start)
				if (err != nil) != (tt.gives > 0) || tt.gives > 0 && (took < tt.gives || took > tt.gives+time.Second) {
					t.Errorf("got the descriptor after %v: %v; want the client to give up after %v (0: never)", took, err, tt.gives)
				}
			})
		})
	}
}
