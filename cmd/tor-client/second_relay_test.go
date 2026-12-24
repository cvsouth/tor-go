package main

import (
	"fmt"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

// virtualOnionNet is onionNet in a synctest bubble, for test.
func virtualOnionNet(t *testing.T, test func(t *testing.T, cb *circuitBuilder, log *pathLog)) {
	cb, log := onionNet(t)
	synctest.Test(t, func(t *testing.T) {
		cb.links.Dial = func(string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer func() { _ = server.Close() }()
				_ = log.guard.serve(server)
			}()
			return client, nil
		}
		test(t, cb, log)
		time.Sleep(time.Hour) // Until all links are closed
	})
}

// secondRelays returns how many of 1000 onion circuits would have each second relay.
func secondRelays(t *testing.T, cb *circuitBuilder) map[[20]byte]int {
	t.Helper()
	relays := make(map[[20]byte]int)
	for range 1000 {
		second, _, err := cb.vanguards.Select(cb.consensus, cb.consensus.Relays[0].Identity, nil)
		if err != nil {
			t.Fatal(err)
		}
		relays[second.Identity]++
	}
	return relays
}

// TestBrokenLinksDoNotChooseSecondRelay is about somebody who can stop the traffic
// between the client and its guard, and does so whenever a circuit does not go over a
// certain second relay, theirs. That must not make the client prefer this relay later.
func TestBrokenLinksDoNotChooseSecondRelay(t *testing.T) {
	for _, how := range []string{"connection closed", "nothing arrives", "nothing reaches the guard"} {
		for _, hop := range []int{2, 3} {
			t.Run(fmt.Sprintf("%s, extending to hop %d", how, hop), func(t *testing.T) {
				virtualOnionNet(t, func(t *testing.T, cb *circuitBuilder, log *pathLog) {
					var theirs [20]byte
					before := secondRelays(t, cb)
					for theirs = range before {
						break
					}

					if how == "nothing reaches the guard" {
						log.guard.padding = 5 * time.Second
					}
					var broken atomic.Int32 // This connection and those before it
					log.guard.onCell = func(conn int32, _ cell.Cell) bool { return conn <= broken.Load() }
					var breaks atomic.Int32
					log.answer = func(path [][20]byte) extendAnswer {
						if len(path) != hop-1 || path[0] == theirs {
							return extendWorks
						}
						breaks.Add(1)
						if how == "connection closed" {
							runtime.Goexit() // Ends serve
						}
						broken.Store(log.guard.conns.Load())
						return extendIgnored
					}
					for range 10 {
						built, err := cb.BuildCircuit(nil)
						for ; err != nil; built, err = cb.BuildCircuit(nil) {
						}
						_ = built.LinkCloser.Close()
						time.Sleep(time.Minute) // The last attempts can go on for 30 seconds
					}

					after := secondRelays(t, cb)
					t.Logf("after %d breaks, %d of 1000 circuits go over their relay", breaks.Load(), after[theirs])
					for id := range before {
						if n := after[id]; n < 150 || len(after) != len(before) {
							t.Errorf("%d of 1000 circuits go over relay %x, and %d relays are used; want about 250 and 4", n, id[:1], len(after))
						}
					}
				})
			})
		}
	}
}

// TestTroublesomeSecondRelayIsAvoided checks for how long the client prefers the other
// second relays to one that gave it trouble while the link to the guard worked.
func TestTroublesomeSecondRelayIsAvoided(t *testing.T) {
	for name, tt := range map[string]struct {
		answer  extendAnswer
		after   time.Duration
		avoided []bool // At the times below
		tests   int32  // How often the client tests the guard
	}{
		"refuses":         {extendRefused, 0, []bool{true, true, true, false}, 0},
		"does not answer": {extendIgnored, 0, []bool{true, true, true, false}, 2},
		"is slow":         {extendWorks, 10 * time.Second, []bool{true, false, false, false}, 1},
	} {
		times := []time.Duration{5 * time.Second, 25 * time.Second, 59 * time.Minute, 61 * time.Minute}
		t.Run(name, func(t *testing.T) {
			virtualOnionNet(t, func(t *testing.T, cb *circuitBuilder, log *pathLog) {
				start := time.Now()
				var first uint32 // The circuit that is extended to this relay
				log.guard.hold = func(c cell.Cell) bool {
					if first == 0 && c.Command() == cell.CmdRelayEarly {
						first = c.CircID()
					}
					return c.CircID() == first && time.Since(start) < tt.after
				}
				extended := false
				log.answer = func([][20]byte) extendAnswer {
					if !extended {
						extended = true
						return tt.answer
					}
					return extendWorks
				}
				var tests atomic.Int32
				log.guard.onCell = func(_ int32, c cell.Cell) bool {
					if c.Command() == cell.CmdCreateFast && time.Since(start) < 30*time.Second {
						tests.Add(1)
					}
					return false
				}
				built := mustBuild(t, cb)
				time.AfterFunc(time.Until(start.Add(tt.after)), func() { _ = built.LinkCloser.Close() }) // So that hold is asked again

				var used []map[[20]byte]int
				for _, at := range times {
					time.Sleep(time.Until(start.Add(at)))
					used = append(used, secondRelays(t, cb))
				}
				log.mu.Lock()
				defer log.mu.Unlock()
				relay := log.paths[first][0]
				for i, at := range times {
					if n := used[i][relay]; (n == 0) != tt.avoided[i] || len(used[i]) < 3 {
						t.Errorf("after %v, %d of 1000 circuits go over the relay, and %d relays are used; want it to be avoided: %v", at, n, len(used[i]), tt.avoided[i])
					}
				}
				if n := tests.Load(); n != tt.tests {
					t.Errorf("client tested the guard %d times, want %d", n, tt.tests)
				}
			})
		})
	}
}

// TestThirdRelayRefuses checks that a relay is not avoided as the second one because it has
// failed as the third one, which it may have done because of the relay before it.
func TestThirdRelayRefuses(t *testing.T) {
	virtualOnionNet(t, func(t *testing.T, cb *circuitBuilder, log *pathLog) {
		before := secondRelays(t, cb)
		refusing := make(map[[20]byte]bool)
		var refused atomic.Int32
		log.answer = func(path [][20]byte) extendAnswer {
			if len(path) == 2 && before[path[1]] > 0 {
				refusing[path[1]] = true
				refused.Store(int32(len(refusing)))
				return extendRefused
			}
			return extendWorks
		}
		for range 1000 {
			if built, err := cb.BuildCircuit(nil); err == nil { // It fails if three in a row refuse
				_ = built.LinkCloser.Close()
			}
			if refused.Load() == 4 {
				break
			}
		}
		if after := secondRelays(t, cb); refused.Load() != 4 || len(after) != 4 {
			t.Errorf("%d relays refused to be the third, and %d are used as the second; want 4 and 4", refused.Load(), len(after))
		}
	})
}
