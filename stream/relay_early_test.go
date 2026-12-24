package stream_test

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/cvsouth/tor-go/circuit"
)

// TestCellsDoNotShowCircuitLength checks which cells the guard gets as RELAY_EARLY when two
// streams send at once. It can read nothing else in the cells, so if circuits with four
// relays had one more RELAY_EARLY than those with three, it would know which are for onion
// services.
func TestCellsDoNotShowCircuitLength(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(t)
		seen := map[int]int{} // Circuits by the number of RELAY_EARLY cells
		for i := range 40 {
			relays := 3 + i%2
			c, fc := n.buildCircuit(t, relays)
			var wg sync.WaitGroup
			for _, data := range [][]byte{nil, make([]byte, 2*circuit.MaxRelayDataLen)} { // 1 and 2 cells
				wg.Go(func() {
					for range 6 {
						if err := c.SendData(1, data); err != nil {
							t.Errorf("SendData: %v", err)
						}
					}
				})
			}
			wg.Wait()
			synctest.Wait()

			fc.mu.Lock()
			count := fc.earlyCells()
			if len(fc.early) != relays-1+18 || slices.Contains(fc.early[:count], false) {
				t.Errorf("%d relays: RELAY_EARLY are %v, want only the first cells to be", relays, fc.early)
			}
			fc.mu.Unlock()
			seen[count]++
			_ = c.Destroy()
		}
		if len(seen) != 2 || seen[7] == 0 || seen[8] == 0 {
			t.Errorf("circuits by the number of RELAY_EARLY cells: %v, want 7 or 8 at random as in C Tor", seen)
		}
	})
}

// TestCellsForTheGuardAreNotEarly checks that a circuit to one relay, for a directory
// request, has no RELAY_EARLY cells: C Tor sends none either.
func TestCellsForTheGuardAreNotEarly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, fc := newFakeNet(t).buildCircuit(t, 1)
		for range 9 {
			if err := c.SendRelay(circuit.RelayData, 1, nil); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		fc.mu.Lock()
		defer fc.mu.Unlock()
		if len(fc.early) != 9 || fc.earlyCells() > 0 {
			t.Errorf("RELAY_EARLY are %v, want none", fc.early)
		}
		_ = c.Destroy()
	})
}

// TestExtendAfterData checks that a circuit which has carried data can be extended while it
// has a RELAY_EARLY cell left for that. Without one, Extend must send nothing, as the
// relays would close the circuit or never answer, and the circuit must go on to work.
func TestExtendAfterData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(t)
		for sent := range 10 {
			c, fc := n.buildCircuit(t, 3)
			data := func(streamID uint16) {
				if err := c.SendRelay(circuit.RelayData, streamID, nil); err != nil {
					t.Fatal(err)
				}
			}
			for range sent {
				data(1)
			}
			left, last := circuit.MaxRelayEarly-c.RelayEarlySent, 2
			if err := c.Extend(n.relayInfo(4), quiet); err == nil {
				last = 3
			} else if !strings.Contains(err.Error(), "budget") {
				t.Errorf("after %d cells, Extend: %v", sent, err)
			}
			if extended := last == 3; extended != (left > 0) || sent < 5 && !extended {
				t.Errorf("after %d cells, with %d RELAY_EARLY left: extended = %v", sent, left, extended)
			}

			data(2)
			m := fc.next(t, circuit.RelayData)
			for m.streamID != 2 {
				m = fc.next(t, circuit.RelayData)
			}
			if m.hop != last {
				t.Errorf("after %d cells, the next one reached hop %d, want %d", sent, m.hop, last)
			}
			_ = c.Destroy()
		}
	})
}
