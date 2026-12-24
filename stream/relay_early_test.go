package stream_test

import (
	"slices"
	"testing"
	"testing/synctest"

	"github.com/cvsouth/tor-go/circuit"
)

// TestCellsDoNotShowCircuitLength checks which cells the guard gets as RELAY_EARLY. It
// can read nothing else in them, so if circuits with four relays had one more than those
// with three, it would know which are for onion services.
func TestCellsDoNotShowCircuitLength(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(t)
		seen := map[int]int{}
		for i := range 40 {
			relays := 3 + i%2
			c, fc := n.buildCircuit(t, relays)
			for range 9 {
				if err := c.SendRelay(circuit.RelayData, 1, nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.SendData(1, make([]byte, 2*circuit.MaxRelayDataLen)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			fc.mu.Lock()
			count := fc.earlyCells()
			if len(fc.early) != relays-1+11 || slices.Contains(fc.early[:count], false) {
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
