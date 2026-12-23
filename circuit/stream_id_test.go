package circuit

import (
	"sync"
	"testing"
)

func openStream(t *testing.T, c *Circuit) uint16 {
	t.Helper()
	id, sr, err := c.OpenStream(nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if sr == nil {
		t.Fatal("OpenStream returned no receiver")
	}
	return id
}

func TestOpenStreamIDsUniqueAndNonZero(t *testing.T) {
	c := NewTestCircuit(1, nil)
	ids := make(map[uint16]bool)
	for i := 0; i < 1000; i++ {
		id := openStream(t, c)
		if id == 0 {
			t.Fatalf("got stream ID 0 on iteration %d", i)
		}
		if ids[id] {
			t.Fatalf("duplicate stream ID %d on iteration %d", id, i)
		}
		ids[id] = true
		c.UnregisterStream(id)
	}
}

func TestOpenStreamSkipsZeroAndIDsInUse(t *testing.T) {
	c := NewTestCircuit(1, nil)
	for _, id := range []uint16{0xFFFE, 1, 2} {
		if _, err := c.RegisterStream(id); err != nil {
			t.Fatalf("RegisterStream(%d): %v", id, err)
		}
	}
	c.SetNextStreamIDForTest(0xFFFE)
	for _, want := range []uint16{0xFFFF, 3, 4} {
		if id := openStream(t, c); id != want {
			t.Fatalf("got stream ID %d, want %d", id, want)
		}
	}
}

func TestOpenStreamFailsWhenAllIDsAreInUse(t *testing.T) {
	c := NewTestCircuit(1, nil)
	sr := c.newStreamReceiver()
	for id := 1; id <= 0xFFFF; id++ {
		c.streams[uint16(id)] = sr
	}
	if id, _, err := c.OpenStream(nil); err == nil {
		t.Fatalf("got stream ID %d, want an error", id)
	}
	c.UnregisterStream(42)
	if id := openStream(t, c); id != 42 {
		t.Fatalf("got stream ID %d, want the only free one, 42", id)
	}
}

// An exit that sees two circuits must not be able to tell from the stream IDs that
// they belong to the same client.
func TestStreamIDsDoNotLinkCircuits(t *testing.T) {
	a, b := NewTestCircuit(1, nil), NewTestCircuit(2, nil)
	a.SetNextStreamIDForTest(100)
	b.SetNextStreamIDForTest(100)
	openStream(t, a)
	openStream(t, a)
	if id := openStream(t, b); id != 100 {
		t.Fatalf("streams on one circuit moved another circuit's IDs from 100 to %d", id)
	}

	starts := make(map[uint16]bool)
	for i := uint32(0); i < 16; i++ {
		starts[openStream(t, NewTestCircuit(i, nil))] = true
	}
	// 16 random starts are practically never this alike.
	if len(starts) < 8 {
		t.Fatalf("only %d different first stream IDs on 16 circuits", len(starts))
	}
}

func TestOpenStreamConcurrent(t *testing.T) {
	c := NewTestCircuit(1, nil)
	const goroutines = 20
	const idsPerGoroutine = 50

	var mu sync.Mutex
	allIDs := make(map[uint16]bool)
	var wg sync.WaitGroup

	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < idsPerGoroutine; i++ {
				id, _, err := c.OpenStream(nil)
				if err != nil {
					t.Errorf("OpenStream: %v", err)
					return
				}
				mu.Lock()
				allIDs[id] = true
				mu.Unlock()
				c.UnregisterStream(id)
			}
		}()
	}
	wg.Wait()

	if len(allIDs) != goroutines*idsPerGoroutine {
		t.Fatalf("expected %d unique IDs, got %d", goroutines*idsPerGoroutine, len(allIDs))
	}
}
