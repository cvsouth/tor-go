package stream_test

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/stream"
)

// Destroy used to close channels that the read loop was sending on, and the panic
// took the whole process down.
func TestDestroyDuringDownload(t *testing.T) {
	n := newFakeNet(t)
	for i := 0; i < 100; i++ {
		c, fc := n.buildCircuit(t, 1)
		c.StartReadLoop()
		s, err := stream.Begin(c, "example.com:80")
		if err != nil {
			t.Fatalf("Begin: %v", err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		stop, flowing := make(chan struct{}), make(chan struct{})
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					fc.send(0, circuit.RelayData, s.ID, make([]byte, 498))
				}
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.CopyN(io.Discard, s, 10*498)
			close(flowing)
			_, _ = io.Copy(io.Discard, s)
		}()
		<-flowing
		if err := c.Destroy(); err != nil {
			t.Fatalf("Destroy: %v", err)
		}
		close(stop)
		wg.Wait()
	}
}

// A circuit that died must not hold up the link: cells still arriving for it are
// dropped, and other circuits carry on.
func TestDeadCircuitDoesNotBlockLink(t *testing.T) {
	garbage := func(id uint32) cell.Cell {
		c := cell.NewFixedCell(id, cell.CmdRelay)
		_, _ = rand.Read(c.Payload())
		return c
	}
	destroy := func(id uint32) cell.Cell { return cell.NewFixedCell(id, cell.CmdDestroy) }

	for _, tc := range []struct {
		name        string
		kill        func(id uint32) cell.Cell
		wantDestroy bool // the client tells the relays, unless they told the client
	}{
		{"DESTROY", destroy, false},
		{"unrecognized cell", garbage, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newFakeNet(t)
			dying, dyingFC := n.buildCircuit(t, 3)
			other, otherFC := n.buildCircuit(t, 3)
			dying.StartReadLoop()
			other.StartReadLoop()
			s, err := stream.Begin(other, "example.com:80")
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}

			sent := make(chan struct{})
			go func() {
				defer close(sent)
				_ = n.send(tc.kill(dyingFC.id))
				for i := 0; i < 200; i++ {
					dyingFC.send(2, circuit.RelayData, 7, []byte("late"))
				}
				otherFC.send(2, circuit.RelayData, s.ID, []byte("alive"))
			}()
			select {
			case <-sent:
			case <-time.After(5 * time.Second):
				t.Fatal("the link stopped reading")
			}
			if got, err := read(t, s); got != "alive" || err != nil {
				t.Fatalf("other circuit got %q, %v", got, err)
			}
			waitDone(t, dying)

			if tc.wantDestroy {
				dyingFC.expectDestroy(t)
				return
			}
			select {
			case <-dyingFC.destroyed:
				t.Fatal("client answered DESTROY with DESTROY")
			case <-time.After(50 * time.Millisecond):
			}
		})
	}
}

// Only clients send RELAY_EARLY. An inbound one is a way to mark a circuit so that
// a relay further along can recognize it, and must close the circuit.
func TestInboundRelayEarlyClosesCircuit(t *testing.T) {
	t.Run("open circuit", func(t *testing.T) {
		n := newFakeNet(t)
		c, fc := n.buildCircuit(t, 3)
		c.StartReadLoop()
		s, err := stream.Begin(c, "example.com:80")
		if err != nil {
			t.Fatalf("Begin: %v", err)
		}
		_ = n.send(fc.build(2, cell.CmdRelayEarly, circuit.RelayData, s.ID, []byte("marked")))
		if got, err := read(t, s); err == nil {
			t.Fatalf("Read = %q, want an error", got)
		}
		waitDone(t, c)
		fc.expectDestroy(t)
	})
	t.Run("during Extend", func(t *testing.T) {
		n := newFakeNet(t)
		c, fc := n.buildCircuit(t, 1)
		n.sendExtended = func(fc *fakeCirc, hop int, reply []byte) {
			_ = n.send(fc.build(hop, cell.CmdRelayEarly, circuit.RelayExtended2, 0, reply))
		}
		if err := c.Extend(n.relayInfo(2), quiet); err == nil {
			t.Fatal("Extend accepted an EXTENDED2 in a RELAY_EARLY cell")
		}
		waitDone(t, c)
		fc.expectDestroy(t)
	})
}

// TRUNCATED says that the rest of the circuit is gone, whichever hop reports it.
func TestTruncatedClosesCircuit(t *testing.T) {
	for hop := 0; hop < 3; hop++ {
		t.Run(fmt.Sprintf("hop=%d", hop), func(t *testing.T) {
			n := newFakeNet(t)
			c, fc := n.buildCircuit(t, 3)
			c.StartReadLoop()
			s, err := stream.Begin(c, "example.com:80")
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			fc.send(hop, circuit.RelayTruncated, 0, []byte{8})
			if _, err := read(t, s); err == nil || errors.Is(err, io.EOF) {
				t.Fatalf("Read = %v, want an error that is not EOF", err)
			}
			waitDone(t, c)
			fc.expectDestroy(t)
		})
	}
}
