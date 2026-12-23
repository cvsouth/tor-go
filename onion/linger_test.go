package onion

import (
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
)

// TestOnionStreamCloseDeliversData checks that the service gets all that was sent
// before Close, although the relays drop what they still have when the circuit is
// closed.
func TestOnionStreamCloseDeliversData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, network, consensus := simulate(t)
		var received atomic.Int64
		network.respond = func(p *simPeer, m simMessage) {
			time.AfterFunc(time.Minute, func() { // A slow network
				select {
				case <-p.done:
				default:
					received.Add(int64(len(m.data)))
				}
			})
		}
		const size, conns = 10_000, 30
		for range conns {
			conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
			if err != nil {
				t.Fatalf("ConnectOnionService: %v", err)
			}
			// The SOCKS proxy is always reading too. Close ends that.
			go func() { _, _ = io.Copy(io.Discard, conn) }()
			if _, err := conn.Write(make([]byte, size)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			synctest.Wait()
			start := time.Now()
			_ = conn.Close()
			if took := time.Since(start); took != 0 {
				t.Errorf("Close took %v", took)
			}
		}

		time.Sleep(circuitLinger - time.Second)
		if n := received.Load(); n != conns*size {
			t.Errorf("the service got %d bytes of %d", n, conns*size)
		}
		if n := network.openCircuits(); n != conns {
			t.Errorf("%d circuits open before the time is over, want %d", n, conns)
		}
		time.Sleep(2 * time.Second)
		if n := network.openCircuits(); n != 0 {
			t.Errorf("%d circuits left open", n)
		}
	})
}

// TestOnionStreamCloseAtOnce checks that a circuit does not stay open if there is
// nothing to wait for.
func TestOnionStreamCloseAtOnce(t *testing.T) {
	connect := func(t *testing.T) (*simNet, io.ReadWriteCloser) {
		svc, network, consensus := simulate(t)
		conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
		if err != nil {
			t.Fatalf("ConnectOnionService: %v", err)
		}
		synctest.Wait()
		return network, conn
	}
	check := func(t *testing.T, network *simNet) {
		t.Helper()
		synctest.Wait()
		if n := network.openCircuits(); n != 0 {
			t.Errorf("%d circuits left open", n)
		}
	}

	t.Run("service ended the stream", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			network, conn := connect(t)
			network.respond = func(p *simPeer, m simMessage) { p.send(circuit.RelayEnd, m.streamID, []byte{6}) }
			_, _ = conn.Write([]byte("bye"))
			if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("Read: %v", err)
			}
			_ = conn.Close()
			check(t, network)
		})
	})
	t.Run("circuit dies", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			network, conn := connect(t)
			_ = conn.Close()
			synctest.Wait()
			if n := network.openCircuits(); n != 1 {
				t.Fatalf("%d circuits open after Close, want 1", n)
			}
			for _, p := range network.peers {
				select {
				case <-p.done:
				default:
					p.toClient <- cell.NewFixedCell(p.id, cell.CmdDestroy)
				}
			}
			check(t, network)
		})
	})
}

// TestLingeringCircuitsLimit checks that short connections do not pile up
// circuits, and that this never holds up a new connection.
func TestLingeringCircuitsLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, network, consensus := simulate(t)
		start := time.Now()
		for range maxLingering + 10 {
			conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
			if err != nil {
				t.Fatalf("ConnectOnionService: %v", err)
			}
			_ = conn.Close()
			_ = conn.Close() // Must do nothing
		}
		synctest.Wait()
		if n := network.openCircuits(); n != maxLingering {
			t.Errorf("%d circuits open, want %d", n, maxLingering)
		}
		if took := time.Since(start); took != 0 {
			t.Errorf("connections had to wait for %v", took)
		}
		time.Sleep(circuitLinger)
		synctest.Wait()
		if n := network.openCircuits(); n != 0 {
			t.Errorf("%d circuits left open", n)
		}
	})
}
