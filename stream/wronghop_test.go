package stream_test

import (
	"bytes"
	"errors"
	"fmt"
	"hash"
	"io"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/onion"
	"github.com/cvsouth/tor-go/stream"
)

// addOnionHop adds the virtual hop that a rendezvous circuit gets after RENDEZVOUS2.
func addOnionHop(c *circuit.Circuit, fc *fakeCirc) {
	kf, kb := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	df, db := [32]byte{3}, [32]byte{4}
	clientDf, clientDb := onion.NewRendezvousDigests(df, db)
	relayDf, relayDb := onion.NewRendezvousDigests(df, db)
	c.AddHop(circuit.NewHop(newCTR(kf), newCTR(kb), clientDf, clientDb))
	fc.addHop(&relayHop{kf: newCTR(kf), kb: newCTR(kb), df: hash.Hash(relayDf), db: hash.Hash(relayDb)})
}

// Every hop can build a cell that the client decrypts correctly, but only the hop
// a stream ends at may send cells on it. A cell from any other hop must not reach
// the stream, and closes the circuit.
func TestStreamCellFromWrongHopClosesCircuit(t *testing.T) {
	commands := []struct {
		name string
		cmd  uint8
		data []byte
	}{
		{"DATA", circuit.RelayData, []byte("injected")},
		{"END", circuit.RelayEnd, []byte{6}},
		{"SENDME", circuit.RelaySendMe, nil},
		{"CONNECTED", circuit.RelayConnected, nil},
	}
	for _, onionService := range []bool{false, true} {
		last := 2
		if onionService {
			last = 3
		}
		for hop := 0; hop < last; hop++ {
			for _, tc := range commands {
				t.Run(fmt.Sprintf("onion=%v/hop=%d/%s", onionService, hop, tc.name), func(t *testing.T) {
					n := newFakeNet(t)
					c, fc := n.buildCircuit(t, 3)
					if onionService {
						addOnionHop(c, fc)
					}
					c.StartReadLoop()
					s, err := stream.Begin(c, "example.com:80")
					if err != nil {
						t.Fatalf("Begin: %v", err)
					}
					fc.send(last, circuit.RelayData, s.ID, []byte("genuine"))
					if got, err := read(t, s); got != "genuine" || err != nil {
						t.Fatalf("data from the right hop: got %q, %v", got, err)
					}

					fc.send(hop, tc.cmd, s.ID, tc.data)
					if got, err := read(t, s); got != "" || err == nil || errors.Is(err, io.EOF) {
						t.Fatalf("Read after the injected cell = %q, %v; want an error that is not EOF", got, err)
					}
					waitDone(t, c)
					fc.expectDestroy(t)
				})
			}
		}
	}
}

// The guard must not be able to answer a BEGIN in place of the exit.
func TestBeginAnsweredByGuardFails(t *testing.T) {
	n := newFakeNet(t)
	c, fc := n.buildCircuit(t, 3)
	fc.silent.Store(true)
	c.StartReadLoop()
	go func() {
		begin := <-fc.msgs
		fc.send(0, circuit.RelayConnected, begin.streamID, nil)
		fc.send(0, circuit.RelayData, begin.streamID, []byte("owned by the guard"))
	}()
	if s, err := stream.Begin(c, "example.com:80"); err == nil {
		t.Fatalf("Begin succeeded on stream %d although the exit never answered", s.ID)
	}
	waitDone(t, c)
}

// A cell for a stream that does not exist is normal from the last hop, because we
// may just have closed the stream, but no other hop ever had a stream.
func TestUnknownStreamCell(t *testing.T) {
	n := newFakeNet(t)
	c, fc := n.buildCircuit(t, 3)
	c.StartReadLoop()
	s, err := stream.Begin(c, "example.com:80")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	unknown := s.ID + 1000
	fc.send(2, circuit.RelayData, unknown, []byte("late"))
	fc.send(2, circuit.RelayData, s.ID, []byte("ok"))
	if got, err := read(t, s); got != "ok" || err != nil {
		t.Fatalf("got %q, %v", got, err)
	}

	fc.send(1, circuit.RelayData, unknown, []byte("late"))
	waitDone(t, c)
}

// All our DATA goes to the last hop, so a circuit SENDME from another hop
// acknowledges nothing.
func TestCircuitSendMeFromWrongHopClosesCircuit(t *testing.T) {
	for hop := 0; hop < 3; hop++ {
		t.Run(fmt.Sprintf("hop=%d", hop), func(t *testing.T) {
			n := newFakeNet(t)
			c, fc := n.buildCircuit(t, 3)
			c.StartReadLoop()
			s := begin(t, c)
			if _, err := s.Write(make([]byte, 100*circuit.MaxRelayDataLen)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			var last relayMsg
			for range 100 {
				last = fc.next(t, circuit.RelayData)
			}
			fc.send(hop, circuit.RelaySendMe, 0, last.sendMe())

			if hop < 2 {
				waitDone(t, c)
				if w := c.CircuitWindow(); w != 900 {
					t.Fatalf("circuit window = %d, want 900", w)
				}
				return
			}
			deadline := time.Now().Add(5 * time.Second)
			for c.CircuitWindow() != 1000 {
				if time.Now().After(deadline) {
					t.Fatalf("circuit window = %d, want 1000", c.CircuitWindow())
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}

// The circuit SENDME for the 100th DATA cell must go to the hop that sent the data
// and carry that hop's digest, also on an onion service circuit.
func TestCircuitSendMeCarriesDigestOfSendingHop(t *testing.T) {
	for _, onionService := range []bool{false, true} {
		t.Run(fmt.Sprintf("onion=%v", onionService), func(t *testing.T) {
			n := newFakeNet(t)
			c, fc := n.buildCircuit(t, 3)
			last := 2
			if onionService {
				addOnionHop(c, fc)
				last = 3
			}
			c.StartReadLoop()
			s, err := stream.Begin(c, "example.com:80")
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			go func() { _, _ = io.Copy(io.Discard, s) }()

			// Padding from another hop is legitimate and must not disturb the digest.
			const relayDrop = 10
			var want []byte
			for i := 0; i < 100; i++ {
				fc.send(last, circuit.RelayData, s.ID, []byte("x"))
				want = fc.digest(last)
				fc.send(0, relayDrop, 0, nil)
			}
			for {
				m := fc.next(t, circuit.RelaySendMe)
				if m.streamID != 0 {
					continue // stream-level SENDME
				}
				payload, err := circuit.SendMeV1(want)
				if err != nil {
					t.Fatal(err)
				}
				if m.hop != last || !bytes.Equal(m.data, payload) {
					t.Fatalf("circuit SENDME to hop %d = %x, want hop %d and %x", m.hop, m.data, last, payload)
				}
				return
			}
		})
	}
}

// EXTENDED2 comes from the hop that was asked to extend, which is the last one
// until the extension succeeds.
func TestExtendedFromWrongHopFails(t *testing.T) {
	n := newFakeNet(t)
	c, fc := n.buildCircuit(t, 2)
	n.sendExtended = func(fc *fakeCirc, _ int, reply []byte) {
		fc.send(0, circuit.RelayExtended2, 0, reply)
	}
	if err := c.Extend(n.relayInfo(3), quiet); err == nil {
		t.Fatal("Extend accepted an EXTENDED2 from the guard")
	}
	waitDone(t, c)
	fc.expectDestroy(t)
}

// The replies to ESTABLISH_RENDEZVOUS and INTRODUCE1, and RENDEZVOUS2, come from
// the last relay, before the onion service's virtual hop is added.
func TestSetupReplyFromWrongHopFails(t *testing.T) {
	for _, cmd := range []uint8{circuit.RelayRendezvousEstablished, circuit.RelayIntroduceAck, circuit.RelayRendezvous2} {
		for hop := 0; hop < 3; hop++ {
			t.Run(fmt.Sprintf("cmd=%d/hop=%d", cmd, hop), func(t *testing.T) {
				n := newFakeNet(t)
				c, fc := n.buildCircuit(t, 3)
				go fc.send(hop, cmd, 0, []byte{0, 0})
				gotHop, gotCmd, _, _, err := c.ReceiveRelaySetup(5 * time.Second)
				if hop < 2 {
					if err == nil {
						t.Fatalf("accepted relay command %d from hop %d", cmd, hop)
					}
					waitDone(t, c)
					return
				}
				if err != nil || gotHop != hop || gotCmd != cmd {
					t.Fatalf("got hop %d, command %d, %v; want hop %d, command %d", gotHop, gotCmd, err, hop, cmd)
				}
			})
		}
	}
}

// Relays can send padding (RELAY_DROP is 10) and messages that this client does not know,
// from any hop and at any time.
func TestSetupIgnoresOtherMessages(t *testing.T) {
	n := newFakeNet(t)
	c, fc := n.buildCircuit(t, 3)
	go func() {
		for hop := range 3 {
			fc.send(hop, 10, 0, nil)
			fc.send(hop, 200, 0, []byte("new"))
		}
		fc.send(2, circuit.RelayIntroduceAck, 0, []byte("answer"))
	}()
	_, cmd, _, data, err := c.ReceiveRelaySetup(5 * time.Second)
	if err != nil || cmd != circuit.RelayIntroduceAck || string(data) != "answer" {
		t.Fatalf("got command %d with %q, %v; want the answer", cmd, data, err)
	}
}
