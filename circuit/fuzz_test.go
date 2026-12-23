package circuit

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/cvsouth/tor-go/cell"
)

// FuzzDecryptRelay has the hops of a circuit send cells with a fuzzed payload. Each
// gets a correct digest and is encrypted, so that the client recognizes it.
func FuzzDecryptRelay(f *testing.F) {
	// Seed: DATA with 5 bytes, from two of the hops in turn
	f.Add([]byte{0, 2}, []byte{RelayData, 0, 0, 0, 1, 0, 0, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'})

	// Seed: length beyond the end of the cell
	f.Add([]byte{2}, []byte{RelaySendMe, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff})

	// Seed: longest data
	f.Add([]byte{1, 1, 1}, []byte{RelayData, 0, 0, 0, 1, 0, 0, 0, 0, MaxRelayDataLen >> 8, MaxRelayDataLen & 0xff})

	f.Fuzz(func(t *testing.T, senders, payload []byte) {
		c := NewTestCircuit(1, nil)
		var relays []*Hop
		for i := range byte(3) {
			c.Hops = append(c.Hops, testHop(i+1, i+11, i+21, i+31))
			relays = append(relays, testHop(i+1, i+11, i+21, i+31))
		}

		for i, sender := range senders {
			sender := int(sender) % len(relays)
			incoming := cell.NewFixedCell(1, cell.CmdRelay)
			p := incoming.Payload()
			copy(p, payload)
			clear(p[1:3]) // recognized
			clear(p[5:9]) // digest
			sent := bytes.Clone(p)
			relays[sender].db.Write(p)
			copy(p[5:9], relays[sender].db.Sum(nil))
			for hop := sender; hop >= 0; hop-- {
				relays[hop].kb.XORKeyStream(p, p)
			}

			length := int(binary.BigEndian.Uint16(sent[9:]))
			hop, cmd, streamID, data, err := c.DecryptRelay(incoming)
			if length > MaxRelayDataLen {
				if err == nil {
					t.Fatalf("accepted length %d", length)
				}
				return // the client closes the circuit
			}
			if err != nil {
				t.Fatalf("cell %d, from hop %d: %v", i, sender, err)
			}
			if hop != sender || cmd != sent[0] || streamID != binary.BigEndian.Uint16(sent[3:]) || !bytes.Equal(data, sent[11:11+length]) {
				t.Fatalf("cell %d, from hop %d, came out as hop %d, command %d, stream %d, data %x", i, sender, hop, cmd, streamID, data)
			}
		}
	})
}
