package circuit

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"encoding/hex"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/link"
)

// TestKDFTor uses the values of C Tor (test_crypto_kdf_TAP in test_crypto.c).
func TestKDFTor(t *testing.T) {
	for secret, want := range map[string]string{
		"": "5ba93c9db0cff93f52b521d7420e43f6eda2784fbf8b4530d8" +
			"d246dd74ac53a13471bba17941dff7c4ea21bb365bbeeaf5f2" +
			"c654883e56d11e43c44e9842926af7ca0a8cca12604f945414" +
			"f07b01e13da42c6cf1de3abfdea9b95f34687cbbe92b9a7383",
		"Tor": "776c6214fc647aaa5f683c737ee66ec44f03d0372e1cce6922" +
			"7950f236ddf1e329a7ce7c227903303f525a8c6662426e8034" +
			"870642a6dabbd41b5d97ec9bf2312ea729992f48f8ea2d0ba8" +
			"3f45dfda1a80bdc8b80de01b23e3e0ffae099b3e4ccf28dc28",
		"AN ALARMING ITEM TO FIND ON A MONTHLY AUTO-DEBIT NOTICE": "a340b5d126086c3ab29c2af4179196dbf95e1c72431419d331" +
			"4844bf8f6afb6098db952b95581fb6c33625709d6f4400b8e7" +
			"ace18a70579fad83c0982ef73f89395bcc39493ad53a685854" +
			"daf2ba9b78733b805d9a6824c907ee1dba5ac27a1e466d4d10",
	} {
		if got := hex.EncodeToString(kdfTor([]byte(secret))); got != want {
			t.Errorf("%q: got %s, want %s", secret, got, want)
		}
	}
}

// fastRelay is the relay's side of a link on which the client creates a circuit. It
// answers with what reply returns, given the client's cell. Then the test can go on with
// the cells that the client sends.
func fastRelay(t *testing.T, reply func(request cell.Cell) cell.Cell) (l *link.Link, sent <-chan cell.Cell, relay *cell.Writer) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	l = link.NewTestLink(cell.NewReader(bufio.NewReader(client)), cell.NewWriter(client))
	l.RelayIdentityEd25519 = make([]byte, 32)
	l.StartReadLoop()
	cells := make(chan cell.Cell, 10)
	relay = cell.NewWriter(server)
	go func() {
		defer close(cells)
		for r := cell.NewReader(bufio.NewReader(server)); ; {
			c, err := r.ReadCell()
			if err != nil {
				return
			}
			cells <- c
			if c.Command() == cell.CmdCreateFast {
				if answer := reply(c); answer != nil {
					_ = relay.WriteCell(answer)
				}
			}
		}
	}()
	return l, cells, relay
}

// createdFast returns the right answer to CREATE_FAST, and what tor-spec makes of the
// random bytes: hash, forward and backward digest, forward and backward key.
func createdFast(request cell.Cell) (cell.Cell, []byte) {
	y := bytes.Repeat([]byte{7}, 20)
	keys := kdfTor(slices.Concat(request.Payload()[:20], y))
	c := cell.NewFixedCell(request.CircID(), cell.CmdCreatedFast)
	copy(c.Payload(), slices.Concat(y, keys[:20]))
	return c, keys
}

// TestCreateFast sends a message each way on a circuit that was made with CREATE_FAST.
func TestCreateFast(t *testing.T) {
	const addr = "[2001:db8::1]:443"
	synctest.Test(t, func(t *testing.T) {
		var keys []byte
		l, sent, relay := fastRelay(t, func(request cell.Cell) (reply cell.Cell) {
			reply, keys = createdFast(request)
			return reply
		})
		c, err := CreateFast(time.Second, l, addr, nil)
		if err != nil {
			t.Fatal(err)
		}
		request := <-sent
		if x := request.Payload()[:20]; bytes.Equal(x, make([]byte, 20)) || !bytes.Equal(request.Payload()[20:], make([]byte, 489)) {
			t.Errorf("client sent %x, want 20 random bytes and then zeros", request.Payload())
		}
		if hops, got := c.LastRelay(); hops != 1 || got != addr {
			t.Errorf("circuit has %d hops and ends at %q, want 1 and %q", hops, got, addr)
		}

		digest := func(seed []byte, payload []byte) []byte {
			payload = slices.Clone(payload)
			clear(payload[relayDigestOff : relayDigestOff+4])
			h := sha1.New()
			h.Write(seed)
			h.Write(payload)
			return h.Sum(nil)[:4]
		}
		stream := func(key []byte) cipher.Stream {
			block, err := aes.NewCipher(key)
			if err != nil {
				t.Fatal(err)
			}
			return cipher.NewCTR(block, make([]byte, aes.BlockSize))
		}

		if err := c.SendRelay(RelayBeginDir, 1, []byte("up")); err != nil {
			t.Fatal(err)
		}
		got := (<-sent).Payload()
		stream(keys[60:76]).XORKeyStream(got, got)
		if got[relayCommandOff] != RelayBeginDir || string(got[relayDataOff:relayDataOff+2]) != "up" || !bytes.Equal(got[relayDigestOff:relayDigestOff+4], digest(keys[20:40], got)) {
			t.Errorf("the relay cannot read what the client sends: %x", got[:20])
		}

		answer := sha1.New()
		answer.Write(keys[40:60])
		if err := relay.WriteCell(buildRelayCellFromRelay(c.ID, RelayConnected, 1, []byte("down"), nil, 0, stream(keys[76:92]), answer)); err != nil {
			t.Fatal(err)
		}
		if _, cmd, _, data, _, err := c.receiveRelay(); err != nil || cmd != RelayConnected || string(data) != "down" {
			t.Errorf("client received command %d with %q (%v)", cmd, data, err)
		}
	})
}

// TestCreateFastFails checks that the client gives the circuit up unless the relay's answer
// is right, and says so to the relay if that has made one.
func TestCreateFastFails(t *testing.T) {
	for name, tc := range map[string]struct {
		reply       func(request cell.Cell) cell.Cell
		wantDestroy bool
	}{
		"wrong hash": {func(request cell.Cell) cell.Cell {
			c, _ := createdFast(request)
			c.Payload()[39] ^= 1
			return c
		}, true},
		"other random bytes": {func(request cell.Cell) cell.Cell {
			c, _ := createdFast(request)
			c.Payload()[0] ^= 1
			return c
		}, true},
		"empty": {func(request cell.Cell) cell.Cell {
			return cell.NewFixedCell(request.CircID(), cell.CmdCreatedFast)
		}, true},
		"wrong kind of answer": {func(request cell.Cell) cell.Cell {
			c, _ := createdFast(request)
			c[4] = cell.CmdCreated2
			return c
		}, true},
		"no answer": {func(cell.Cell) cell.Cell { return nil }, true},
		"refused": {func(request cell.Cell) cell.Cell {
			return cell.NewFixedCell(request.CircID(), cell.CmdDestroy)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l, sent, _ := fastRelay(t, tc.reply)
				if _, err := CreateFast(time.Second, l, "", nil); err == nil {
					t.Fatal("no error")
				}
				<-sent
				synctest.Wait()
				select {
				case c := <-sent:
					if !tc.wantDestroy || c.Command() != cell.CmdDestroy {
						t.Errorf("client sent command %d", c.Command())
					}
				default:
					if tc.wantDestroy {
						t.Error("client did not close the circuit")
					}
				}
			})
		})
	}
}

// TestCreateFastNeedsIdentity checks that the client sends nothing on a link that may lead
// to anybody: CREATE_FAST itself does not prove who the relay is.
func TestCreateFastNeedsIdentity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, sent, _ := fastRelay(t, func(cell.Cell) cell.Cell { return nil })
		l.RelayIdentityEd25519 = nil
		if _, err := CreateFast(time.Second, l, "", nil); err == nil {
			t.Error("no error")
		}
		synctest.Wait()
		select {
		case c := <-sent:
			t.Errorf("client sent command %d", c.Command())
		default:
		}
	})
}
