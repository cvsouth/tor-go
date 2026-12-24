package circuit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"errors"
	"io"
	"log/slog"
	"slices"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/link"
	"github.com/cvsouth/tor-go/ntor"
)

// CreateFast is CreateWithin for a relay whose onion key is not known. That is how to get
// the first documents from a directory authority, or the descriptor of a bridge. Like C
// Tor, use it for nothing else, and do not extend the circuit.
//
// The handshake, CREATE_FAST, proves nothing about the relay and protects nothing: only
// the link does. So make sure of the relay's identity when you open that, as with
// link.HandshakeWithRelay or link.Links. addr is what LastRelay returns, the address and
// OR port of the relay.
func CreateFast(timeout time.Duration, l *link.Link, addr string, logger *slog.Logger) (*Circuit, error) {
	if len(l.RelayIdentityEd25519) == 0 {
		return nil, errors.New("the relay has not proved any identity")
	}
	request := cell.NewFixedCell(0, cell.CmdCreateFast)
	x := request.Payload()[:sha1.Size]
	_, _ = rand.Read(x) // never fails (see crypto/rand)
	return create(l, addr, request, func(linkRecv *link.CircuitReceiver) (*ntor.KeyMaterial, error) {
		reply, err := receiveCreated(linkRecv, timeout, cell.CmdCreatedFast, "CREATED_FAST")
		if err != nil {
			return nil, err
		}
		return fastKeys(x, reply)
	}, logger)
}

// fastKeys derives the keys from the client's random bytes and the payload of a
// CREATED_FAST cell, which has those of the relay, and a hash of both.
func fastKeys(x, reply []byte) (*ntor.KeyMaterial, error) {
	y, hash := reply[:sha1.Size], reply[sha1.Size:2*sha1.Size]
	keys := bytes.NewReader(kdfTor(slices.Concat(x, y)))
	km := &ntor.KeyMaterial{}
	var want [sha1.Size]byte
	for _, part := range [][]byte{want[:], km.Df[:], km.Db[:], km.Kf[:], km.Kb[:]} {
		if _, err := io.ReadFull(keys, part); err != nil {
			return nil, err
		}
	}
	if subtle.ConstantTimeCompare(want[:], hash) != 1 {
		return nil, errors.New("CREATED_FAST has a wrong hash")
	}
	return km, nil
}

// kdfTor returns the first 100 bytes of what KDF-TOR in tor-spec makes from the secret. A
// circuit needs 92.
func kdfTor(secret []byte) []byte {
	var out []byte
	for i := range byte(5) {
		block := sha1.Sum(append(slices.Clone(secret), i))
		out = append(out, block[:]...)
	}
	return out
}
