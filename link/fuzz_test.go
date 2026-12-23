package link

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"log/slog"
	"slices"
	"testing"
	"time"
)

func FuzzParseTorCert(f *testing.F) {
	// Seed: valid cert built the same way as unit tests
	_, privKey, _ := ed25519.GenerateKey(rand.Reader)
	var certifiedKey [32]byte
	copy(certifiedKey[:], "test-certified-key-32-bytes!!!!!")

	buf := make([]byte, 0, 140)
	buf = append(buf, 0x01) // version
	buf = append(buf, 0x04) // cert type
	expHours := uint32(time.Now().Add(365*24*time.Hour).Unix() / 3600)
	var expBuf [4]byte
	binary.BigEndian.PutUint32(expBuf[:], expHours)
	buf = append(buf, expBuf[:]...)
	buf = append(buf, 0x01) // key type
	buf = append(buf, certifiedKey[:]...)
	buf = append(buf, 0x01) // n_extensions = 1
	var extLenBuf [2]byte
	binary.BigEndian.PutUint16(extLenBuf[:], 32)
	buf = append(buf, extLenBuf[:]...)
	buf = append(buf, 0x04) // ExtType
	buf = append(buf, 0x00) // ExtFlags
	signingPubKey := privKey.Public().(ed25519.PublicKey)
	buf = append(buf, signingPubKey...)
	sig := ed25519.Sign(privKey, buf)
	buf = append(buf, sig...)
	f.Add(buf)

	// Seed: minimal cert (no extensions)
	minBuf := make([]byte, 0, 104)
	minBuf = append(minBuf, 0x01)
	minBuf = append(minBuf, 0x05)
	minBuf = append(minBuf, expBuf[:]...)
	minBuf = append(minBuf, 0x03)
	minBuf = append(minBuf, certifiedKey[:]...)
	minBuf = append(minBuf, 0x00) // n_extensions = 0
	sig2 := ed25519.Sign(privKey, minBuf)
	minBuf = append(minBuf, sig2...)
	f.Add(minBuf)

	// Seed: too short
	f.Add([]byte{0x01, 0x02, 0x03})

	// Seed: empty
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		// Must not panic on any input.
		_, _ = parseTorCert(data)
	})
}

// FuzzValidateCerts signs certificates that have fuzzed extensions.
func FuzzValidateCerts(f *testing.F) {
	// The keys are constant because the seeds contain them, and the fuzzer runs the
	// seeds in other processes than the one that made them.
	identityPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	signingPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	identityPub, signingPub := identityPriv.Public().(ed25519.PublicKey), signingPriv.Public().(ed25519.PublicKey)
	tlsHash := bytes.Repeat([]byte{3}, 32)
	cert := func(certType, keyType byte, key []byte, count byte, extensions []byte, signer ed25519.PrivateKey) certEntry {
		b := binary.BigEndian.AppendUint32([]byte{1, certType}, 0xffffffff)
		b = slices.Concat(b, []byte{keyType}, key, []byte{count}, extensions)
		return certEntry{certType, append(b, ed25519.Sign(signer, b)...)}
	}
	signedWith := func(key ed25519.PublicKey) []byte { return append([]byte{0, 32, 4, 0}, key...) }

	// Seed: valid certificates
	f.Add(byte(1), signedWith(identityPub), byte(0), []byte{})

	// Seed: extensions that are not known, the last one critical
	f.Add(byte(2), append(signedWith(identityPub), 0, 0, 9, 0), byte(1), []byte{0, 1, 9, 1, 7})

	// Seed: two different signing keys
	f.Add(byte(2), append(signedWith(identityPub), signedWith(signingPub)...), byte(0), []byte{})

	// Seed: more extensions announced than there are
	f.Add(byte(255), signedWith(identityPub), byte(255), []byte{0, 0})

	f.Fuzz(func(t *testing.T, count4 byte, extensions4 []byte, count5 byte, extensions5 []byte) {
		if len(extensions4) > 4096 || len(extensions5) > 4096 {
			return // a certificate's length must fit in 2 bytes
		}
		payload := buildCertsPayload([]certEntry{
			cert(4, 1, signingPub, count4, extensions4, identityPriv),
			cert(5, 3, tlsHash, count5, extensions5, signingPriv),
		})
		identity, err := validateCerts(payload, tlsHash, slog.New(slog.DiscardHandler))
		if err != nil {
			if count4 == 1 && count5 == 0 && bytes.Equal(extensions4, signedWith(identityPub)) && len(extensions5) == 0 {
				t.Fatalf("valid certificates: %v", err)
			}
			return
		}
		if !bytes.Equal(identity, identityPub) {
			t.Fatalf("identity %x did not sign anything", identity)
		}
	})
}
