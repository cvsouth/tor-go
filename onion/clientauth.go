package onion

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// An onion service with client authorization, which the specification calls restricted
// discovery, only lets in clients whose public keys it has. A secret, the descriptor
// cookie, is then in the keys of the second layer of its descriptor. The first layer has
// a line for each of these clients, with the cookie encrypted for it. The descriptors of
// other services have such lines too, but they are random.

const (
	clientIDLen  = 8
	cookieKeyLen = 32 // AES-256
	cookieLen    = 16
)

var (
	// ErrNeedsClientKey is the error for a service with client authorization if there is
	// no key for it.
	ErrNeedsClientKey = errors.New("the onion service only lets in clients that have a key for it, and this client has none")
	// ErrWrongClientKey is the error if there is one, but the service does not know it.
	ErrWrongClientKey = errors.New("the onion service does not accept the key that this client has for it")
)

// authClient is what the first layer has for one client.
type authClient struct {
	id, iv, encryptedCookie []byte
}

// decryptSecondLayer decrypts the second layer of a descriptor, which is in the first. It
// calls clientKey for the client's key only if the service needs one. C Tor also uses a
// key that it does not need. A service that anybody can visit could then keep out a
// client whose public key it knows, and so recognise it.
func decryptSecondLayer(outer *DescriptorOuter, firstLayer string, blindedKey, subcred [32]byte, clientKey func() *ecdh.PrivateKey) ([]byte, error) {
	encrypted, err := parseFirstLayerPlaintext(firstLayer)
	if err != nil {
		return nil, fmt.Errorf("parse first layer: %w", err)
	}
	decrypt := func(cookie []byte) ([]byte, error) {
		return DecryptDescriptorLayer(encrypted, slices.Concat(blindedKey[:], cookie), subcred[:], outer.RevisionCounter, "hsdir-encrypted-data")
	}
	text, err := decrypt(nil)
	if errors.Is(err, errDescriptorMAC) {
		// The service has signed this layer, so the cookie must be missing.
		//
		// After other errors than the two below, the client asks more HSDirs, which the
		// service may see. So no other error must depend on whether there is a key: as in C
		// Tor, the lines for clients are parsed before, and descriptorCookie has no errors.
		var ephemeral *ecdh.PublicKey
		var clients []authClient
		if ephemeral, clients, err = parseAuthClients(firstLayer); err != nil {
			return nil, fmt.Errorf("parse first layer: %w", err)
		}
		key := clientKey()
		if key == nil {
			return nil, ErrNeedsClientKey
		}
		if text, err = decrypt(descriptorCookie(ephemeral, clients, key, subcred)); errors.Is(err, errDescriptorMAC) {
			return nil, ErrWrongClientKey
		}
	}
	if err != nil {
		return nil, fmt.Errorf("decrypt second layer: %w", err)
	}
	return text, nil
}

// descriptorCookie returns the descriptor cookie from what parseAuthClients returned, or
// nil if there is none for the client with this key.
func descriptorCookie(ephemeral *ecdh.PublicKey, clients []authClient, key *ecdh.PrivateKey, subcred [32]byte) []byte {
	id, cookieKey, err := cookieKeys(key, ephemeral, subcred)
	if err != nil {
		return nil // This ephemeral key gives every client the same secret, so it is for none
	}
	for _, c := range clients {
		if subtle.ConstantTimeCompare(c.id, id) != 1 {
			continue
		}
		block, err := aes.NewCipher(cookieKey)
		if err != nil {
			return nil
		}
		cookie := make([]byte, cookieLen)
		cipher.NewCTR(block, c.iv).XORKeyStream(cookie, c.encryptedCookie)
		return cookie
	}
	return nil
}

// cookieKeys derives what identifies a client in a descriptor, and the key that the
// descriptor cookie is encrypted with for it:
//
//	SECRET_SEED = x25519(client's private key, service's ephemeral public key)
//	KEYS = SHAKE256(subcredential | SECRET_SEED), 40 bytes: CLIENT-ID | COOKIE-KEY
func cookieKeys(key *ecdh.PrivateKey, ephemeral *ecdh.PublicKey, subcred [32]byte) (id, cookieKey []byte, err error) {
	seed, err := key.ECDH(ephemeral)
	if err != nil {
		return nil, nil, fmt.Errorf("desc-auth-ephemeral-key: %w", err)
	}
	keys := sha3.SumSHAKE256(slices.Concat(subcred[:], seed), clientIDLen+cookieKeyLen)
	return keys[:clientIDLen], keys[clientIDLen:], nil
}

// parseAuthClients returns the service's ephemeral key and the lines for clients in the
// first layer. Like C Tor, it rejects the descriptor if one of them is malformed.
func parseAuthClients(firstLayer string) (*ecdh.PublicKey, []authClient, error) {
	var ephemeral *ecdh.PublicKey
	var clients []authClient
	for line := range strings.Lines(firstLayer) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var err error
		switch fields[0] {
		case "desc-auth-type":
			if len(fields) < 2 || fields[1] != "x25519" {
				err = errors.New("unknown type")
			}
		case "desc-auth-ephemeral-key":
			if ephemeral != nil {
				return nil, nil, errors.New("more than one desc-auth-ephemeral-key")
			}
			ephemeral, err = parseEphemeralKey(fields[1:])
		case "auth-client":
			var c authClient
			c, err = parseAuthClient(fields[1:])
			clients = append(clients, c)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("malformed %s: %w", fields[0], err)
		}
	}
	if ephemeral == nil {
		return nil, nil, errors.New("no desc-auth-ephemeral-key")
	}
	return ephemeral, clients, nil
}

func parseEphemeralKey(args []string) (*ecdh.PublicKey, error) {
	if len(args) < 1 {
		return nil, errors.New("no key")
	}
	key, err := decodeSized(args[0], 32)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPublicKey(key)
}

func parseAuthClient(args []string) (c authClient, err error) {
	if len(args) < 3 {
		return c, fmt.Errorf("%d fields, expected 3", len(args))
	}
	for i, field := range []struct {
		value *[]byte
		size  int
	}{{&c.id, clientIDLen}, {&c.iv, aes.BlockSize}, {&c.encryptedCookie, cookieLen}} {
		if *field.value, err = decodeSized(args[i], field.size); err != nil {
			return c, err
		}
	}
	return c, nil
}

// decodeSized decodes base64, with or without padding, that must have the given size.
func decodeSized(text string, size int) ([]byte, error) {
	data, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(text, "="))
	if err != nil {
		return nil, err
	}
	if len(data) != size {
		return nil, fmt.Errorf("%d bytes, expected %d", len(data), size)
	}
	return data, nil
}
