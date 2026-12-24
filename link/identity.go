package link

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// Types of the certificates for the RSA identity in a CERTS cell.
const (
	certTypeRSAIdentity     = 2 // X.509, signed with the key that it has
	certTypeRSAVouchesForEd = 7 // has the Ed25519 identity, signed with the RSA identity key
)

// Certificates for the RSA identity count this long before and after the time that they
// are for, as in C Tor. That helps if this computer's clock is wrong.
const (
	certNotYetValid = 30 * 24 * time.Hour
	certExpired     = 2 * 24 * time.Hour
)

// identities is what a relay has proved in the handshake.
type identities struct {
	ed25519 []byte
	rsa     [20]byte // SHA-1 of the key; zero if it has not proved that
	noRSA   error    // why it has not
}

// provedIdentities returns the identities that the CERTS cell with the given payload
// proves. Every relay has to prove its Ed25519 identity.
func provedIdentities(payload, peerCertHash []byte, logger *slog.Logger) (identities, error) {
	ed25519ID, err := validateCerts(payload, peerCertHash, logger)
	if err != nil {
		return identities{}, err
	}
	proved := identities{ed25519: ed25519ID}
	proved.rsa, proved.noRSA = rsaIdentity(payload, ed25519ID, time.Now())
	return proved, nil
}

// rsaIdentity returns the RSA identity of the relay with the given Ed25519 identity. The
// payload is that of a CERTS cell which validateCerts has accepted: this proves that the
// link leads to the Ed25519 identity, and the certificates here that it belongs to the RSA
// one. The errors do not have the identity, as that of a bridge is a secret.
func rsaIdentity(payload, ed25519ID []byte, now time.Time) (id [20]byte, err error) {
	cert, err := x509.ParseCertificate(certBody(payload, certTypeRSAIdentity))
	if err != nil {
		return id, errors.New("no readable certificate with an RSA identity")
	}
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || key.N.BitLen() != 1024 {
		return id, errors.New("the RSA identity is not a key with 1024 bits")
	}
	if cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return id, errors.New("the certificate with the RSA identity has a wrong signature")
	}
	if now.Add(certNotYetValid).Before(cert.NotBefore) || now.Add(-certExpired).After(cert.NotAfter) {
		return id, errors.New("the certificate with the RSA identity is not valid now")
	}
	if err := checkCrossCert(certBody(payload, certTypeRSAVouchesForEd), key, ed25519ID, now); err != nil {
		return id, fmt.Errorf("certificate from the RSA for the Ed25519 identity: %w", err)
	}
	return sha1.Sum(x509.MarshalPKCS1PublicKey(key)), nil
}

// checkCrossCert checks a certificate in which the RSA key vouches for an Ed25519
// identity. It has that identity, the hour when it expires (4 bytes), and the length of
// the signature (1 byte) with the signature.
func checkCrossCert(cert []byte, key *rsa.PublicKey, ed25519ID []byte, now time.Time) error {
	const signedLen = 32 + 4
	if len(cert) <= signedLen || len(cert) != signedLen+1+int(cert[signedLen]) {
		return errors.New("missing, or of a wrong length")
	}
	signed, signature := cert[:signedLen], cert[signedLen+1:]
	if !bytes.Equal(signed[:32], ed25519ID) {
		return errors.New("it is for another Ed25519 identity")
	}
	if expires := time.Unix(int64(binary.BigEndian.Uint32(signed[32:]))*3600, 0); expires.Before(now) {
		return errors.New("it has expired")
	}
	digest := sha256.Sum256(append([]byte("Tor TLS RSA/Ed25519 cross-certificate"), signed...))
	if rsa.VerifyPKCS1v15(key, crypto.Hash(0), digest[:], signature) != nil { // Tor leaves out the name of the hash
		return errors.New("it has a wrong signature")
	}
	return nil
}

// certBody returns the certificate of the given type in the payload of a CERTS cell, or
// nil if there is none. parseCertsCell must have accepted the payload.
func certBody(payload []byte, certType byte) []byte {
	pos := 1
	for range payload[0] {
		end := pos + 3 + int(binary.BigEndian.Uint16(payload[pos+1:]))
		if payload[pos] == certType {
			return payload[pos+3 : end]
		}
		pos = end
	}
	return nil
}

// identified reports whether it is known who the relay is, or whether that does not matter.
func (r Relay) identified() bool {
	return r.Ed25519ID != [32]byte{} || r.Identity != [20]byte{} || r.AnyIdentity
}

// check returns an error if the identities are not those of the relay. The RSA identity
// only decides if the Ed25519 one is not known: its keys are weaker.
func (r Relay) check(proved identities) error {
	switch {
	case r.Ed25519ID != [32]byte{}:
		return checkPinning(proved.ed25519, r.Ed25519ID[:])
	case !r.identified():
		return errors.New("it is not known who the relay is")
	case proved.noRSA != nil:
		return fmt.Errorf("the relay does not prove its RSA identity: %w", proved.noRSA)
	case r.Identity == [20]byte{}:
		return nil // AnyIdentity
	case subtle.ConstantTimeCompare(proved.rsa[:], r.Identity[:]) != 1:
		return errors.New("the relay has another RSA identity than expected")
	}
	return nil
}
