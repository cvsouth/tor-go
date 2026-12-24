package descriptor

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/cvsouth/tor-go/internal/torcert"
)

// Types of the certificates in a descriptor (cert-spec).
const (
	certTypeIdentitySigning = 0x04
	certTypeFamilyIdentity  = 0x0C
)

// BridgeInfo is what the descriptor of a bridge has.
type BridgeInfo struct {
	RelayInfo
	Family    string   // Relays that it claims as family, separated by spaces
	FamilyIDs []string // Families that it has proved to belong to
}

// ParseBridge is ParseDescriptor for a bridge. The directory authorities check the
// descriptors of other relays and publish what clients need of them. For that of a bridge
// this has to do it, so it also verifies the Ed25519 identity with its signature.
func ParseBridge(text string) (*BridgeInfo, error) {
	info, err := ParseDescriptor(text)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(info.Address); err != nil || !ip.Is4() {
		return nil, errors.New("router line: no IPv4 address")
	}
	signed, _, err := extractSignedContent(text)
	if err != nil {
		return nil, err
	}
	b := &BridgeInfo{RelayInfo: *info}
	if b.Ed25519ID, err = verifyEd25519(signed); err != nil {
		return nil, err
	}
	for rest := signed; rest != ""; {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		if err := b.parseItem(line, rest); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// verifyEd25519 checks the Ed25519 signature and returns the identity key that has
// certified the signing key.
func verifyEd25519(signed string) (identity [32]byte, err error) {
	_, rest, _ := strings.Cut(signed, "\n") // After the router line comes the certificate
	rest, ok := strings.CutPrefix(rest, "identity-ed25519\n")
	if !ok {
		return identity, errors.New("identity-ed25519: missing after the router line")
	}
	cert, err := parseCert(rest, "ED25519 CERT", certTypeIdentitySigning)
	if err != nil {
		return identity, fmt.Errorf("identity-ed25519: %w", err)
	}

	const item = "\nrouter-sig-ed25519 "
	body, sigB64, _ := strings.Cut(signed, item)
	sigB64, ok = strings.CutSuffix(sigB64, "\nrouter-signature\n")
	if !ok {
		return identity, errors.New("router-sig-ed25519: missing before router-signature")
	}
	sig, err := base64.RawStdEncoding.DecodeString(sigB64)
	if err != nil {
		return identity, fmt.Errorf("router-sig-ed25519: %w", err)
	}
	digest := sha256.Sum256([]byte("Tor router descriptor signature v1" + body + item))
	if !ed25519.Verify(cert.CertifiedKey[:], digest[:], sig) {
		return identity, errors.New("router-sig-ed25519: wrong signature")
	}
	return cert.SigningKey, nil
}

// parseItem reads a line that ParseDescriptor does not. What it can refer to is in the
// lines after it.
func (b *BridgeInfo) parseItem(line, after string) error {
	keyword, args, _ := strings.Cut(line, " ")
	switch keyword {
	case "master-key-ed25519":
		if args != base64.RawStdEncoding.EncodeToString(b.Ed25519ID[:]) {
			return errors.New("master-key-ed25519: not the key in identity-ed25519")
		}
	case "or-address":
		if addr, err := netip.ParseAddrPort(args); err == nil && addr.Addr().Is6() && !b.IPv6.IsValid() {
			b.IPv6 = addr
		}
	case "family":
		b.Family = args
	case "family-cert":
		cert, err := parseCert(after, "FAMILY CERT", certTypeFamilyIdentity)
		if err != nil {
			return fmt.Errorf("family-cert: %w", err)
		}
		if cert.CertifiedKey != b.Ed25519ID {
			return errors.New("family-cert: is for another relay")
		}
		b.FamilyIDs = append(b.FamilyIDs, "ed25519:"+base64.RawStdEncoding.EncodeToString(cert.SigningKey[:]))
	}
	return nil
}

// parseCert reads and verifies the certificate that text begins with. It is of the given
// type and has the key that signed it.
func parseCert(text, label string, certType uint8) (*torcert.Cert, error) {
	if !strings.HasPrefix(text, "-----BEGIN "+label+"-----\n") {
		return nil, errors.New("no certificate")
	}
	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != label {
		return nil, errors.New("malformed certificate")
	}
	cert, err := torcert.Parse(block.Bytes)
	if err != nil {
		return nil, err
	}
	if cert.CertType != certType {
		return nil, fmt.Errorf("certificate of type %d instead of %d", cert.CertType, certType)
	}
	return cert, cert.Verify(nil)
}
