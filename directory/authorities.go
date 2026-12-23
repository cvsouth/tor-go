package directory

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cvsouth/tor-go/descriptor"
)

// DirAuthority represents a Tor directory authority with its identity and network info.
type DirAuthority struct {
	Nickname    string
	Address     string
	ORPort      uint16
	DirPort     uint16
	V3Ident     string   // SHA-1 of the RSA key that certifies consensus signing keys, uppercase hex
	Fingerprint [20]byte // SHA-1 of the relay's RSA identity key; a different key from V3Ident's
	Ed25519ID   [32]byte // Relay's Ed25519 identity key; zero until FetchAuthorityDescriptor sets it
}

// DirAuthorities lists the 9 Tor directory authorities (from C Tor auth_dirs.inc, 2026-11-17,
// commit 1472b4cc). Serge is intentionally excluded: it is a bridge authority (no v3ident),
// not a directory authority.
var DirAuthorities = []DirAuthority{
	newDirAuthority("moria1", "128.31.0.39", 9201, 9231, "F533C81CEF0BC0267857C99B2F471ADF249FA232", "1A25C6358DB91342AA51720A5038B72742732498"),
	newDirAuthority("tor26", "217.196.147.77", 443, 80, "2F3DF9CA0E5D36F2685A2DA67184EB8DCB8CBA8C", "FAA4BCA4A6AC0FB4CA2F8AD5A11D9E122BA894F6"),
	newDirAuthority("dizum", "45.66.35.11", 443, 80, "E8A9C45EDE6D711294FADF8E7951F4DE6CA56B58", "7EA6EAD6FD83083C538F44038BBFA077587DD755"),
	newDirAuthority("gabelmoo", "131.188.40.189", 443, 80, "ED03BB616EB2F60BEC80151114BB25CEF515B226", "F2044413DAC2E02E3D6BCF4735A19BCA1DE97281"),
	newDirAuthority("dannenberg", "193.23.244.244", 443, 80, "0232AF901C31A04EE9848595AF9BB7620D4C5B2E", "7BE683E65D48141321C5ED92F075C55364AC7123"),
	newDirAuthority("maatuska", "91.223.231.13", 80, 443, "49015F787433103580E3B66A1707A00E60F2D15B", "BD6A829255CB08E66FBE7D3748363586E46B3810"),
	newDirAuthority("longclaw", "199.58.81.140", 443, 80, "23D15D965BC35114467363C165C4F724B64B4F66", "74A910646BCEEFBCD2E874FC1DC997430F968145"),
	newDirAuthority("faravahar", "216.218.219.41", 443, 80, "70849B868D606BAECFB6128C5E3D782029AA394F", "E3E42D35F801C9D5AB23584E0025D56FE2B33396"),
	newDirAuthority("sekhmet", "204.13.164.118", 443, 80, "E30CF7B3DFA63FBDC5FC9E46EC75C543AB6D7403", "27326CD9AF0C39259CFB383CAFC50F5CEB0D8906"),
}

func newDirAuthority(nickname, address string, orPort, dirPort uint16, v3ident, fingerprint string) DirAuthority {
	var fp [20]byte
	b, err := hex.DecodeString(fingerprint)
	if err != nil || len(b) != len(fp) {
		panic("invalid fingerprint for " + nickname + ": " + fingerprint)
	}
	copy(fp[:], b)
	return DirAuthority{
		Nickname:    nickname,
		Address:     address,
		ORPort:      orPort,
		DirPort:     dirPort,
		V3Ident:     v3ident,
		Fingerprint: fp,
	}
}

// DirAddr returns "address:dirport" for the given authority.
func (a *DirAuthority) DirAddr() string {
	return fmt.Sprintf("%s:%d", a.Address, a.DirPort)
}

// maxDescriptorBytes is the upper bound on authority descriptor size (256 KB).
const maxDescriptorBytes = 256 * 1024

// FetchAuthorityDescriptor fetches the server descriptor for a directory
// authority via plaintext HTTP and returns the parsed RelayInfo (including
// NodeID and ntor-onion-key). If auth.Ed25519ID is unset, it is filled in from
// the descriptor so that BootstrapCircuit can pin the link to it.
//
// Trust model: anyone on the path can replace a plaintext HTTP response, so the
// descriptor is accepted only if it is signed by the RSA identity key whose
// SHA-1 is auth.Fingerprint. The onion key and Ed25519 identity are read from
// the signed part, so they are the authority's own. The ntor handshake in
// BootstrapCircuit completes only with the holder of that onion key's private
// half, which authenticates everything then fetched over the circuit.
func FetchAuthorityDescriptor(auth *DirAuthority) (*descriptor.RelayInfo, error) {
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DisableCompression: true,
		},
		// Directory authorities never redirect; reject redirects to prevent
		// SSRF via a MITM on the plaintext HTTP connection.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	url := fmt.Sprintf("http://%s:%d/tor/server/authority", auth.Address, auth.DirPort)
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch descriptor from %s: %w", auth.Nickname, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch descriptor from %s: HTTP %d", auth.Nickname, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDescriptorBytes))
	if err != nil {
		return nil, fmt.Errorf("read descriptor from %s: %w", auth.Nickname, err)
	}

	info, ed25519ID, err := parseAuthorityDescriptor(string(body), auth.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("parse descriptor from %s: %w", auth.Nickname, err)
	}

	var zeroEd [32]byte
	if auth.Ed25519ID == zeroEd {
		auth.Ed25519ID = ed25519ID
	}
	return info, nil
}

// parseAuthorityDescriptor parses and verifies a server descriptor and requires
// it to be signed by the relay identity key with the given fingerprint. It also
// returns the relay's Ed25519 identity key, or zero if the descriptor has none.
func parseAuthorityDescriptor(body string, fingerprint [20]byte) (*descriptor.RelayInfo, [32]byte, error) {
	var ed25519ID [32]byte
	text, err := dropUnsignedText(body)
	if err != nil {
		return nil, ed25519ID, err
	}
	info, err := descriptor.ParseDescriptor(text)
	if err != nil {
		return nil, ed25519ID, err
	}
	if info.NodeID != fingerprint {
		return nil, ed25519ID, fmt.Errorf("relay identity is %X, expected %X", info.NodeID, fingerprint)
	}

	signed, _, _ := strings.Cut(text, "\nrouter-signature\n")
	for _, line := range strings.Split(signed, "\n") {
		b64, ok := strings.CutPrefix(line, "master-key-ed25519 ")
		if !ok {
			continue
		}
		key, err := base64.RawStdEncoding.DecodeString(b64)
		if err != nil || len(key) != len(ed25519ID) {
			return nil, ed25519ID, fmt.Errorf("malformed master-key-ed25519: %q", b64)
		}
		copy(ed25519ID[:], key)
		break
	}
	return info, ed25519ID, nil
}

// dropUnsignedText cuts a descriptor off after its router-signature. The
// signature covers only the text before it, so a genuine descriptor with an
// extra ntor-onion-key line added at either end would still verify. Carriage
// returns, which Tor never sends, are refused because they could make this
// function and ParseDescriptor disagree about where the signature is.
func dropUnsignedText(body string) (string, error) {
	if !strings.HasPrefix(body, "router ") {
		return "", errors.New("descriptor does not start with a router line")
	}
	if strings.Contains(body, "\r") {
		return "", errors.New("descriptor contains a carriage return")
	}
	const sigEnd = "\n-----END SIGNATURE-----\n"
	if start := strings.Index(body, "\nrouter-signature\n"); start >= 0 {
		if n := strings.Index(body[start:], sigEnd); n >= 0 {
			return body[:start+n+len(sigEnd)], nil
		}
	}
	// Either the signature ends the body or ParseDescriptor will find it incomplete.
	return body, nil
}
