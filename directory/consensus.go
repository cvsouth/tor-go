package directory

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// dirAuthorityFingerprints is derived from DirAuthorities in init().
var dirAuthorityFingerprints map[string]bool

func init() {
	dirAuthorityFingerprints = make(map[string]bool, len(DirAuthorities))
	for _, auth := range DirAuthorities {
		dirAuthorityFingerprints[auth.V3Ident] = true
	}
}

// ValidateFreshness checks that the consensus is currently valid.
func ValidateFreshness(c *Consensus) error {
	now := time.Now().UTC()
	skew := 5 * time.Minute

	if c.ValidAfter.IsZero() || c.ValidUntil.IsZero() {
		return fmt.Errorf("consensus missing validity timestamps")
	}
	if now.Before(c.ValidAfter.Add(-skew)) {
		return fmt.Errorf("consensus is from the future (valid-after %s, now %s)", c.ValidAfter, now)
	}
	if now.After(c.ValidUntil.Add(skew)) {
		return fmt.Errorf("consensus has expired (valid-until %s, now %s)", c.ValidUntil, now)
	}
	return nil
}

// ReasonablyLiveTime is how far outside its period of validity a consensus is still
// good enough to use. C Tor has the same limit.
const ReasonablyLiveTime = 24 * time.Hour

// ReasonablyLive reports whether the consensus is valid, or at least will be or was
// valid within ReasonablyLiveTime. That lets a client work while its clock is wrong,
// or while the authorities fail to make a new consensus. Relays change slowly enough
// for that, but whoever supplies the consensus can hold back newer ones as long.
func (c *Consensus) ReasonablyLive() bool {
	now := time.Now()
	return !now.Before(c.ValidAfter.Add(-ReasonablyLiveTime)) && !now.After(c.ValidUntil.Add(ReasonablyLiveTime))
}

// signatureItem starts each signature in a consensus, and the first one ends the signed content.
const signatureItem = "\ndirectory-signature "

// signedContent returns the part of a consensus that its signatures cover. Per dir-spec
// that is everything through the space after the first "directory-signature", not the
// newline. Anyone can change what follows, so consensus data must only be read from this
// part. It returns false if the text has no signature.
func signedContent(text string) (string, bool) {
	end := strings.Index(text, signatureItem)
	if end < 0 {
		return "", false
	}
	return text[:end+len(signatureItem)], true
}

// isMicrodescConsensus reports whether the text starts as a version 3 microdescriptor consensus.
func isMicrodescConsensus(text string) bool {
	line, _, _ := strings.Cut(text, "\n")
	parts := strings.Fields(line)
	return len(parts) >= 3 && parts[0] == "network-status-version" && parts[1] == "3" && parts[2] == "microdesc"
}

// ValidateSignatures cryptographically verifies RSA signatures on the consensus.
// It requires at least 5 valid signatures from known directory authorities.
// Returns an error if certs is nil or empty, or if the text is not a microdescriptor consensus.
func ValidateSignatures(text string, certs []KeyCert) error {
	if len(certs) == 0 {
		return fmt.Errorf("no key certificates available for signature verification")
	}
	if !isMicrodescConsensus(text) {
		return fmt.Errorf("not a version 3 microdescriptor consensus")
	}

	// Build lookup: signing-key-digest -> KeyCert
	certByDigest := make(map[string]*KeyCert)
	for i := range certs {
		certByDigest[certs[i].SigningKeyDigest] = &certs[i]
	}

	signed, ok := signedContent(text)
	if !ok {
		return fmt.Errorf("no directory-signature found in consensus")
	}

	// Hash once, not once per signature: the text is untrusted and may list thousands.
	sha1Digest := sha1.Sum([]byte(signed))
	sha256Digest := sha256.Sum256([]byte(signed))

	verified := make(map[string]bool)
	sigs := parseSignatureBlocks(text)
	for _, sig := range sigs {
		if !dirAuthorityFingerprints[sig.identity] {
			continue
		}
		cert, ok := certByDigest[sig.signingKeyDigest]
		if !ok {
			continue
		}
		if cert.IdentityFingerprint != sig.identity {
			continue
		}

		var digest []byte
		switch sig.algorithm {
		case "sha1", "":
			digest = sha1Digest[:]
		case "sha256":
			digest = sha256Digest[:]
		default:
			continue // ignore unrecognized algorithms per spec
		}

		// Tor directory signatures use PKCS#1 v1.5 padding without the ASN.1
		// DigestInfo prefix. Pass crypto.Hash(0) so Go verifies raw padding.
		if rsa.VerifyPKCS1v15(cert.SigningKey, crypto.Hash(0), digest, sig.signature) != nil {
			continue
		}
		verified[sig.identity] = true
	}

	if len(verified) < 5 {
		return fmt.Errorf("consensus has %d valid cryptographic signatures, need at least 5", len(verified))
	}
	return nil
}

// signatureBlock holds a parsed directory-signature block.
type signatureBlock struct {
	algorithm        string
	identity         string
	signingKeyDigest string
	signature        []byte
}

// parseSignatureBlocks extracts all directory-signature blocks from consensus text.
// Malformed blocks are skipped. The text is not verified yet, so it may be hostile.
func parseSignatureBlocks(text string) []signatureBlock {
	var blocks []signatureBlock
	// Splitting first keeps every search inside one block, so the work stays linear.
	for _, block := range strings.Split(text, signatureItem)[1:] {
		if sig, ok := parseSignatureBlock(block); ok {
			blocks = append(blocks, sig)
		}
	}
	return blocks
}

// parseSignatureBlock parses the text between one signatureItem and the next.
func parseSignatureBlock(block string) (signatureBlock, bool) {
	line, object, _ := strings.Cut(block, "\n")
	parts := strings.Fields(line)

	var sig signatureBlock
	switch len(parts) {
	case 2:
		sig.algorithm = "sha1"
		sig.identity = strings.ToUpper(parts[0])
		sig.signingKeyDigest = strings.ToUpper(parts[1])
	case 3:
		sig.algorithm = parts[0]
		sig.identity = strings.ToUpper(parts[1])
		sig.signingKeyDigest = strings.ToUpper(parts[2])
	default:
		return signatureBlock{}, false
	}

	_, object, ok := strings.Cut(object, "-----BEGIN SIGNATURE-----")
	if !ok {
		return signatureBlock{}, false
	}
	b64, _, ok := strings.Cut(object, "-----END SIGNATURE-----")
	if !ok {
		return signatureBlock{}, false
	}
	b64 = strings.NewReplacer("\n", "", "\r", "", " ", "").Replace(b64)

	sigBytes, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return signatureBlock{}, false
	}
	sig.signature = sigBytes
	return sig, true
}

// ParseConsensus parses a microdescriptor consensus document. It does not check the
// signatures (see ValidateSignatures) and ignores everything they do not cover.
func ParseConsensus(text string) (*Consensus, error) {
	c := &Consensus{
		BandwidthWeights: make(map[string]int64),
		Params:           make(map[string]int64),
	}

	// Text with no signature at all is parsed whole; ValidateSignatures never accepts it.
	if signed, ok := signedContent(text); ok {
		text, c.signed = signed, signed
	}
	lines := strings.Split(text, "\n")
	var currentRelay *Relay

	for _, line := range lines {
		line = strings.TrimRight(line, "\r")

		if err := parseConsensusHeader(c, line); err != nil {
			return nil, err
		}

		switch {
		case strings.HasPrefix(line, "r "):
			if currentRelay != nil {
				c.Relays = append(c.Relays, *currentRelay)
			}
			currentRelay = parseRouterOrNil(line)
		case strings.HasPrefix(line, "bandwidth-weights "):
			parseKeyValues(c.BandwidthWeights, line)
		case currentRelay != nil:
			parseRelayLine(currentRelay, line)
		}
	}

	if currentRelay != nil {
		c.Relays = append(c.Relays, *currentRelay)
	}

	return c, nil
}

func parseConsensusHeader(c *Consensus, line string) error {
	switch {
	case strings.HasPrefix(line, "valid-after "):
		t, err := parseConsensusTime("valid-after", line)
		if err != nil {
			return err
		}
		c.ValidAfter = t
	case strings.HasPrefix(line, "fresh-until "):
		t, err := parseConsensusTime("fresh-until", line)
		if err != nil {
			return err
		}
		c.FreshUntil = t
	case strings.HasPrefix(line, "valid-until "):
		t, err := parseConsensusTime("valid-until", line)
		if err != nil {
			return err
		}
		c.ValidUntil = t
	case strings.HasPrefix(line, "shared-rand-current-value "):
		c.SharedRandCurrentValue = parseSharedRand(line)
	case strings.HasPrefix(line, "shared-rand-previous-value "):
		c.SharedRandPreviousValue = parseSharedRand(line)
	case strings.HasPrefix(line, "params "):
		parseKeyValues(c.Params, line)
	}
	return nil
}

func parseRelayLine(relay *Relay, line string) {
	switch {
	case strings.HasPrefix(line, "a "):
		parseIPv6Address(relay, line)
	case strings.HasPrefix(line, "m "):
		parseMicrodescLine(relay, line)
	case strings.HasPrefix(line, "s "):
		parseFlags(relay, line)
	case strings.HasPrefix(line, "w "):
		parseBandwidth(relay, line)
	}
}

func parseConsensusTime(field, line string) (time.Time, error) {
	t, err := time.Parse("2006-01-02 15:04:05", line[len(field)+1:])
	if err != nil {
		return time.Time{}, fmt.Errorf("parse %s: %w", field, err)
	}
	return t, nil
}

func parseSharedRand(line string) []byte {
	parts := strings.Fields(line)
	if len(parts) >= 3 {
		b, err := base64.StdEncoding.DecodeString(parts[2])
		if err == nil {
			return b
		}
	}
	return nil
}

func parseRouterOrNil(line string) *Relay {
	relay, err := parseRouterLine(line)
	if err != nil {
		return nil
	}
	return relay
}

// parseIPv6Address parses an "a" line, which gives a further address and port of the
// relay. There can be any number of them. Per dir-spec, only the first IPv6 address
// counts. Like C Tor, it skips addresses that it cannot parse.
func parseIPv6Address(relay *Relay, line string) {
	parts := strings.Fields(line)
	if len(parts) < 2 || relay.IPv6.IsValid() {
		return
	}
	addrPort, err := netip.ParseAddrPort(parts[1])
	if err != nil {
		return
	}
	// "::" means no address.
	if ip := addrPort.Addr().Unmap(); ip.Is6() && !ip.IsUnspecified() {
		relay.IPv6, relay.IPv6ORPort = ip, addrPort.Port()
	}
}

func parseMicrodescLine(relay *Relay, line string) {
	parts := strings.Fields(line)
	if len(parts) >= 2 {
		relay.MicrodescDigest = strings.TrimPrefix(parts[1], "sha256=")
	}
}

// parseRouterLine parses an "r" line from the consensus.
// Format: r <nickname> <identity-b64> <digest-b64> <date> <time> <ip> <orport> <dirport>
func parseRouterLine(line string) (*Relay, error) {
	parts := strings.Fields(line)
	// Microdesc consensus r line: r <nick> <identity> <date> <time> <ip> <orport> <dirport>
	if len(parts) < 8 {
		return nil, fmt.Errorf("r line too short: %q", line)
	}

	// Identity is base64-encoded SHA-1 (20 bytes), unpadded in consensus
	idBytes, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode identity: %w", err)
	}
	if len(idBytes) != 20 {
		return nil, fmt.Errorf("identity wrong length: %d", len(idBytes))
	}

	orPort, err := strconv.ParseUint(parts[6], 10, 16)
	if err != nil {
		return nil, fmt.Errorf("parse ORPort: %w", err)
	}

	dirPort, err := strconv.ParseUint(parts[7], 10, 16)
	if err != nil {
		return nil, fmt.Errorf("parse DirPort: %w", err)
	}

	relay := &Relay{
		Nickname: parts[1],
		Address:  parts[5],
		ORPort:   uint16(orPort),
		DirPort:  uint16(dirPort),
	}
	copy(relay.Identity[:], idBytes)

	return relay, nil
}

func parseFlags(relay *Relay, line string) {
	flags := strings.Fields(line)[1:] // skip "s"
	for _, f := range flags {
		switch f {
		case "Authority":
			relay.Flags.Authority = true
		case "BadExit":
			relay.Flags.BadExit = true
		case "Exit":
			relay.Flags.Exit = true
		case "Fast":
			relay.Flags.Fast = true
		case "Guard":
			relay.Flags.Guard = true
		case "HSDir":
			relay.Flags.HSDir = true
		case "MiddleOnly":
			relay.Flags.MiddleOnly = true
		case "NoEdConsensus":
			relay.Flags.NoEdConsensus = true
		case "Running":
			relay.Flags.Running = true
		case "Stable":
			relay.Flags.Stable = true
		case "V2Dir":
			relay.Flags.V2Dir = true
		case "Valid":
			relay.Flags.Valid = true
		}
	}
}

func parseBandwidth(relay *Relay, line string) {
	// Format: w Bandwidth=1234
	for _, field := range strings.Fields(line)[1:] {
		if strings.HasPrefix(field, "Bandwidth=") {
			bw, err := strconv.ParseInt(field[len("Bandwidth="):], 10, 64)
			if err == nil {
				relay.Bandwidth = bw
			}
		}
	}
}

// parseKeyValues adds the values on a "bandwidth-weights" or "params" line to m.
func parseKeyValues(m map[string]int64, line string) {
	// Format: bandwidth-weights Wbd=0 Wbe=0 Wbg=4131 Wbm=10000 ...
	for _, field := range strings.Fields(line)[1:] {
		parts := strings.SplitN(field, "=", 2)
		if len(parts) == 2 {
			val, err := strconv.ParseInt(parts[1], 10, 64)
			if err == nil {
				m[parts[0]] = val
			}
		}
	}
}
