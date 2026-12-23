package onion

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// maxIntroPoints is the most introduction points a descriptor may have
// (rend-spec NUM_INTRO_POINT).
const maxIntroPoints = 20

// introPointPrefix starts the first line of each introduction point.
const introPointPrefix = "introduction-point "

// IntroPoint represents a parsed introduction point from a v3 HS descriptor.
type IntroPoint struct {
	// LinkSpecifiers is the raw link specifiers block. See ParseLinkSpecifiers.
	LinkSpecifiers []byte
	// OnionKey is the ntor onion key of the introduction point relay (curve25519).
	OnionKey [32]byte
	// AuthKeyCert is the raw auth-key certificate.
	AuthKeyCert []byte
	// AuthKey is the 32-byte Ed25519 auth key extracted from the certificate.
	AuthKey [32]byte
	// EncKey is the curve25519 encryption key for the hs-ntor handshake (KP_hss_ntor).
	EncKey [32]byte
	// EncKeyCert is the raw enc-key-cert certificate.
	EncKeyCert []byte
}

// ParsedLinkSpecs holds the extracted fields from link specifiers.
type ParsedLinkSpecs struct {
	Address    string // IPv4 address, or IPv6 if there is no IPv4
	ORPort     uint16
	Identity   [20]byte // RSA identity (SHA-1 fingerprint)
	Ed25519ID  [32]byte
	HasEd25519 bool
}

// ParseLinkSpecifiers parses the NSPEC-prefixed link specifier block
// (as stored in IntroPoint.LinkSpecifiers) into structured fields.
//
// EXTEND2 is built from these fields, as in C Tor. rend-spec would have clients copy
// the block, but then a service could make its visitors send what no other client does.
// As in C Tor too, the first IPv4 address counts, but the last of each identity.
func ParseLinkSpecifiers(data []byte) (*ParsedLinkSpecs, error) {
	if len(data) < 1 {
		return nil, fmt.Errorf("link specifiers too short")
	}
	nspec := int(data[0])
	result := &ParsedLinkSpecs{}
	hasIPv4 := false
	off := 1
	for i := 0; i < nspec; i++ {
		if off+2 > len(data) {
			return nil, fmt.Errorf("truncated link specifier %d", i)
		}
		lstype := data[off]
		lslen := int(data[off+1])
		off += 2
		if off+lslen > len(data) {
			return nil, fmt.Errorf("link specifier %d data truncated", i)
		}
		lsdata := data[off : off+lslen]
		off += lslen

		switch lstype {
		case 0x00: // IPv4: 4 bytes IP + 2 bytes port
			if lslen != 6 || hasIPv4 {
				continue
			}
			result.Address = net.IP(lsdata[:4]).String()
			result.ORPort = binary.BigEndian.Uint16(lsdata[4:6])
			hasIPv4 = true
		case 0x01: // IPv6: 16 bytes IP + 2 bytes port
			if lslen != 18 || hasIPv4 {
				continue
			}
			result.Address = net.IP(lsdata[:16]).String()
			result.ORPort = binary.BigEndian.Uint16(lsdata[16:18])
		case 0x02: // RSA identity: 20 bytes
			if lslen != 20 {
				continue
			}
			copy(result.Identity[:], lsdata)
		case 0x03: // Ed25519 identity: 32 bytes
			if lslen != 32 {
				continue
			}
			copy(result.Ed25519ID[:], lsdata)
			result.HasEd25519 = true
		}
	}
	if result.Address == "" {
		return nil, fmt.Errorf("no IPv4 or IPv6 link specifier found")
	}
	return result, nil
}

// DecryptAndParseDescriptor decrypts both layers of a v3 HS descriptor and
// returns the list of introduction points.
func DecryptAndParseDescriptor(outer *DescriptorOuter, blindedKey [32]byte, subcredential [32]byte) ([]IntroPoint, error) {
	// First layer: decrypt superencrypted blob.
	firstPlaintext, err := DecryptDescriptorLayer(
		outer.Superencrypted,
		blindedKey[:],
		subcredential[:],
		outer.RevisionCounter,
		"hsdir-superencrypted-data",
	)
	if err != nil {
		return nil, fmt.Errorf("decrypt first layer: %w", err)
	}

	// Parse first layer to extract the "encrypted" blob.
	encryptedBlob, err := parseFirstLayerPlaintext(string(firstPlaintext))
	if err != nil {
		return nil, fmt.Errorf("parse first layer: %w", err)
	}

	// Second layer: decrypt encrypted blob (no descriptor_cookie for public services).
	secondPlaintext, err := DecryptDescriptorLayer(
		encryptedBlob,
		blindedKey[:],
		subcredential[:],
		outer.RevisionCounter,
		"hsdir-encrypted-data",
	)
	if errors.Is(err, errDescriptorMAC) {
		// The service has signed this layer, so the client most likely lacks the key that
		// the service gave to those it lets in. Descriptors hide whether there is one.
		return nil, fmt.Errorf("the onion service may need client authorization, which is not supported: decrypt second layer: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("decrypt second layer: %w", err)
	}

	// Parse introduction points from the second layer plaintext.
	return parseIntroPoints(string(secondPlaintext))
}

// parseFirstLayerPlaintext extracts the encrypted blob from the first layer.
func parseFirstLayerPlaintext(text string) ([]byte, error) {
	var inEncrypted bool
	var encLines []string

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r \x00")
		if line == "-----BEGIN MESSAGE-----" {
			inEncrypted = true
			continue
		}
		if strings.Contains(line, "-----END MESSAGE-----") {
			// Handle case where END marker is on the same line as last base64 data
			before := strings.TrimSpace(strings.Split(line, "-----END MESSAGE-----")[0])
			if before != "" && inEncrypted {
				encLines = append(encLines, before)
			}
			inEncrypted = false
			continue
		}
		if inEncrypted {
			encLines = append(encLines, strings.TrimSpace(line))
		}
	}

	if len(encLines) == 0 {
		return nil, fmt.Errorf("no encrypted blob in first layer")
	}

	blob := strings.Join(encLines, "")
	decoded, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return nil, fmt.Errorf("decode encrypted blob: %w", err)
	}
	return decoded, nil
}

// parseIntroPoints parses the second layer plaintext into introduction points.
// Like C Tor, it skips malformed ones and rejects a descriptor that has more
// than maxIntroPoints well-formed ones.
func parseIntroPoints(text string) ([]IntroPoint, error) {
	var points []IntroPoint
	var lastErr error

	lines := strings.Split(text, "\n")
	for start := 0; start < len(lines); {
		// An introduction point runs until the next one starts.
		end := start + 1
		for end < len(lines) && !strings.HasPrefix(lines[end], introPointPrefix) {
			end++
		}
		section := lines[start:end]
		start = end

		if !strings.HasPrefix(section[0], introPointPrefix) {
			continue // descriptor fields before the first introduction point
		}
		ip, err := parseIntroPoint(section)
		if err != nil {
			lastErr = err
			continue
		}
		points = append(points, *ip)
	}

	if len(points) > maxIntroPoints {
		return nil, fmt.Errorf("too many introduction points: %d, maximum %d", len(points), maxIntroPoints)
	}
	if len(points) == 0 && lastErr != nil {
		return nil, fmt.Errorf("no usable introduction points: %w", lastErr)
	}
	return points, nil
}

// parseIntroPoint parses the lines of one introduction point and checks that it
// has everything needed to use it.
func parseIntroPoint(lines []string) (*IntroPoint, error) {
	ip, err := parseIntroPointHeader(lines[0])
	if err != nil {
		return nil, err
	}
	for i := 1; i < len(lines); i++ {
		i, err = parseIntroPointLine(ip, lines, i, lines[i])
		if err != nil {
			return nil, err
		}
	}

	if _, err := ParseLinkSpecifiers(ip.LinkSpecifiers); err != nil {
		return nil, err
	}
	var unset [32]byte
	if ip.OnionKey == unset || ip.AuthKey == unset || ip.EncKey == unset {
		return nil, fmt.Errorf("introduction point is missing a valid onion-key, auth-key or enc-key")
	}
	return ip, nil
}

func parseIntroPointLine(ip *IntroPoint, lines []string, i int, line string) (int, error) {
	switch {
	case strings.HasPrefix(line, "onion-key ntor "):
		key, err := decodeKey32(strings.TrimPrefix(line, "onion-key ntor "), "onion-key")
		if err != nil {
			return i, err
		}
		ip.OnionKey = key
	case strings.HasPrefix(line, "enc-key ntor "):
		key, err := decodeKey32(strings.TrimPrefix(line, "enc-key ntor "), "enc-key")
		if err != nil {
			return i, err
		}
		ip.EncKey = key
	case line == "auth-key":
		cert, end, err := extractCert(lines, i+1)
		if err != nil {
			return i, fmt.Errorf("auth-key: %w", err)
		}
		ip.AuthKeyCert = cert
		if len(cert) >= 39 {
			copy(ip.AuthKey[:], cert[7:39])
		}
		i = end
	case line == "enc-key-cert":
		cert, end, err := extractCert(lines, i+1)
		if err != nil {
			return i, fmt.Errorf("enc-key-cert: %w", err)
		}
		ip.EncKeyCert = cert
		i = end
	}
	return i, nil
}

func parseIntroPointHeader(line string) (*IntroPoint, error) {
	b64 := strings.TrimPrefix(line, introPointPrefix)
	ls, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		ls, err = base64.RawStdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("decode link specifiers: %w", err)
		}
	}
	return &IntroPoint{LinkSpecifiers: ls}, nil
}

func decodeKey32(b64, name string) ([32]byte, error) {
	var key [32]byte
	keyBytes, err := base64.RawStdEncoding.DecodeString(b64)
	if err != nil {
		keyBytes, err = base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return key, fmt.Errorf("decode %s: %w", name, err)
		}
	}
	if len(keyBytes) != 32 {
		return key, fmt.Errorf("%s has invalid length: got %d, want 32", name, len(keyBytes))
	}
	copy(key[:], keyBytes)
	return key, nil
}

// extractCert decodes the PEM-like certificate block that starts at the given line
// index, and returns the index of its last line. The caller must stop at an error:
// going on from the next line could search the same lines again for every keyword.
func extractCert(lines []string, start int) ([]byte, int, error) {
	if start >= len(lines) || lines[start] != "-----BEGIN ED25519 CERT-----" {
		return nil, start, fmt.Errorf("no certificate")
	}

	var certLines []string
	for i := start + 1; i < len(lines); i++ {
		if lines[i] == "-----END ED25519 CERT-----" {
			blob := strings.Join(certLines, "")
			decoded, err := base64.StdEncoding.DecodeString(blob)
			if err != nil {
				return nil, i, fmt.Errorf("decode certificate: %w", err)
			}
			return decoded, i, nil
		}
		certLines = append(certLines, lines[i])
	}
	return nil, start, fmt.Errorf("certificate has no end")
}
