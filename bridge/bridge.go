// Package bridge reads bridge lines. A bridge is a relay that is in no public list, for
// use where access to Tor is blocked. Its line says how to reach it, in the format of C
// Tor and Tor Browser:
//
//	[transport] address:port [fingerprint] [key=value ...]
package bridge

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// Line is a bridge line. Whoever learns of a bridge can block it, so a Line always prints
// as "[bridge]", in a log too. Its fields do not.
type Line struct {
	Transport string         // Pluggable transport that it needs, in lower case; empty if none
	Addr      netip.AddrPort // Some transports do not connect there, but only tell bridges apart by it
	Identity  [20]byte       // SHA-1 of its RSA identity key, called the fingerprint; zero if not given
	Args      []string       // What the transport needs to know, each as key=value
}

// Format makes all verbs print the same.
func (Line) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "[bridge]") }

// MarshalText does the same for logs in JSON.
func (Line) MarshalText() ([]byte, error) { return []byte("[bridge]"), nil }

// maxEncodedArgs is how long EncodedArgs may be. They go to the transport as username and
// password, which have at most 255 bytes each in SOCKS5.
const maxEncodedArgs = 2 * 255

// Parse reads one line, which may begin with the word Bridge, as in a torrc, or have quotes
// and a comma around it, as in the pt_config.json of Tor Browser. What is wrong with it is
// said without quoting it.
func Parse(line string) (Line, error) {
	items := strings.Fields(strings.Trim(line, "\"', \t\r\n"))
	for len(items) > 0 && strings.EqualFold(items[0], "Bridge") { // More than one is a slip, as no transport has that name
		items = items[1:]
	}
	var b Line
	if len(items) > 0 && isTransport(items[0]) {
		b.Transport, items = strings.ToLower(items[0]), items[1:]
	}
	if len(items) == 0 {
		return Line{}, errors.New("no address")
	}
	var err error
	if b.Addr, err = parseAddr(items[0]); err != nil {
		return Line{}, err
	}
	items = items[1:]

	var fingerprint string
	if b.Transport == "" {
		fingerprint, items = strings.Join(items, ""), nil // It is also written in groups of four
	} else if len(items) > 0 && !isKeyValue(items[0]) {
		fingerprint, items = items[0], items[1:]
	}
	if b.Identity, err = parseFingerprint(fingerprint); err != nil {
		return Line{}, err
	}
	for _, arg := range items {
		if !isKeyValue(arg) {
			return Line{}, errors.New("something after the fingerprint is not in the form key=value")
		}
	}
	b.Args = items
	if len(b.EncodedArgs()) > maxEncodedArgs {
		return Line{}, fmt.Errorf("the key=value items have more than %d bytes", maxEncodedArgs)
	}
	return b, nil
}

// ParseList reads the lines of a file. Empty ones and those that begin with # do not count.
func ParseList(text string) ([]Line, error) {
	var lines []Line
	text = strings.TrimPrefix(text, "\ufeff") // Some editors on Windows begin files with it
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		b, err := Parse(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		lines = append(lines, b)
	}
	return lines, nil
}

// EncodedArgs returns the arguments as the transport gets them. The pluggable transport
// specification also says to escape "=", but C Tor does not, and transports do not mind.
func (b Line) EncodedArgs() string {
	escape := strings.NewReplacer(`\`, `\\`, `;`, `\;`)
	var escaped []string
	for _, arg := range b.Args {
		escaped = append(escaped, escape.Replace(arg))
	}
	return strings.Join(escaped, ";")
}

// isTransport reports whether an item has the form of a transport's name, which no
// address has.
func isTransport(item string) bool {
	for i, c := range []byte(item) {
		letter := c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
		if !letter && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func isKeyValue(item string) bool {
	return strings.Index(item, "=") > 0
}

// parseAddr reads an IP address with a port. As in C Tor, the port can be missing, and then
// the brackets of an IPv6 address too.
func parseAddr(item string) (netip.AddrPort, error) {
	for _, s := range []string{item, item + ":443", "[" + item + "]:443"} {
		addr, err := netip.ParseAddrPort(s)
		if err == nil && addr.Port() != 0 && addr.Addr().Zone() == "" {
			return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), nil
		}
	}
	return netip.AddrPort{}, errors.New("the address is not an IP address with a port, such as 192.0.2.1:443 or [2001:db8::1]:443")
}

// parseFingerprint returns zero if there is none.
func parseFingerprint(text string) (identity [20]byte, err error) {
	if text == "" {
		return identity, nil
	}
	if len(text) != 2*len(identity) {
		return identity, errors.New("the fingerprint does not have 40 digits")
	}
	if _, err := hex.Decode(identity[:], []byte(text)); err != nil {
		return identity, errors.New("the fingerprint has other characters than 0-9 and A-F")
	}
	return identity, nil
}
