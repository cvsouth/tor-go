package stream

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/cvsouth/tor-go/circuit"
)

// endReasonResolveFailed is the reason in RELAY_END if a name could not be resolved.
const endReasonResolveFailed = 2

// Types of the answers in RELAY_RESOLVED (tor-spec, "Remote hostname lookup").
const (
	answerName           = 0x00
	answerIPv4           = 0x04
	answerIPv6           = 0x06
	answerErrorTransient = 0xF0
	answerErrorPermanent = 0xF1
)

// ErrNotFound means that DNS has no answer, as far as the relay knows. If the relay only
// failed to look it up, the error is another one.
var ErrNotFound = errors.New("there is no such name")

// Resolve has the circuit's last relay look up the addresses of a host name. If there
// is an IPv4 address, the first one is. The error wraps an *EndError if the relay
// could not or would not do it. As with Begin, the circuit's read loop must be running,
// and .onion names are refused.
//
// The relay can answer what it likes, also with addresses of a local network.
func Resolve(circ *circuit.Circuit, name string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), beginTimeout)
	defer cancel()
	return ResolveContext(ctx, circ, name)
}

// ResolveContext is to Resolve what BeginContext is to Begin.
func ResolveContext(ctx context.Context, circ *circuit.Circuit, name string) ([]netip.Addr, error) {
	addrs, _, err := resolve(ctx, circ, name)
	if err == nil && len(addrs) == 0 {
		err = errNotResolved
	}
	return addrs, err
}

// ResolvePTRContext has the circuit's last relay look up the host name of an address. The
// errors are those of Resolve. The relay can answer with any string.
func ResolvePTRContext(ctx context.Context, circ *circuit.Circuit, addr netip.Addr) (string, error) {
	_, names, err := resolve(ctx, circ, reverseName(addr))
	if err != nil {
		return "", err
	}
	if len(names) == 0 {
		return "", errNotResolved
	}
	return names[0], nil
}

// reverseName returns the name under which DNS has the host name of an address.
func reverseName(addr netip.Addr) string {
	addr = addr.Unmap()
	var name strings.Builder
	for _, b := range slices.Backward(addr.AsSlice()) {
		if addr.Is4() {
			fmt.Fprintf(&name, "%d.", b)
		} else {
			fmt.Fprintf(&name, "%x.%x.", b&0xf, b>>4)
		}
	}
	if addr.Is4() {
		return name.String() + "in-addr.arpa"
	}
	return name.String() + "ip6.arpa"
}

// resolve sends RELAY_RESOLVE, and returns the addresses and host names in the answer.
func resolve(ctx context.Context, circ *circuit.Circuit, name string) (addrs []netip.Addr, names []string, err error) {
	if strings.ContainsRune(name, 0) {
		return nil, nil, errors.New("name contains a NUL")
	}
	if namesOnionService(name) {
		return nil, nil, errors.New(".onion names have no address, and an exit relay must not learn them")
	}
	s, err := request(ctx, circ, circuit.RelayResolve, append([]byte(name), 0))
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = s.Close() }()

	rc, err := s.nextCell(ctx, circ.LinkSilent())
	if err != nil {
		return nil, nil, fmt.Errorf("waiting for RESOLVED: %w", err)
	}
	switch rc.Cmd {
	case circuit.RelayResolved:
		return parseResolved(rc.Data)
	case circuit.RelayEnd:
		return nil, nil, fmt.Errorf("resolve rejected: %w", &EndError{Reason: endReason(rc)})
	default:
		return nil, nil, fmt.Errorf("unexpected relay command %d while waiting for RESOLVED", rc.Cmd)
	}
}

// parseResolved returns the addresses and host names in the body of a RELAY_RESOLVED
// message.
func parseResolved(body []byte) (addrs []netip.Addr, names []string, err error) {
	for len(body) > 0 {
		// TYPE(1), LENGTH(1), VALUE(LENGTH), TTL(4)
		if len(body) < 2 || len(body) < 2+int(body[1])+4 {
			return nil, nil, errors.New("RESOLVED is too short")
		}
		kind, value := body[0], body[2:2+int(body[1])]
		body = body[2+len(value)+4:]
		switch {
		case kind == answerIPv4 && len(value) == 4, kind == answerIPv6 && len(value) == 16:
			addr, _ := netip.AddrFromSlice(value)
			addrs = append(addrs, addr)
		case kind == answerName:
			names = append(names, string(value))
		case kind == answerErrorTransient:
			return nil, nil, errNotResolved
		case kind == answerErrorPermanent:
			return nil, nil, fmt.Errorf("%w: %w", ErrNotFound, errNotResolved)
		}
	}
	return addrs, names, nil
}

var errNotResolved = fmt.Errorf("the relay found no address: %w", &EndError{Reason: endReasonResolveFailed})
