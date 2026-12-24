package stream

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/cvsouth/tor-go/circuit"
)

// endReasonResolveFailed is the reason in RELAY_END if a name could not be resolved.
const endReasonResolveFailed = 2

// Types of the answers in RELAY_RESOLVED (tor-spec, "Remote hostname lookup").
const (
	answerIPv4           = 0x04
	answerIPv6           = 0x06
	answerErrorTransient = 0xF0
	answerErrorPermanent = 0xF1
)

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
	if strings.ContainsRune(name, 0) {
		return nil, errors.New("name contains a NUL")
	}
	if namesOnionService(name) {
		return nil, errors.New(".onion names have no address, and an exit relay must not learn them")
	}
	s, err := request(ctx, circ, circuit.RelayResolve, append([]byte(name), 0))
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close() }()

	rc, err := s.nextCell(ctx, circ.LinkSilent())
	if err != nil {
		return nil, fmt.Errorf("waiting for RESOLVED: %w", err)
	}
	switch rc.Cmd {
	case circuit.RelayResolved:
		return parseResolved(rc.Data)
	case circuit.RelayEnd:
		return nil, fmt.Errorf("resolve rejected: %w", &EndError{Reason: endReason(rc)})
	default:
		return nil, fmt.Errorf("unexpected relay command %d while waiting for RESOLVED", rc.Cmd)
	}
}

// parseResolved returns the addresses in the body of a RELAY_RESOLVED message.
func parseResolved(body []byte) ([]netip.Addr, error) {
	var addrs []netip.Addr
	for len(body) > 0 {
		// TYPE(1), LENGTH(1), VALUE(LENGTH), TTL(4)
		if len(body) < 2 || len(body) < 2+int(body[1])+4 {
			return nil, errors.New("RESOLVED is too short")
		}
		kind, value := body[0], body[2:2+int(body[1])]
		body = body[2+len(value)+4:]
		switch {
		case kind == answerIPv4 && len(value) == 4, kind == answerIPv6 && len(value) == 16:
			addr, _ := netip.AddrFromSlice(value)
			addrs = append(addrs, addr)
		case kind == answerErrorTransient, kind == answerErrorPermanent:
			return nil, errNotResolved
		}
	}
	if len(addrs) == 0 {
		return nil, errNotResolved
	}
	return addrs, nil
}

var errNotResolved = fmt.Errorf("the relay found no address: %w", &EndError{Reason: endReasonResolveFailed})
