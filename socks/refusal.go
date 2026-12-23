package socks

import "errors"

// refusal is why the server does not do what an application asks for, whatever the state
// of the Tor network. It usually takes a change to the application's settings, so the
// user has to see it. As it is logged, it is one of these fixed texts: it contains
// nothing from the request, which would show what the user does.
type refusal string

func (r refusal) Error() string { return string(r) }

const (
	errHTTP     refusal = "this is not an HTTP proxy: set the application to use it as a SOCKS5 proxy"
	errSOCKS4   refusal = "SOCKS4 is not supported: set the application to use SOCKS5"
	errProtocol refusal = "it is not a valid SOCKS5 request"
	errNoMethod refusal = "the application offers no supported authentication method"
	errExtended refusal = "unsupported format of extended SOCKS credentials"
	errCommand  refusal = "only TCP connections and lookups of names are supported, " +
		"not UDP, incoming connections or lookups of addresses"
	errBadHost      refusal = "not a valid host name or IP address"
	errInternalHost refusal = "internal addresses cannot be reached through Tor"
	errOnionLookup  refusal = "a .onion name has no address to look up: the application has to connect to the name"
)

// wrongProtocol returns the refusal for a connection that does not begin like SOCKS5.
func wrongProtocol(first byte) refusal {
	switch {
	case first == 0x04:
		return errSOCKS4
	case 'A' <= first && first <= 'Z': // GET, CONNECT and so on
		return errHTTP
	}
	return errProtocol
}

// logNoRequest logs why a connection ended without a request that the server accepts.
// Applications can repeat a refused request for ever, so each reason is only a warning
// once a minute.
func (s *Server) logNoRequest(msg string, err error) {
	s.Logger.Debug(msg, "error", err)
	var reason refusal
	if errors.As(err, &reason) && s.refusals.Allow(string(reason)) {
		s.Logger.Warn("refused a request", "reason", string(reason))
	}
}
