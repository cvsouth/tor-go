package socks

import "errors"

// refusal is why the server does not do what an application asks for, whatever the state
// of the Tor network. It usually takes a change to the application's settings, so the
// user has to see it. As it is logged, it is one of these fixed texts: it contains
// nothing from the request, which would show what the user does.
type refusal string

func (r refusal) Error() string { return string(r) }

const (
	errWebServer refusal = "it is a request to a web server, not to a proxy: an application may have a wrong " +
		"setting, or a web page may be looking for programs on this computer"
	errBadHTTP  refusal = "it is not a valid HTTP request"
	errLongHTTP refusal = "the headers of the HTTP request are too long"
	errNoLength refusal = "an HTTP request with a body has to give its length"
	errScheme   refusal = "only pages with http:// can be requested like this: for others the application " +
		"has to ask for a connection (CONNECT)"
	errTorField refusal = "Tor's own HTTP headers only work with CONNECT: Proxy-Authorization can be used instead"
	errRPC      refusal = "Arti's RPC is not supported"
	errProtocol refusal = "it is neither a valid SOCKS request nor one to an HTTP proxy"
	errNoMethod refusal = "the application offers no supported authentication method"
	errExtended refusal = "unsupported format of extended SOCKS credentials"
	errCommand  refusal = "only TCP connections and lookups of names are supported, " +
		"not UDP, incoming connections or lookups of addresses"
	errBadHost      refusal = "not a valid host name or IP address"
	errNoPort       refusal = "it has no port to connect to, or port 0"
	errInternalHost refusal = "internal addresses cannot be reached through Tor"
	errOnionLookup  refusal = "a .onion name has no address to look up: the application has to connect to the name"
	errOnionInside  refusal = "something follows the name of an onion service, such as a search domain: " +
		"an exit relay would learn the name"
)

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
