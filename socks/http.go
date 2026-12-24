package socks

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The server is also an HTTP proxy. Applications ask it for a connection with CONNECT, or
// send it an ordinary request with the whole address of a page, such as "GET
// http://example.com/ HTTP/1.1", which it passes on to the site.
//
// Any web page can make a browser send requests to this port, with a method, path, body
// and headers of its choice, and with DNS rebinding it can also read the answers. But only
// a browser that is set to use a proxy sends it CONNECT, or an address in place of the
// path. So no other request gets an answer, not even an error, and nothing that follows one
// is read. That is stricter than C Tor and Arti, which answer all requests whose Host is
// local: from that, a page can tell that they are there.

// maxHTTPHead is how long the head of a request or an answer can be, which is all up to the
// empty line. Few web servers take or send one that is nearly as long.
const maxHTTPHead = 64 << 10

const httpToken = "[!#$%&'*+.^_`|~0-9A-Za-z-]+"

var (
	httpRequestLine = regexp.MustCompile(`^(` + httpToken + `) ([^\x00-\x20\x7f]+) (HTTP/1\.[01])$`)
	httpStatusLine  = regexp.MustCompile(`^HTTP/1\.[0-9] ([1-9][0-9][0-9])(?: [^\x00-\x08\x0a-\x1f\x7f]*)?$`)
	httpFieldLine   = regexp.MustCompile(`^(` + httpToken + `):[ \t]*([^\x00-\x08\x0a-\x1f\x7f]*?)[ \t]*$`)
	httpFold        = regexp.MustCompile(`\r?\n[ \t]+`) // an old way to go on with a field in the next line
	// Scheme, authority, and path with query. A fragment ("#...") is for the application only.
	httpAddress = regexp.MustCompile(`^([A-Za-z][0-9A-Za-z+.-]*)://([^/?#]*)([^#]*)`)
)

// httpOnce are the fields that must not be in a request twice, because programs differ in
// which one they go by.
var httpOnce = []string{"host", "content-length", "proxy-authorization", "tor-stream-isolation", "x-tor-stream-isolation"}

// httpField is a line of a head.
type httpField struct {
	name  string // in lower case
	value string
	line  string // all of it, without its end
}

// readHTTP reads a request to an HTTP proxy.
func (s *Server) readHTTP(conn *appConn) (target, isolation string, err error) {
	head, err := readHTTPHead(conn.in)
	tooLong := errors.Is(err, errLongHTTP)
	if err != nil && !tooLong {
		return "", "", fmt.Errorf("read HTTP request: %w", err)
	}
	first, fields, valid := parseHTTPHead(head)
	line := httpRequestLine.FindStringSubmatch(first)
	if line == nil || line[1] != "CONNECT" && !httpAddress.MatchString(line[2]) {
		return "", "", errWebServer
	}

	connect := line[1] == "CONNECT"
	conn.encode = func(reply byte, _ netip.Addr) []byte { return encodeHTTP(reply, connect) }
	conn.canSendMore = true
	switch {
	case tooLong:
		err = errLongHTTP
	case !valid || repeated(fields, httpOnce):
		err = errBadHTTP
	case connect:
		target, isolation, err = s.parseConnect(line[2], fields)
	default:
		target, isolation, err = s.parseOrdinary(conn, line, fields)
	}
	if reason := refusal(""); errors.As(err, &reason) {
		conn.end(httpError(refusedStatus(reason), connect))
	}
	return target, isolation, err
}

// parseConnect returns what a CONNECT request asks for. As in C Tor, three fields choose
// which connections can share a circuit.
func (s *Server) parseConnect(address string, fields []httpField) (target, isolation string, err error) {
	if _, ok := field(fields, "tor-rpc-target"); ok {
		return "", "", errRPC
	}
	if length, err := bodyLength(fields); err != nil || length != 0 {
		return "", "", errBadHTTP // the application may mean the body to be data for the connection, or not
	}
	host, port, err := splitAddress(address, 0)
	if err != nil {
		return "", "", err
	}
	return fmt.Sprintf("%s:%d", host, port), s.httpIsolation(fields), nil
}

// parseOrdinary returns where an ordinary request goes, and has conn pass it on. line is
// its first line, split up.
//
// The site gets the head as the application wrote it, without what is meant for the proxy.
// Nothing tells the site that there is one, except that the connection is always closed
// after the answer. If the connection were used again, that could be for another site, and
// what this one sends after its answer would be taken for the answer of the other.
func (s *Server) parseOrdinary(conn *appConn, line []string, fields []httpField) (target, isolation string, err error) {
	method, address, version := line[1], httpAddress.FindStringSubmatch(line[2]), line[3]
	if !strings.EqualFold(address[1], "http") {
		return "", "", errScheme
	}
	if slices.ContainsFunc(fields, forTor) {
		return "", "", errTorField
	}
	length, err := bodyLength(fields)
	if err != nil {
		return "", "", err
	}
	authority := address[2]
	if i := strings.LastIndexByte(authority, '@'); !strings.Contains(authority, `\`) {
		// Some programs, such as wget, leave the user name and password in, which are not for
		// the site. With a backslash, programs differ in which part is the host.
		authority = authority[i+1:]
	}
	host, port, err := splitAddress(authority, 80)
	if err != nil {
		return "", "", err
	}

	site, target := host, fmt.Sprintf("%s:%d", host, port)
	if port != 80 {
		site = target
	}
	path := address[3]
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if _, ok := field(fields, "host"); !ok {
		fields = slices.Insert(fields, 0, httpField{name: "host"})
	}
	var head bytes.Buffer
	fmt.Fprintf(&head, "%s %s %s\r\n", method, path, version)
	for _, f := range endToEnd(fields) {
		if f.name == "host" {
			f.line = "Host: " + site // whatever the application has there
		}
		head.WriteString(f.line + "\r\n")
	}
	head.WriteString("Connection: close\r\n\r\n")

	conn.rest = io.MultiReader(&head, io.LimitReader(conn.in, length), nothing{conn.in})
	conn.fromSite = func(site io.ReadWriteCloser) io.ReadWriteCloser {
		return &httpAnswer{ReadWriteCloser: site, in: bufio.NewReader(site)}
	}
	return target, s.httpIsolation(fields), nil
}

// forTor reports whether a field is one of Tor's own, which only make sense in a CONNECT
// request. In others they could come from a web page, which must not choose circuits. And
// the site would get those that the server does not know.
func forTor(f httpField) bool {
	return strings.HasPrefix(f.name, "tor-") || strings.HasPrefix(f.name, "x-tor-")
}

// httpIsolation returns the isolation token for a request.
func (s *Server) httpIsolation(fields []httpField) string {
	auth, ok1 := field(fields, "proxy-authorization")
	token, ok2 := field(fields, "tor-stream-isolation")
	oldToken, ok3 := field(fields, "x-tor-stream-isolation")
	if s.Assigner == nil || !ok1 && !ok2 && !ok3 {
		return ""
	}
	return fmt.Sprintf("http %q %q %q", auth, token, oldToken)
}

// splitAddress splits an address into host and port, and checks the host. The port is
// defaultPort if there is none.
func splitAddress(address string, defaultPort uint16) (host string, port uint16, err error) {
	host, port = address, defaultPort
	if i := strings.LastIndexByte(address, ':'); i > strings.LastIndexByte(address, ']') {
		n, err := strconv.ParseUint(address[i+1:], 10, 16)
		if err != nil {
			return "", 0, errBadHost
		}
		host, port = address[:i], uint16(n)
	}
	if port == 0 {
		return "", 0, errNoPort
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "", 0, errBadHost // an IPv6 address without brackets: where does it end?
	}
	host, err = checkHost(host)
	return host, port, err
}

// bodyLength returns how long the body of a request is.
func bodyLength(fields []httpField) (int64, error) {
	if _, ok := field(fields, "transfer-encoding"); ok {
		return 0, errNoLength
	}
	value, ok := field(fields, "content-length")
	if !ok {
		return 0, nil
	}
	length, err := strconv.ParseUint(value, 10, 63)
	if err != nil {
		return 0, errBadHTTP
	}
	return int64(length), nil
}

// nothing has no data, but ends only when r does. What an application sends after its
// request is not meant for the site.
type nothing struct{ r io.Reader }

func (n nothing) Read([]byte) (int, error) {
	_, err := io.Copy(io.Discard, n.r)
	return 0, cmp.Or(err, io.EOF)
}

// httpAnswer is a stream on which an ordinary request is sent. What is read from it is the
// answer as the application gets it.
type httpAnswer struct {
	io.ReadWriteCloser // the stream to the site
	in                 *bufio.Reader
	head               []byte // of the answer, not yet read
	inBody             bool   // the rest is the body
	err                error  // why there is no valid answer
}

func (a *httpAnswer) Read(p []byte) (int, error) {
	if len(a.head) == 0 && !a.inBody {
		if a.head, a.inBody, a.err = readAnswerHead(a.in); a.err != nil {
			a.head, a.inBody = httpError("502 Bad Gateway (no valid answer)", false), true
		}
	}
	if len(a.head) > 0 {
		n := copy(p, a.head)
		a.head = a.head[n:]
		return n, nil
	}
	if a.err != nil {
		return 0, a.err
	}
	return a.in.Read(p)
}

// readAnswerHead reads the head of an answer, and returns it as the application gets it.
// Another one follows unless it is the last.
func readAnswerHead(in *bufio.Reader) (head []byte, last bool, err error) {
	received, err := readHTTPHead(in)
	if err != nil {
		return nil, false, err
	}
	first, fields, _ := parseHTTPHead(httpFold.ReplaceAllString(received, " "))
	status := httpStatusLine.FindStringSubmatch(first)
	if status == nil || status[1] == "101" || status[1] == "407" {
		// Nobody has asked for another protocol, and only a proxy may ask for credentials
		// for a proxy.
		return nil, false, errBadHTTP
	}
	head = append(head, first+"\r\n"...)
	if last = status[1][0] != '1'; last {
		// This comes first, so that the site cannot hide it from the application.
		head = append(head, "Connection: close\r\n"...)
	}
	for _, f := range endToEnd(fields) {
		head = append(head, f.line+"\r\n"...)
	}
	return append(head, "\r\n"...), last, nil
}

// readHTTPHead reads up to the next empty line, which it does not return. If the
// head is longer than maxHTTPHead, it returns the beginning and errLongHTTP.
func readHTTPHead(in *bufio.Reader) (string, error) {
	var head []byte
	for line := 0; ; { // where the last line starts
		part, err := in.ReadSlice('\n')
		head = append(head, part...)
		switch {
		case len(head) > maxHTTPHead:
			return string(head), errLongHTTP
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case err != nil:
			return "", err
		}
		if end := string(head[line:]); end == "\r\n" || end == "\n" {
			return string(head[:line]), nil
		}
		line = len(head)
	}
}

// parseHTTPHead splits a head into its first line and its fields. valid is false if there
// are others, which it leaves out.
func parseHTTPHead(head string) (first string, fields []httpField, valid bool) {
	first, rest, _ := strings.Cut(head, "\n")
	valid = true
	for line := range strings.Lines(rest) {
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		m := httpFieldLine.FindStringSubmatch(line)
		if m == nil {
			valid = false
			continue
		}
		fields = append(fields, httpField{name: strings.ToLower(m[1]), value: m[2], line: line})
	}
	return strings.TrimSuffix(first, "\r"), fields, valid
}

// field returns the value of the first field with that name.
func field(fields []httpField, name string) (string, bool) {
	i := slices.IndexFunc(fields, func(f httpField) bool { return f.name == name })
	if i < 0 {
		return "", false
	}
	return fields[i].value, true
}

// repeated reports whether one of the names is that of several fields.
func repeated(fields []httpField, names []string) bool {
	seen := make(map[string]bool)
	for _, f := range fields {
		if seen[f.name] && slices.Contains(names, f.name) {
			return true
		}
		seen[f.name] = true
	}
	return false
}

// endToEnd returns the fields without those that are only meant for the program at the
// other end of the connection. Those are for the proxy.
func endToEnd(fields []httpField) []httpField {
	hop := map[string]bool{"connection": true, "keep-alive": true, "te": true, "upgrade": true}
	for _, f := range fields {
		if f.name == "connection" || f.name == "proxy-connection" {
			for name := range strings.SplitSeq(f.value, ",") {
				hop[strings.ToLower(strings.TrimSpace(name))] = true
			}
		}
	}
	for _, name := range []string{"host", "content-length", "transfer-encoding"} {
		delete(hop, name) // they are never just for one connection, and say where a message ends
	}
	var others []httpField
	for _, f := range fields {
		if !hop[f.name] && !strings.HasPrefix(f.name, "proxy-") {
			others = append(others, f)
		}
	}
	return others
}

// encodeHTTP returns the answer to a request, given the reply in SOCKS5. The statuses are
// those of C Tor for the same reasons.
func encodeHTTP(reply byte, connect bool) []byte {
	status := "502 Bad Gateway"
	switch reply {
	case replySuccess:
		if !connect {
			return nil // the answer comes from the site
		}
		return []byte("HTTP/1.0 200 OK\r\n\r\n")
	case replyNotAllowed:
		status = "403 Forbidden (not allowed)"
	case replyHostUnreachable:
		status = "503 Service Unavailable (host unreachable)"
	case replyRefused:
		status = "403 Forbidden (connection refused)"
	case replyExpired:
		status = "504 Gateway Timeout"
	}
	return httpError(status, connect)
}

// refusedStatus returns the status for a request that the server refuses.
func refusedStatus(reason refusal) string {
	switch reason {
	case errInternalHost:
		return "403 Forbidden (private address)"
	case errNoLength:
		return "411 Length Required"
	case errLongHTTP:
		return "431 Request Header Fields Too Large"
	case errRPC:
		return "501 Not Implemented"
	}
	return "400 Bad Request"
}

// httpError returns an answer that comes from the proxy, not from the site. A web page can
// read it if the browser uses this proxy, so it has nothing in it that identifies this
// program.
func httpError(status string, connect bool) []byte {
	if !connect {
		// 403 would look like the answer of the site.
		status = strings.Replace(status, "403 Forbidden", "502 Bad Gateway", 1)
	}
	body := "Error from the proxy: " + status + "\n"
	return fmt.Appendf(nil, "HTTP/1.0 %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, len(body), body)
}
