package socks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/stream"
)

// The server can also answer DNS questions, like C Tor's DNSPort, for programs that look
// names up themselves. It has an exit relay look them up, as for RESOLVE. Exits only find
// the addresses of names and the names of addresses, so other questions have no answer.
//
// What is not a DNS question is ignored. A web page can make a browser send UDP packets to
// any port, such as those of WebRTC and HTTP/3, but none that is a DNS question.

// A question has no connection that ends and gives its place back. So there is a limit of
// its own, which takes no places from connections.
const (
	// maxQuestions is how many questions can wait for an answer.
	maxQuestions = 512
	// lookupWindow is how long a lookup can take. Programs give up sooner, but often ask
	// again.
	lookupWindow = 30 * time.Second
	// settledAfter is how long a lookup goes on at least. If there are too many questions
	// then, a new one takes the place of the oldest lookup, so that names which cannot be
	// looked up do not block the server. Before that, new ones are ignored. A web page
	// cannot cause that: with names that get no answer, it had Chrome ask 768 questions in
	// lookupWindow, but only 230 in this time.
	settledAfter = 5 * time.Second
)

// dnsIsolation keeps lookups off the circuits of connections, as in C Tor. No connection
// has this token.
const dnsIsolation = "dns"

// lookup is what an exit is asked for: the addresses of a name, or the name of an address.
type lookup struct {
	name string
	addr netip.Addr
}

// lookup returns what an exit has to be asked for to answer q, or why it must not be.
func (q question) lookup() (lookup, error) {
	if err := checkEnding(q.name); err != nil {
		return lookup{}, err
	}
	switch {
	case q.flags&flagsOpcode != 0 || q.class != classINET:
		return lookup{}, errUnsupported
	case q.kind == typeA || q.kind == typeAAAA:
		name, err := checkName(q.name)
		if err == nil && !strings.Contains(name, ".") {
			err = errInternalHost // such as "printer"
		}
		return lookup{name: name}, err
	case q.kind == typeSVCB || q.kind == typeHTTPS:
		return lookup{}, errNoRecord
	case q.kind != typePTR:
		return lookup{}, errUnsupported
	}
	network, whole := reverseNetwork(q.name)
	if !whole {
		return lookup{}, errUnsupported
	}
	addr := network.Addr().Unmap()
	_, err := checkAddr(addr)
	return lookup{addr: addr}, err
}

var (
	errUnsupported = errors.New("only A, AAAA and PTR are supported, and PTR only for addresses")
	// Browsers ask for the HTTPS record of each site next to its address. They do well
	// without one. But if they hear that this is not supported, they ask the next DNS server.
	errNoRecord = errors.New("exits cannot look up HTTPS records")

	errOnionInside = errors.New("something follows the name of an onion service, such as a search domain")
)

// onionInside matches the names that have the address of an onion service in them, but not at
// the end. The system makes such names when it adds a search domain, like "fritz.box", to a
// .onion name that it could not look up. The exit relay would learn the address. It does not
// do that with the names that applications send to the proxy, so there they are allowed:
// some gateways have such names.
var onionInside = regexp.MustCompile(`(^|\.)[a-z2-7]{56}\.onion\.+[^.]`)

// checkEnding returns an error if a name only has a meaning in Tor or in the user's own
// network. That does not depend on what is asked about it, nor on what is in front of the
// ending: neither an exit nor another DNS server must learn the name.
func checkEnding(name string) error {
	name = "." + strings.ToLower(strings.TrimRight(name, "."))
	if strings.HasSuffix(name, ".onion") {
		return errOnionLookup
	}
	if onionInside.MatchString(name) {
		return errOnionInside
	}
	network, _ := reverseNetwork(name[1:])
	if isInternal(network) || slices.ContainsFunc(internalNames, func(end string) bool { return strings.HasSuffix(name, end) }) {
		return errInternalHost
	}
	return nil
}

// internalNames are the endings of names that are not for the Internet: RFC 6762, RFC 6761,
// RFC 8375 and ICANN's decision on .internal.
var internalNames = []string{".local", ".localhost", ".home.arpa", ".internal"}

// isInternal reports whether all of a network is internal.
func isInternal(network netip.Prefix) bool {
	return slices.ContainsFunc(internalPrefixes, func(p netip.Prefix) bool {
		return p.Bits() <= network.Bits() && p.Contains(network.Addr())
	})
}

// checkName is checkHost for a name in DNS, where it cannot be an address.
func checkName(name string) (string, error) {
	if strings.Contains(name, "\x00") {
		return "", errBadHost // checkHost would leave out one at the end
	}
	name, err := checkHost(name)
	if err != nil {
		return "", err
	}
	if _, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil {
		return "", errBadHost
	}
	if err := checkEnding(name); err != nil {
		return "", err
	}
	return strings.TrimRight(name, "."), nil
}

// dnsServer answers the questions that arrive at one address.
type dnsServer struct {
	*Server
	reply func(msg []byte, to netip.AddrPort)

	mu      sync.Mutex
	running map[lookup]*progress
	count   int // of the questions that wait
}

// progress is a lookup in progress.
type progress struct {
	begun  time.Time
	cancel context.CancelFunc
	askers []asker // who waits for it
}

// asker is an application that has asked a question.
type asker struct {
	question
	addr netip.AddrPort
}

// ServeDNS answers the DNS questions that arrive at conn, which must have a loopback
// address. Only the lookups go through Tor, not the connections that programs make
// afterwards. It can run at the same time as Serve.
//
// It always returns an error, which wraps net.ErrClosed after Close.
func (s *Server) ServeDNS(conn *net.UDPConn) error {
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); !ok || !addr.IP.IsLoopback() {
		return fmt.Errorf("DNS server must bind to loopback address, got %s", conn.LocalAddr())
	}
	if !s.track(conn) {
		return errServerClosed
	}
	defer s.untrack(conn)
	s.Logger.Info("DNS server listening", "addr", conn.LocalAddr().String())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := newDNSServer(s, func(msg []byte, to netip.AddrPort) {
		_, _ = conn.WriteToUDPAddrPort(msg, to) // can fail if the program has given up
	})
	msg := make([]byte, 1<<16) // on Windows, a packet that does not fit is an error
	for {
		n, from, err := conn.ReadFromUDPAddrPort(msg)
		switch {
		case errors.Is(err, net.ErrClosed):
			return fmt.Errorf("receive: %w", err)
		case err != nil:
			d.warn("cannot receive a DNS question, trying again", "error", err)
			time.Sleep(10 * time.Millisecond)
		default:
			d.handle(ctx, msg[:n], from)
		}
	}
}

func newDNSServer(s *Server, reply func([]byte, netip.AddrPort)) *dnsServer {
	return &dnsServer{Server: s, reply: reply, running: make(map[lookup]*progress)}
}

// warn logs something that can happen all the time.
func (d *dnsServer) warn(msg string, args ...any) {
	if d.refusals.Allow(msg) {
		d.Logger.Warn(msg, args...)
	} else {
		d.Logger.Debug(msg, args...)
	}
}

// handle answers a message, or begins the lookup that the answer needs. ctx is done when the
// server is closed.
func (d *dnsServer) handle(ctx context.Context, msg []byte, from netip.AddrPort) {
	q, ok := parseQuestion(msg)
	if !ok || !from.Addr().Unmap().IsLoopback() {
		return
	}
	a := asker{q, from}
	l, err := q.lookup()
	if err != nil {
		d.refuse(a, err)
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if p := d.running[l]; p != nil && slices.Contains(p.askers, a) {
		return // a program asks again if it has to wait
	}
	if d.count >= maxQuestions && !d.dropOldest() {
		return
	}
	p := d.running[l]
	if p == nil {
		ctx, cancel := context.WithTimeout(ctx, lookupWindow)
		p = &progress{begun: time.Now(), cancel: cancel}
		d.running[l] = p
		go d.lookUp(ctx, l, p)
	}
	p.askers = append(p.askers, a)
	d.count++
}

// refuse answers a question that an exit is not asked for.
func (d *dnsServer) refuse(a asker, err error) {
	var code uint16
	switch {
	case errors.Is(err, errNoRecord):
		code = codeSuccess
	case errors.Is(err, errUnsupported):
		code = codeUnsupported
	case errors.Is(err, errBadHost):
		code = codeBadFormat
	default: // The name is internal or that of an onion service
		// C Tor answers that it has failed. But then programs ask the next DNS server,
		// which must not learn a .onion name (RFC 7686).
		code = codeNoName
	}
	if errors.Is(err, errOnionLookup) {
		d.logNoRequest("DNS question refused", err) // the user can do something about it
	} else {
		d.Logger.Debug("DNS question refused", "error", err)
	}
	d.reply(a.answer(result{code: code}), a.addr)
}

// dropOldest gives up the oldest lookup, unless it has just begun. Caller must hold d.mu.
func (d *dnsServer) dropOldest() bool {
	d.warn("too many DNS questions at once: some get no answer", "limit", maxQuestions)
	var oldest lookup
	for l, p := range d.running {
		if o := d.running[oldest]; o == nil || p.begun.Before(o.begun) {
			oldest = l
		}
	}
	if time.Since(d.running[oldest].begun) < settledAfter {
		return false
	}
	d.forget(oldest)
	return true
}

// forget ends a lookup. Caller must hold d.mu.
func (d *dnsServer) forget(l lookup) {
	p := d.running[l]
	p.cancel()
	d.count -= len(p.askers)
	delete(d.running, l)
}

// lookUp has an exit look something up, and answers the questions that wait for it.
func (d *dnsServer) lookUp(ctx context.Context, l lookup, p *progress) {
	var r result
	err := d.waitReady(ctx)
	if err == nil {
		r, err = d.ask(ctx, l)
	}

	d.mu.Lock()
	dropped := d.running[l] != p
	if !dropped {
		d.forget(l)
	}
	d.mu.Unlock()
	if dropped || errors.Is(err, errAppGone) { // which stands for a closed server here
		return
	}

	if err != nil {
		d.warn("DNS lookup failed", "error", err)
		r = result{code: codeFailure}
	}
	for _, addr := range r.addrs {
		d.lookedUp.add(addr)
	}
	for _, a := range p.askers {
		d.reply(a.answer(r), a.addr)
	}
}

// waitReady waits until exits can be asked, or ctx is done.
func (d *dnsServer) waitReady(ctx context.Context) error {
	ready := make(chan error, 1)
	go func() { ready <- d.Server.waitReady(ctx) }() // WaitReady can take longer than anybody waits for the answer
	var err error
	select {
	case err = <-ready:
	case <-ctx.Done():
	}
	if ctx.Err() == nil {
		return err
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("the client was not ready within %v", lookupWindow)
	}
	return errAppGone
}

// ask has an exit look something up. If one fails, it asks others.
func (s *Server) ask(ctx context.Context, l lookup) (r result, err error) {
	req := circpool.Request{Host: l.name, Isolation: dnsIsolation}
	if l.addr.IsValid() {
		req.Host = l.addr.String()
	}
	s.Logger.Debug("DNS lookup")
	_, err = s.tryCircuits(ctx, req, func(ctx context.Context, circ *circuit.Circuit) error {
		found, err := l.ask(ctx, circ)
		r = result{found.code, append(r.addrs, found.addrs...), found.name}
		if err == nil && len(r.addrs) > 0 && !slices.ContainsFunc(r.addrs, netip.Addr.Is4) {
			// Nearly every name has an IPv4 address. If an exit has failed to look it up,
			// but has found an IPv6 address, it does not say so.
			return errNoIPv4
		}
		return err
	})
	switch {
	case len(r.addrs) > 0:
		return result{addrs: r.addrs}, nil // several exits may have found no IPv4 address
	case err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		err = fmt.Errorf("no answer within %v", lookupWindow)
	}
	return r, err
}

var errNoIPv4 = fmt.Errorf("no IPv4 address: %w", &stream.EndError{Reason: endReasonResolveFailed})

// ask has the exit of a circuit look something up.
func (l lookup) ask(ctx context.Context, circ *circuit.Circuit) (r result, err error) {
	if l.addr.IsValid() {
		r.name, err = stream.ResolvePTRContext(ctx, circ, l.addr)
	} else if r.addrs, err = stream.ResolveContext(ctx, circ, l.name); err == nil {
		r.addrs, err = external(r.addrs)
	}
	if errors.Is(err, stream.ErrNotFound) {
		// Programs ask for many names that do not exist. As in C Tor, one exit is enough
		// to say so.
		return result{code: codeNoName}, nil
	}
	if err == nil && l.addr.IsValid() {
		// The owner of an address can give it any name, such as localhost.
		if r.name, err = checkName(r.name); err != nil {
			return result{code: codeNoName}, nil
		}
	}
	return r, err
}
