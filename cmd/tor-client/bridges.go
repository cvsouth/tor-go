package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/cvsouth/tor-go/bridge"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/internal/outgoing"
	"github.com/cvsouth/tor-go/link"
	"github.com/cvsouth/tor-go/pathselect"
	"github.com/cvsouth/tor-go/pt"
)

// descriptorAge is how old the descriptor of a bridge gets before the client asks for it
// again, as it has a key that changes from time to time. It is the same in C Tor.
const descriptorAge = 3 * time.Hour

// descriptorTimeout is how long a bridge may take to send its descriptor, which has a few
// kilobytes. The client can do nothing without it, not even turn to another bridge.
const descriptorTimeout = 30 * time.Second

// bridges has the bridges that the client uses, by address. It is nil if the user has set
// none. If there are any, they take the place of the guards and also of the directory
// authorities, and the client connects to nothing else.
//
// It tries them in the order of pathselect.Guards, the next one only if the last one fails.
// C Tor connects to all of them at the start. That is faster if the first one is dead, but it
// shows all the bridges that the user has to whoever watches the connection.
type bridges map[netip.AddrPort]*bridgeHop

// bridgeHop is a bridge and what the client has learned about it.
type bridgeHop struct {
	line    bridge.Line
	name    string      // for messages: whoever learns of a bridge can block it
	program *pt.Program // for its pluggable transport; nil if it needs none

	mu       sync.Mutex
	identity [20]byte         // that of the line, or else of the first relay that answered
	relay    *directory.Relay // what its descriptor says; nil if there is none yet
	worked   bool             // whether it has created a circuit with the key in relay
	asked    time.Time        // when the client last asked for the descriptor
	fetching *descriptorFetch // nil if it is not asking for that now
}

// descriptorFetch is a request for the descriptor of a bridge.
type descriptorFetch struct {
	done  chan struct{} // closed when the others are set
	relay *directory.Relay
	err   error
}

// bridgeFlags defines the flags for bridges. The function that it returns has to be called
// after flag.Parse, with the same arguments, and returns the bridge lines that they give. Its errors do not say what
// is in the lines, unlike those of package flag, so it finds mistakes only then.
func bridgeFlags() func(args []string) ([]bridge.Line, error) {
	var sources []func() ([]bridge.Line, error)
	flag.Func("bridge", "connect to the Tor network only through the bridge that this `line` describes. Can be given several times. Other users of this computer can see it; -bridge-file avoids that",
		func(text string) error {
			sources = append(sources, func() ([]bridge.Line, error) {
				line, err := bridge.Parse(text)
				if err != nil {
					return nil, fmt.Errorf("invalid bridge line: %w", err)
				}
				return []bridge.Line{line}, nil
			})
			return nil
		})
	flag.Func("bridge-file", "like -bridge, for the bridge lines in this `file`", func(name string) error {
		sources = append(sources, func() ([]bridge.Line, error) { return readBridges(name) })
		return nil
	})
	return func(args []string) (lines []bridge.Line, err error) {
		if err := swallowedFlag(); err != nil {
			return nil, err
		}
		if err := misread(args, len(sources), "bridge", "bridge-file"); err != nil {
			return nil, err
		}
		if len(sources) > 0 && flag.NArg() > 0 {
			return nil, errors.New("unexpected argument. Has the bridge line quotes around it?")
		}
		for _, source := range sources {
			more, err := source()
			if err != nil {
				return nil, err
			}
			lines = append(lines, more...)
		}
		return lines, nil
	}
}

// swallowedFlag returns an error if a flag has the next one as its value because its own is
// missing. In -debug-log -bridge-file=x, package flag takes the second for the name of the log.
// The client would then connect without the bridges, and nobody would notice.
func swallowedFlag() (err error) {
	flag.Visit(func(f *flag.Flag) {
		if strings.HasPrefix(f.Value.String(), "-") {
			err = missingValue(f.Name)
		}
	})
	return err
}

// misread returns an error unless as many of the arguments look like one of these flags as
// package flag has found. It has taken one for something else then.
func misread(args []string, found int, names ...string) error {
	for _, arg := range args {
		if slices.ContainsFunc(names, func(name string) bool { return looksLikeFlag(arg, name) }) {
			found--
		}
	}
	if found != 0 {
		return errors.New("an option for " + names[0] + "s was not understood. Is the value of the option before it missing? Does it begin with an ordinary dash?")
	}
	return nil
}

// looksLikeFlag reports whether an argument looks like the flag, also without its dash or with
// one that a text editor or messenger has replaced.
func looksLikeFlag(arg, name string) bool {
	arg = strings.Map(func(r rune) rune {
		if r == '\u2212' || unicode.Is(unicode.Pd, r) { // The first is a minus sign
			return '-'
		}
		return unicode.ToLower(r)
	}, arg)
	rest := strings.TrimLeft(arg, "-")
	return strings.HasPrefix(rest, name+"=") || rest != arg && strings.HasPrefix(rest, name)
}

// missingValue is the error for a flag whose value begins with a dash. That can be a bridge
// line, so the error does not have it.
func missingValue(name string) error {
	return fmt.Errorf("the value of -%s is missing: what follows begins with a dash, like an option. If it is the name of a file, put ./ before it", name)
}

func readBridges(name string) ([]bridge.Line, error) {
	text, err := os.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("cannot read the bridges: %w", err)
	}
	lines, err := bridge.ParseList(string(text))
	if err == nil && len(lines) == 0 {
		err = errors.New("there are none in it") // Going on without any would be the opposite of what the user wants
	}
	if err != nil {
		return nil, fmt.Errorf("file with bridges: %w", err)
	}
	return lines, nil
}

func bridgeName(i int) string { return fmt.Sprintf("bridge %d", i+1) }

// hideBridges returns a replacer for logs that puts the names of the bridges in the place of
// what others could find or recognize them by.
func hideBridges(lines []bridge.Line) *strings.Replacer {
	names := make(map[string]string)
	for i, line := range lines { // What several have in common gets the last name. See useBridges
		fingerprint := fmt.Sprintf("%x", line.Identity)
		secrets := append(argSecrets(line), line.Addr.String(), fingerprint, strings.ToUpper(fingerprint))
		if ip := line.Addr.Addr(); !ip.IsLoopback() { // Our proxy has that address too
			secrets = append(secrets, ip.String())
		}
		for _, secret := range secrets {
			names[secret] = "[" + bridgeName(i) + "]"
		}
	}
	var pairs []string // The longest first, as one can be the beginning of another
	for _, secret := range slices.SortedFunc(maps.Keys(names), func(a, b string) int { return len(b) - len(a) }) {
		pairs = append(pairs, secret, names[secret])
	}
	return strings.NewReplacer(pairs...)
}

// argSecrets returns what a bridge could be recognized by in the arguments for its transport,
// also a host in a URL, as the program may write that somewhere. Short values say little, and
// other text can have them too.
func argSecrets(line bridge.Line) (secrets []string) {
	for _, arg := range line.Args {
		_, value, _ := strings.Cut(arg, "=")
		found := []string{value}
		if u, err := url.Parse(value); err == nil {
			found = append(found, u.Host, u.Hostname())
		}
		if host, _, err := net.SplitHostPort(value); err == nil {
			found = append(found, host)
		}
		if list := strings.Split(value, ","); len(list) > 1 { // The program uses one at a time
			found = append(found, list...)
		}
		for _, secret := range found {
			if len(secret) >= 7 { // such as 1.2.3.4
				secrets = append(secrets, secret)
			}
		}
	}
	return secrets
}

// useNoBridges is useBridges without any.
func (cb *circuitBuilder) useNoBridges(programs transports, noBridges bool) error {
	switch {
	case noBridges:
		return cb.guards.ForgetBridges()
	case len(programs) > 0: // The user wants to hide something, so do not go on without it
		return errors.New("-transport is of no use without bridges: set them with -bridge-file")
	case cb.guards.UsedBridges():
		return errors.New("this client has used bridges, but now none are set. Set them with -bridge-file. " +
			"If it is to connect to Tor directly from now on, start it once with -no-bridges")
	}
	return nil
}

// useBridges has the client connect to nothing but these bridges. If there are none, the
// client can connect to Tor directly. But if it has used bridges before, the user has more
// likely forgotten them, so it only does that if the user says so with noBridges.
func (cb *circuitBuilder) useBridges(lines []bridge.Line, programs transports, noBridges bool) error {
	if noBridges && len(lines)+len(programs) > 0 {
		return errors.New("-no-bridges cannot be used together with bridges or -transport")
	}
	if len(lines) == 0 {
		return cb.useNoBridges(programs, noBridges)
	}
	cb.bridges = make(bridges)
	for i, line := range lines {
		name := bridgeName(i)
		if reason := whyUnused(line, lines, programs); reason != "" {
			cb.logger.Warn(name + " is not used: " + reason)
			continue
		}
		// As in C Tor, the last line with an address counts.
		if other := cb.bridges[line.Addr]; other != nil && (other.line.Identity != line.Identity || other.line.Transport != line.Transport) {
			cb.logger.Warn(other.name + " and " + name + " have the same address, so only the second one is used")
		}
		cb.bridges[line.Addr] = &bridgeHop{line: line, name: name, identity: line.Identity}
		cb.guards.Bridges = append(cb.guards.Bridges, line.Addr)
	}
	if len(cb.bridges) == 0 {
		return errors.New("none of the bridges can be used")
	}
	outgoing.Replace(cb.bridges.dial)
	cb.network.find = func() network {
		return network{ipv4: cb.bridges.haveRoute(routesToInternet)} // There is nothing to gain by waiting for IPv4
	}
	if err := cb.startPrograms(programs); err != nil {
		return err
	}
	if !cb.guards.RememberBridges() {
		cb.logger.Warn("cannot remember that this client uses bridges. If you start it without the options for them, " +
			"it will connect to Tor directly and not warn you. To prevent this, set HOME to a directory that this program can write to")
	}
	return nil
}

// dial makes all outgoing connections of the client. It is what makes sure that there are
// none that go around the bridges, no matter which part of the client asks for one.
func (bs bridges) dial(d *net.Dialer, addr string) (net.Conn, error) {
	to, err := netip.ParseAddrPort(addr)
	b := bs[to]
	if err != nil || b == nil {
		slog.Error("the client tried to connect to something else than a bridge, which was prevented. Please report this")
		return nil, errors.New("not a bridge")
	}
	if b.line.Transport != "" {
		return b.program.Dial(d, b.line.Transport, b.line.Addr, b.line.EncodedArgs())
	}
	return d.Dial("tcp", addr)
}

// haveRoute reports whether there is a route to any of the bridges, given a function that finds
// those to the Internet.
func (bs bridges) haveRoute(toInternet func() network) bool {
	for addr, b := range bs {
		if from, _ := routeFrom(addr); from.IsValid() {
			return true
		}
		if b.program != nil { // Its address may only be a placeholder
			if now := toInternet(); now.ipv4 || now.ipv6 {
				return true
			}
		}
	}
	return false
}

// withAdvice adds to an error what the user can do if the reason is that no bridge works, or
// that IPv4 does not work and the client does not use IPv6.
func (cb *circuitBuilder) withAdvice(err error) error {
	if cb.bridges == nil {
		return cb.network.withAdvice(err)
	}
	if err == nil || !cb.guards.BridgesFail() {
		return err
	}
	if cb.guards.DeadEnds() {
		problem := "the bridge can be reached, but does"
		if len(cb.bridges) > 1 {
			problem = "none of the bridges works. At least one can be reached, but does"
		}
		return fmt.Errorf("%s not get through to the Tor network: get others from https://bridges.torproject.org (%w)", problem, err)
	}
	provided := "this computer is online"
	for _, b := range cb.bridges {
		if b.program != nil {
			provided = "this computer is online and the program for the pluggable transport works"
		}
	}
	return fmt.Errorf("none of the bridges works. If %s, they may be blocked or no longer exist: "+
		"get others from https://bridges.torproject.org (%w)", provided, err)
}

// selectFirstHop selects the guard for a new circuit or, if the user has set any, a bridge.
// If the client does not have the descriptor of that yet, it first gets it.
func (cb *circuitBuilder) selectFirstHop(consensus *directory.Consensus) (*pathselect.FirstHop, error) {
	hop, err := cb.guards.Select(consensus, nil)
	if err != nil || cb.bridges == nil {
		return hop, err
	}
	return cb.describe(hop)
}

// describe completes a bridge from pathselect.Guards, which only knows its address.
func (cb *circuitBuilder) describe(hop *pathselect.FirstHop) (*pathselect.FirstHop, error) {
	began := time.Now()
	relay, err := cb.bridges[hop.Addr].descriptor(func(known *directory.Relay) (*directory.Relay, error) {
		return cb.fetchDescriptor(hop.Addr, known)
	})
	if err != nil {
		cb.guards.Failed(hop, began)
		return nil, err
	}
	return &pathselect.FirstHop{Relay: relay, Addr: hop.Addr}, nil
}

// descriptor returns what the descriptor of the bridge says. It gets that with fetch if there
// is none, and those who ask meanwhile wait for the same. If there is an old one, it returns
// that, and has a new one fetched for the next time.
func (b *bridgeHop) descriptor(fetch func(known *directory.Relay) (*directory.Relay, error)) (*directory.Relay, error) {
	b.mu.Lock()
	known, f := b.relay, b.fetching
	if f == nil && (known == nil || timeOfDay().Sub(b.asked) >= descriptorAge) {
		f = &descriptorFetch{done: make(chan struct{})}
		b.fetching, b.asked = f, timeOfDay()
		go func() {
			defer close(f.done)
			f.relay, f.err = fetch(known)
			b.mu.Lock()
			defer b.mu.Unlock()
			b.fetching = nil
			if f.err == nil {
				b.relay, b.worked = f.relay, false
			}
		}()
	}
	b.mu.Unlock()
	if known != nil {
		return known, nil
	}
	<-f.done
	return f.relay, f.err
}

// fetchDescriptor asks the bridge at addr for its descriptor. As in C Tor, the circuit for
// that is created with the key in the last one, and without a key if there is none.
func (cb *circuitBuilder) fetchDescriptor(addr netip.AddrPort, known *directory.Relay) (*directory.Relay, error) {
	if known == nil {
		known = &directory.Relay{}
	}
	c, err := cb.createFirstHop(&pathselect.FirstHop{Relay: known, Addr: addr})
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	c.StartReadLoop()
	l := c.share.Link
	timeout := descriptorTimeout
	if cb.bridges[addr].program != nil {
		timeout *= 2 // snowflake can stand still for a while
	}
	return directory.FetchBridgeDescriptor(c.Circuit, addr, l.RelayIdentityRSA, [32]byte(l.RelayIdentityEd25519), timeout)
}

// linkTo returns what the link to the bridge is to lead to. This is always the same, also when
// the client knows more, so that there is one link.
func (b *bridgeHop) linkTo() link.Relay {
	relay := link.Relay{
		Addr:        b.line.Addr.String(),
		Identity:    b.line.Identity,
		AnyIdentity: b.line.Identity == [20]byte{},
	}
	if b.program != nil && !slices.Contains(promptTransports, b.line.Transport) {
		relay.HandshakeTimeout = transportPatience
	}
	return relay
}

// openLink returns a share in the link to the bridge. If its line has no fingerprint, the
// client accepts whoever answers at first, but nobody else after that, like C Tor.
func (b *bridgeHop) openLink(links *link.Links, logger *slog.Logger) (*link.Share, error) {
	share, err := links.Get(b.linkTo(), logger)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.identity == ([20]byte{}) {
		b.identity = share.Link.RelayIdentityRSA
	}
	if share.Link.RelayIdentityRSA != b.identity {
		share.CreateFailed()
		share.Release()
		return nil, errors.New("another relay than before answers at the address of the bridge")
	}
	return share, nil
}

// created notes that the bridge has created a circuit with the key in relay. b is nil if it
// is not a bridge.
func (b *bridgeHop) created(relay *directory.Relay) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.worked = b.worked || b.relay == relay
}

// refused is called when the bridge did not create a circuit with the key in relay. It
// reports whether it can be because the bridge has another key now. This is so if the key
// did work before. The client then gets the descriptor again. b is nil if it is not a bridge.
func (b *bridgeHop) refused(relay *directory.Relay) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.relay == relay && !b.worked {
		return false
	}
	if b.relay == relay {
		b.relay = nil
	}
	return true
}

// directServers returns the servers that the client can ask without a circuit to others:
// the directory authorities or, as in C Tor, the bridges instead.
func (cb *circuitBuilder) directServers() []dirServer {
	if cb.bridges == nil {
		return directoryAuthorities(cb.network.overIPv6(), cb.logger)
	}
	var servers []dirServer
	for _, hop := range cb.guards.DueBridges() {
		servers = append(servers, dirServer{name: cb.bridges[hop.Addr].name, bridge: true, connect: func() (*circuit.Circuit, io.Closer, error) {
			hop, err := cb.describe(hop)
			if err != nil {
				return nil, nil, err
			}
			c, err := cb.createFirstHop(hop)
			if err != nil {
				return nil, nil, err
			}
			cb.guards.Succeeded(hop)
			c.StartReadLoop()
			return c.Circuit, c, nil
		}})
	}
	return servers
}
