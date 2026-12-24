package socks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circpool"
)

const (
	typeSOA = 6
	typeMX  = 15
	typeSRV = 33
)

// encoded returns a name as it is in a DNS message.
func encoded(name string) string {
	var b strings.Builder
	for label := range strings.SplitSeq(name, ".") {
		b.WriteByte(byte(len(label)))
		b.WriteString(label)
	}
	return b.String() + "\x00"
}

// dnsMessage returns a message with a question in it. name is already encoded.
func dnsMessage(id byte, name string, kind byte) string {
	return "\x00" + string([]byte{id}) + "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + name + "\x00" + string([]byte{kind}) + "\x00\x01"
}

// hostname returns the body of a RESOLVED message with the name of an address.
func hostname(name string) []byte {
	return slices.Concat([]byte{0, byte(len(name))}, []byte(name), []byte{0, 0, 0, 60})
}

var resolverFails = []byte{0xF0, 0, 0, 0, 0, 0}

// startDNS runs a DNS server and a SOCKS server on the fake network, and returns their
// addresses.
func startDNS(t *testing.T, n circpool.CircuitBuilder, s *Server) (dns, proxy string) {
	t.Helper()
	proxy = startServer(t, n, circpool.PoolConfig{Size: 1}, s)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- s.ServeDNS(conn) }()
	t.Cleanup(func() {
		_ = s.Close()
		if err := <-served; !errors.Is(err, net.ErrClosed) {
			t.Errorf("ServeDNS: %v", err)
		}
	})
	return conn.LocalAddr().String(), proxy
}

// askDNS sends the messages from one address, and returns the first answer.
func askDNS(t *testing.T, dns string, messages ...string) string {
	t.Helper()
	conn, err := net.Dial("udp", dns)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	for _, m := range messages {
		if _, err := conn.Write([]byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	answer := make([]byte, 1000)
	size, err := conn.Read(answer)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	return string(answer[:size])
}

func TestDNS(t *testing.T) {
	const v4, v6 = "\xc0\x00\x02\x01", "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"
	const reverse6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
	onionName := strings.Repeat("a", 56) + ".Onion"
	for _, tt := range []struct {
		what, name string
		kind       byte
		answers    []byte // of the exits, all the same if there is only one
		code       byte
		data       string // the record in the answer, none if empty
		asked      string // what the exits were asked for, nothing if empty
		exits      int    // how many were
	}{
		{"address", "a.example", typeA, resolved("192.0.2.1"), codeSuccess, v4, "a.example", 1},
		{"letters in both cases", "wWw.A.eXample", typeA, resolved("192.0.2.1"), codeSuccess, v4, "www.a.example", 1},
		{"IPv4 out of both", "a.example", typeA, resolved("2001:db8::1", "192.0.2.1", "192.0.2.2"), codeSuccess, v4, "a.example", 1},
		{"IPv6 out of both", "a.example", typeAAAA, resolved("192.0.2.1", "2001:db8::1"), codeSuccess, v6, "a.example", 1},
		{"no IPv6", "a.example", typeAAAA, resolved("192.0.2.1"), codeSuccess, "", "a.example", 1},
		{"no IPv4", "a.example", typeA, resolved("2001:db8::1"), codeSuccess, "", "a.example", maxAttempts},
		{"only IPv6", "a.example", typeAAAA, resolved("2001:db8::1"), codeSuccess, v6, "a.example", maxAttempts},
		{"name that does not exist", "a.example", typeA, resolved(), codeNoName, "", "a.example", 1},
		{"resolver that fails", "a.example", typeA, resolverFails, codeFailure, "", "a.example", maxAttempts},
		{"internal address", "a.example", typeA, resolved("10.0.0.1", "::ffff:127.0.0.1"), codeFailure, "", "a.example", maxAttempts},
		{"internal address among others", "a.example", typeA, resolved("10.0.0.1", "192.0.2.1"), codeSuccess, v4, "a.example", 1},

		{"name of an address", "1.2.0.192.in-addr.ARPA", typePTR, hostname("Host.example"), codeSuccess, encoded("host.example"), "1.2.0.192.in-addr.arpa", 1},
		{"name of an IPv6 address", strings.ToUpper(reverse6), typePTR, hostname("host.example"), codeSuccess, encoded("host.example"), reverse6, 1},
		{"address without a name", "1.2.0.192.in-addr.arpa", typePTR, resolved(), codeNoName, "", "1.2.0.192.in-addr.arpa", 1},
		{"address with an address", "1.2.0.192.in-addr.arpa", typePTR, resolved("192.0.2.1"), codeFailure, "", "1.2.0.192.in-addr.arpa", maxAttempts},
		{"address that is said to be this computer", "1.2.0.192.in-addr.arpa", typePTR, hostname("localhost"), codeNoName, "", "1.2.0.192.in-addr.arpa", 1},
		{"address that is said to be a .onion name", "1.2.0.192.in-addr.arpa", typePTR, hostname("name.onion."), codeNoName, "", "1.2.0.192.in-addr.arpa", 1},
		{"name that is an address", "1.2.0.192.in-addr.arpa", typePTR, hostname("192.0.2.9"), codeNoName, "", "1.2.0.192.in-addr.arpa", 1},
		{"name that is no name", "1.2.0.192.in-addr.arpa", typePTR, hostname("a b\x00"), codeNoName, "", "1.2.0.192.in-addr.arpa", 1},
		{"longer name than there can be", "1.2.0.192.in-addr.arpa", typePTR, hostname(strings.Repeat(strings.Repeat("a", 62)+".", 4) + "aaa"), codeSuccess, "", "1.2.0.192.in-addr.arpa", 1},
		{"name with too long a label", "1.2.0.192.in-addr.arpa", typePTR, hostname(strings.Repeat("a", 64) + ".example"), codeSuccess, "", "1.2.0.192.in-addr.arpa", 1},

		{".onion", onionName, typeA, nil, codeNoName, "", "", 0},
		{".onion, IPv6", "www." + onionName, typeAAAA, nil, codeNoName, "", "", 0},
		{"this computer", "LocalHost", typeA, nil, codeNoName, "", "", 0},
		{"local network", "printer.local", typeAAAA, nil, codeNoName, "", "", 0},
		{"name of an internal address", "1.0.0.10.in-addr.arpa", typePTR, nil, codeNoName, "", "", 0},
		{"name of an internal IPv6 address", "1." + strings.Repeat("0.", 31) + "ip6.arpa", typePTR, nil, codeNoName, "", "", 0},
		{"address in place of a name", "192.0.2.1", typeA, nil, codeBadFormat, "", "", 0},
		{"space", "a b.example", typeA, nil, codeBadFormat, "", "", 0},
		{".onion before a NUL", "name.onion\x00.example", typeA, nil, codeBadFormat, "", "", 0},
		{"no name", "", typeA, nil, codeBadFormat, "", "", 0},
		{"another type", "a.example", typeMX, nil, codeUnsupported, "", "", 0},
		{"mail server of a TLD", "example", typeMX, nil, codeUnsupported, "", "", 0},
		{"HTTPS record", "a.example", typeHTTPS, nil, codeSuccess, "", "", 0},
		{"SVCB record", "_dns.a.example", typeSVCB, nil, codeSuccess, "", "", 0},

		// Another DNS server must not learn these names either, so there must be an answer.
		{"mail server of .onion", onionName, typeMX, nil, codeNoName, "", "", 0},
		{"service of .onion", "_xmpp-client._tcp." + onionName, typeSRV, nil, codeNoName, "", "", 0},
		{"HTTPS record of .onion", onionName, typeHTTPS, nil, codeNoName, "", "", 0},
		{"name of .onion", onionName, typePTR, nil, codeNoName, "", "", 0},
		{"no valid name, but .onion", "a b." + onionName, typeA, nil, codeNoName, "", "", 0},
		{".onion with a search domain", onionName + ".lan.example", typeA, nil, codeNoName, "", "", 0},
		{"mail server of .onion with a search domain", "www." + onionName + ".example", typeMX, nil, codeNoName, "", "", 0},
		{"service in the local network", "My Printer._ipp._tcp.local", typeSRV, nil, codeNoName, "", "", 0},
		{"HTTPS record in the local network", "printer.local", typeHTTPS, nil, codeNoName, "", "", 0},
		{"home network", "nas.Home.Arpa", typeA, nil, codeNoName, "", "", 0},
		{"home network itself", "home.arpa", typeSOA, nil, codeNoName, "", "", 0},
		{"company network", "nas.internal", typeA, nil, codeNoName, "", "", 0},
		{"name without a domain", "printer", typeA, nil, codeNoName, "", "", 0},
		{"internal IPv4 network", "168.192.in-addr.arpa", typeSOA, nil, codeNoName, "", "", 0},
		{"service in an internal IPv4 network", "lb._dns-sd._udp.0.1.168.192.in-addr.arpa", typePTR, nil, codeNoName, "", "", 0},
		{"internal IPv6 network", "0.8.e.f.ip6.arpa", typeSOA, nil, codeNoName, "", "", 0},
		{"network that is partly internal", "0.0.ip6.arpa", typeSOA, nil, codeUnsupported, "", "", 0},
		{"onion as another name", "www.onion.example", typeA, resolved("192.0.2.1"), codeSuccess, v4, "www.onion.example", 1},

		{"name of an address with a zero", "01.2.0.192.in-addr.arpa", typePTR, nil, codeUnsupported, "", "", 0},
		{"name below that of an address", "a.1.2.0.192.in-addr.arpa", typePTR, nil, codeUnsupported, "", "", 0},
		{"name of a name", "a.example", typePTR, nil, codeUnsupported, "", "", 0},
		{"name of a network", "2.0.192.in-addr.arpa", typePTR, nil, codeUnsupported, "", "", 0},
		{"name of an IPv6 network", reverse6[2:], typePTR, nil, codeUnsupported, "", "", 0},
		{"name of a larger IPv6 network", reverse6[4:], typePTR, nil, codeUnsupported, "", "", 0},
	} {
		t.Run(tt.what, func(t *testing.T) {
			n := newFakeNetwork(acceptAll)
			n.resolve = func(int, string) []byte { return tt.answers }
			dns, _ := startDNS(t, n, &Server{})
			name := encoded(tt.name)
			if tt.name == "" {
				name = "\x00"
			}
			question := name + "\x00" + string([]byte{tt.kind}) + "\x00\x01"
			want := "\x00\x07\x81" + string([]byte{0x80 | tt.code}) + "\x00\x01\x00\x00\x00\x00\x00\x00" + question
			if tt.data != "" {
				want = "\x00\x07\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question +
					"\xc0\x0c\x00" + string([]byte{tt.kind}) + "\x00\x01\x00\x00\x00\x3c\x00" + string([]byte{byte(len(tt.data))}) + tt.data
			}
			if got := askDNS(t, dns, dnsMessage(7, name, tt.kind)); got != want {
				t.Errorf("answer %q\nwant   %q", got, want)
			}
			n.mu.Lock()
			defer n.mu.Unlock()
			if len(n.begins) != tt.exits || slices.ContainsFunc(n.begins, func(b begin) bool { return b.target != tt.asked }) {
				t.Errorf("exits were asked %v, want %q from %d", n.begins, tt.asked, tt.exits)
			}
		})
	}
}

// If an exit fails to look up the IPv4 address, but finds an IPv6 address, it answers as if
// there were only that.
func TestDNSAsksAgainForIPv4(t *testing.T) {
	missing := resolved()
	for what, tt := range map[string]struct {
		answers  [][]byte // of the exits, in order
		ip4, ip6 bool     // whether the client has to find an address
	}{
		"next exit finds it":     {[][]byte{resolved("2001:db8::1"), resolved("192.0.2.1")}, true, true},
		"last exit finds it":     {[][]byte{resolved("2001:db8::1"), resolverFails, resolved("192.0.2.1")}, true, true},
		"others find nothing":    {[][]byte{resolved("2001:db8::1"), missing, missing}, false, true},
		"others fail":            {[][]byte{resolverFails, resolved("2001:db8::1"), resolverFails}, false, true},
		"the first finds it":     {[][]byte{resolved("192.0.2.1")}, true, false},
		"internal IPv4 address":  {[][]byte{resolved("2001:db8::1", "10.0.0.1"), resolved("192.0.2.1")}, true, true},
		"there is no such name":  {[][]byte{missing}, false, false},
		"no name, after failure": {[][]byte{resolverFails, missing}, false, false},
	} {
		n := newFakeNetwork(acceptAll)
		n.resolve = func(int, string) []byte { return tt.answers[len(n.begins)-1] }
		s := newServer(t, n, io.Discard)
		r, err := s.ask(t.Context(), lookup{name: "a.example"})
		ip4 := slices.ContainsFunc(r.addrs, netip.Addr.Is4)
		ip6 := slices.ContainsFunc(r.addrs, netip.Addr.Is6)
		if err != nil || ip4 != tt.ip4 || ip6 != tt.ip6 || (r.code == codeNoName) == (ip4 || ip6) {
			t.Errorf("%s: %+v, %v", what, r, err)
		}
		if len(n.begins) != len(tt.answers) {
			t.Errorf("%s: %d exits were asked, want %d", what, len(n.begins), len(tt.answers))
		}
	}
}

// Go's own resolver has to understand the answers.
func TestDNSResolver(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	failed := false
	n.resolve = func(_ int, name string) []byte {
		switch name {
		case "a.example":
			return resolved("192.0.2.1", "2001:db8::1")
		case "1.2.0.192.in-addr.arpa":
			return hostname("a.example")
		case "one-exit-fails.example":
			if !failed {
				failed = true
				return resolverFails
			}
			return resolved("192.0.2.2")
		case "broken.example":
			return resolverFails
		}
		return resolved()
	}
	dns, _ := startDNS(t, n, &Server{})
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", dns)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for want, lookUp := range map[string]func() ([]string, error){
		"[192.0.2.1 2001:db8::1]": func() ([]string, error) { return r.LookupHost(ctx, "a.example.") },
		"[a.example.]":            func() ([]string, error) { return r.LookupAddr(ctx, "192.0.2.1") },
		"[192.0.2.2]":             func() ([]string, error) { return r.LookupHost(ctx, "one-exit-fails.example.") },
	} {
		got, err := lookUp()
		if slices.Sort(got); err != nil || fmt.Sprint(got) != want {
			t.Errorf("found %v, %v; want %s", got, err, want)
		}
	}
	for name, missing := range map[string]bool{"missing.example.": true, "broken.example.": false} {
		_, err := r.LookupNetIP(ctx, "ip", name)
		var failure *net.DNSError
		if !errors.As(err, &failure) || failure.IsNotFound != missing || failure.IsTimeout {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := r.LookupMX(ctx, "a.example."); err == nil {
		t.Error("got mail servers")
	}
}

// What is not a question gets no answer, in particular the UDP packets that a web page can
// make a browser send.
func TestDNSAnswersOnlyQuestions(t *testing.T) {
	good := dnsMessage(9, encoded("a.example"), typeA)
	other := dnsMessage(1, encoded("a.example"), typeA)
	question := other[12:]
	for what, msg := range map[string]string{
		"STUN":              "\x00\x01\x00\x00\x21\x12\xa4\x42" + "aaaaaaaaaaaa",
		"STUN, user name":   "\x00\x01\x00\x2c\x21\x12\xa4\x42" + "aaaaaaaaaaaa" + "\x00\x06\x00\x28" + question,
		"QUIC":              "\xc3\x00\x00\x00\x01\x08" + "bbbbbbbb" + strings.Repeat("\x00", 1186),
		"DTLS":              "\x16\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x30\x01",
		"empty":             "",
		"zeros":             strings.Repeat("\x00", 12),
		"long":              strings.Repeat("a", 9000), // macOS does not send much more
		"answer":            other[:2] + "\x81\x80" + other[4:],
		"no question":       other[:4] + "\x00\x00" + other[6:],
		"two questions":     other[:4] + "\x00\x02" + other[6:] + question,
		"no type and class": other[:len(other)-4],
		"cut off":           other[:len(other)-1],
		"cut in the name":   other[:16],
		"compressed name":   dnsMessage(1, "\xc0\x0c", typeA),
		"label of 64":       dnsMessage(1, "\x40"+strings.Repeat("a", 64)+"\x00", typeA),
		"name of 256":       dnsMessage(1, strings.Repeat("\x3f"+strings.Repeat("a", 63), 3)+"\x3e"+strings.Repeat("a", 62)+"\x00", typeA),
	} {
		t.Run(what, func(t *testing.T) {
			n := newFakeNetwork(acceptAll)
			n.resolve = func(int, string) []byte { return resolved("192.0.2.1") }
			dns, _ := startDNS(t, n, &Server{})
			if answer := askDNS(t, dns, msg, good); answer[1] != 9 {
				t.Errorf("answer %q", answer)
			}
		})
	}
	t.Run("from another computer", func(t *testing.T) {
		d := newDNSServer(&Server{Logger: slog.New(slog.DiscardHandler)}, func(msg []byte, _ netip.AddrPort) {
			t.Errorf("answer %q", msg)
		})
		d.handle(t.Context(), []byte(dnsMessage(1, encoded("name.onion"), typeA)), netip.MustParseAddrPort("192.0.2.1:53"))
	})
}

func TestDNSLongestName(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	n.resolve = func(int, string) []byte { return resolved("192.0.2.1") }
	dns, _ := startDNS(t, n, &Server{})
	name := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61)
	if answer := askDNS(t, dns, dnsMessage(1, encoded(name), typeA)); len(encoded(name)) != 255 || answer[7] != 1 {
		t.Errorf("answer %q for a name of %d bytes", answer, len(encoded(name)))
	}
}

func TestDNSCodeForOtherMessages(t *testing.T) {
	dns, _ := startDNS(t, newFakeNetwork(acceptAll), &Server{})
	good, onion := dnsMessage(9, encoded("a.example"), typeA), dnsMessage(9, encoded("name.onion"), typeA)
	for what, tt := range map[string][2]string{ // and the flags of the answer
		"status request": {good[:2] + "\x10\x00" + good[4:], "\x90\x84"},
		"update":         {good[:2] + "\x28\x00" + good[4:], "\xa8\x84"},
		"dot in a label": {dnsMessage(9, "\x06a.name\x07example\x00", typeA), "\x81\x81"},
		".onion, class":  {onion[:len(onion)-1] + "\x03", "\x81\x83"},
		"another class":  {good[:len(good)-1] + "\x03", "\x81\x84"},
		"more flags":     {good[:2] + "\x07\x7f" + good[4:len(good)-3] + "\x0f\x00\x01", "\x81\x94"},
	} {
		if answer := askDNS(t, dns, tt[0]); answer[2:4] != tt[1] {
			t.Errorf("%s: answer %q, want flags %q", what, answer, tt[1])
		}
	}
}

// dnsTest is a server that no messages arrive at.
type dnsTest struct {
	*dnsServer
	t       *testing.T
	answers chan dnsAnswer
}

type dnsAnswer struct {
	id, code, kind byte
	to             string
}

func newDNSTest(t *testing.T, s *Server) *dnsTest {
	d := &dnsTest{t: t, answers: make(chan dnsAnswer, 2*maxQuestions)}
	d.dnsServer = newDNSServer(s, func(msg []byte, to netip.AddrPort) {
		msg[2] &^= 0x80 // so that it can be read like a question
		q, _ := parseQuestion(msg)
		d.answers <- dnsAnswer{byte(q.id), msg[3] & 0xf, byte(q.kind), to.String()}
	})
	return d
}

// newServer returns a server that uses the fake network and listens nowhere.
func newServer(t *testing.T, n circpool.CircuitBuilder, log io.Writer) *Server {
	pool := circpool.NewPool(n, circpool.PoolConfig{Size: 1, Logger: slog.New(slog.DiscardHandler)})
	t.Cleanup(pool.Close)
	return &Server{
		Assigner: circpool.NewAssigner(pool),
		Logger:   slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
}

// ask has the server handle a question.
func (d *dnsTest) ask(id byte, name string, kind byte, from string) {
	d.handle(d.t.Context(), []byte(dnsMessage(id, encoded(name), kind)), netip.MustParseAddrPort(from))
}

func (d *dnsTest) expect(want dnsAnswer) {
	d.t.Helper()
	select {
	case got := <-d.answers:
		if got != want {
			d.t.Errorf("answer %+v, want %+v", got, want)
		}
	case <-time.After(10 * time.Second):
		d.t.Fatalf("no answer, want %+v", want)
	}
}

// isRunning reports whether a name is being looked up.
func (d *dnsTest) isRunning(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.running[lookup{name: name}] != nil
}

// checkNoneLeft checks that the server has answered or forgotten all questions.
func (d *dnsTest) checkNoneLeft() {
	d.t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.answers) > 0 || d.count != 0 || len(d.running) != 0 {
		d.t.Errorf("%d more answers; %d questions and %d lookups are left", len(d.answers), d.count, len(d.running))
	}
}

// Programs ask for both kinds of addresses at once, and again if there is no answer yet.
func TestDNSQuestionsForOneNameAreJoined(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	asked, answer := make(chan string, 10), make(chan struct{})
	n.resolve = func(_ int, name string) []byte {
		asked <- name
		<-answer
		return resolved("192.0.2.1", "2001:db8::1")
	}
	d := newDNSTest(t, newServer(t, n, io.Discard))

	const a, b = "127.0.0.1:1000", "[::1]:1000"
	d.ask(1, "a.example", typeA, a)
	<-asked
	d.ask(2, "a.example", typeAAAA, a)
	d.ask(1, "a.example", typeA, a) // again
	d.ask(1, "A.example", typeA, a) // spelled in another way, so not the same
	d.ask(1, "a.example", typeA, b)
	d.ask(3, "a.example", typeA, b)
	close(answer)
	for _, want := range []dnsAnswer{{1, 0, typeA, a}, {2, 0, typeAAAA, a}, {1, 0, typeA, a}, {1, 0, typeA, b}, {3, 0, typeA, b}} {
		d.expect(want)
	}
	if len(asked) > 0 {
		t.Errorf("exits were asked for %q as well", <-asked)
	}
	// A connection to such an address needs no warning.
	for _, addr := range []string{"192.0.2.1", "2001:db8::1"} {
		if !d.lookedUp.has(netip.MustParseAddr(addr)) {
			t.Errorf("%s does not count as looked up", addr)
		}
	}
	d.checkNoneLeft()
}

// Names that cannot be looked up must neither block the server nor keep the client busy.
func TestDNSLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNetwork(acceptAll)
		n.ended = make(chan struct{}, 10*maxQuestions)
		n.resolve = func(_ int, name string) []byte {
			if strings.HasPrefix(name, "good") {
				return resolved("192.0.2.1")
			}
			return nil
		}
		var log syncBuffer
		d := newDNSTest(t, newServer(t, n, &log))
		const from = "127.0.0.1:1000"

		for i := range maxQuestions {
			d.ask(1, fmt.Sprintf("bad%d.example", i), typeA, from)
			time.Sleep(time.Millisecond)
		}
		d.ask(2, "good.example", typeA, from)
		synctest.Wait()
		if len(d.answers) > 0 || d.count != maxQuestions || !d.isRunning("bad0.example") {
			t.Errorf("%d answers although all places have just been taken, %d questions", len(d.answers), d.count)
		}

		time.Sleep(settledAfter)
		d.ask(2, "good.example", typeA, from)
		d.expect(dnsAnswer{2, codeSuccess, typeA, from})
		if d.isRunning("bad0.example") || !d.isRunning("bad1.example") {
			t.Error("another lookup was given up than the oldest")
		}
		if synctest.Wait(); len(n.ended) != 1 {
			t.Errorf("%d streams were ended, want that of the oldest lookup", len(n.ended))
		}

		time.Sleep(lookupWindow)
		for range maxQuestions - 1 {
			d.expect(dnsAnswer{1, codeFailure, typeA, from})
		}
		d.checkNoneLeft()
		n.mu.Lock() // The pool may still build one
		built := n.built
		n.mu.Unlock()
		if built > 5 {
			t.Errorf("%d circuits were built", built)
		}
		for _, msg := range []string{"too many DNS questions", "DNS lookup failed"} {
			if strings.Count(log.String(), `level=WARN msg="`+msg) != 1 {
				t.Errorf("want one warning with %q", msg)
			}
		}
	})
}

// A question can take the place of the lookup that it would have joined.
func TestDNSManyQuestionsForOneName(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNetwork(acceptAll)
		var works atomic.Bool
		n.resolve = func(int, string) []byte {
			if works.Load() {
				return resolved("192.0.2.1")
			}
			return nil
		}
		d := newDNSTest(t, newServer(t, n, io.Discard))
		for i := range maxQuestions {
			d.ask(1, "a.example", typeA, fmt.Sprintf("127.0.0.1:%d", 1000+i))
		}
		time.Sleep(settledAfter)
		d.ask(2, "a.example", typeA, "127.0.0.1:1000")
		synctest.Wait() // The old lookup has ended, which must not end the new one
		works.Store(true)
		time.Sleep(10 * time.Second) // until it asks another exit
		d.expect(dnsAnswer{2, codeSuccess, typeA, "127.0.0.1:1000"})
		time.Sleep(lookupWindow)
		d.checkNoneLeft()
	})
}

// Lookups take nothing that a connection needs, and never share its circuit.
func TestDNSAndConnections(t *testing.T) {
	var built atomic.Int64 // exits that refuse some destinations
	n := newFakeNetwork(func(exit int, target string) int {
		if strings.HasPrefix(target, "picky") && exit <= int(built.Load()) {
			return endReasonExitPolicy
		}
		return 0
	})
	n.ended = make(chan struct{}, 10*maxQuestions)
	n.resolve = func(_ int, name string) []byte {
		switch {
		case strings.HasPrefix(name, "good"):
			return resolved("192.0.2.1")
		case strings.HasPrefix(name, "bad"):
			return resolverFails
		}
		return nil
	}
	s := &Server{}
	dns, proxy := startDNS(t, n, s)
	askDNS(t, dns, dnsMessage(1, encoded("good.example"), typeA))
	exit := n.exits("good.example")[0]
	for i := range 40 {
		askDNS(t, dns, dnsMessage(1, encoded(fmt.Sprintf("bad%d.example", i)), typeA))
	}
	d := newDNSTest(t, s)
	for i := range maxQuestions {
		d.ask(1, fmt.Sprintf("slow%d.example", i), typeA, "127.0.0.1:1000")
	}

	for i, auth := range []*login{nil, {"dns", ""}, {"", "dns"}, {"dns", "dns"}} {
		target := fmt.Sprintf("b%d.example", i)
		if _, reply := connect(t, proxy, auth, target, 80); reply != replySuccess {
			t.Fatalf("%v: reply %d", auth, reply)
		}
		if got := n.exits(target + ":80"); got[0] == exit {
			t.Errorf("%v: connection went through exit %d, which looks up names", auth, exit)
		}
	}
	// Now one that needs another circuit than all there are. Only so many can get that.
	n.mu.Lock()
	built.Store(int64(n.built))
	n.mu.Unlock()
	if _, reply := connect(t, proxy, nil, "picky.example", 80); reply != replySuccess {
		t.Errorf("connection that needs another exit: reply %d", reply)
	}
}

// Whatever credentials an application has, it must not get a circuit that looks up names.
func TestDNSIsolationIsForNobodyElse(t *testing.T) {
	const connect5, connect4 = "\x05\x01\x00\x03\x09a.example\x00\x50", "\x04\x01\x00\x50\x00\x00\x00\x01"
	for what, request := range map[string]string{
		"SOCKS5, username":             "\x05\x01\x02\x01\x03dns\x00" + connect5,
		"SOCKS5, password":             "\x05\x01\x02\x01\x00\x03dns" + connect5,
		"SOCKS5, both":                 "\x05\x01\x02\x01\x03dns\x03dns" + connect5,
		"SOCKS5, extended":             "\x05\x01\x02\x01\x09<torS0X>0\x03dns" + connect5,
		"SOCKS4, user ID":              connect4 + "dns\x00a.example\x00",
		"HTTP, Proxy-Authorization":    "CONNECT a.example:80 HTTP/1.1\r\nProxy-Authorization: dns\r\n\r\n",
		"HTTP, Tor-Stream-Isolation":   "CONNECT a.example:80 HTTP/1.1\r\nTor-Stream-Isolation: dns\r\n\r\n",
		"HTTP, X-Tor-Stream-Isolation": "CONNECT a.example:80 HTTP/1.1\r\nX-Tor-Stream-Isolation: dns\r\n\r\n",
		"HTTP, request for a page":     "GET http://a.example/ HTTP/1.1\r\nProxy-Authorization: dns\r\n\r\n",
	} {
		s := &Server{Logger: slog.New(slog.DiscardHandler), Assigner: &circpool.Assigner{}}
		_, target, isolation, err := s.receive(newAppConn(fuzzConn{in: strings.NewReader(request)}))
		if err != nil || target != "a.example:80" {
			t.Errorf("%s: target %q, %v", what, target, err)
		}
		if !strings.Contains(isolation, "dns") || isolation == dnsIsolation {
			t.Errorf("%s: isolation token %q", what, isolation)
		}
	}
}

func TestDNSLogsNoName(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	n.resolve = func(_ int, name string) []byte {
		if name == "secret.example" {
			return resolverFails
		}
		return resolved()
	}
	var log syncBuffer
	d := newDNSTest(t, newServer(t, n, &log))
	for _, name := range []string{"secret.example", "missing.secret.example", "secret.onion", "secret.local", "secret .example"} {
		d.ask(1, name, typeA, "127.0.0.1:1000")
		<-d.answers
	}
	got := log.String()
	if strings.Contains(got, "secret") {
		t.Errorf("there is a name in the log:\n%s", got)
	}
	for _, warning := range []string{`level=WARN msg="DNS lookup failed"`, `level=WARN msg="refused a request" reason="a .onion name`} {
		if !strings.Contains(got, warning) {
			t.Errorf("want %s in the log:\n%s", warning, got)
		}
	}
	if n := strings.Count(got, "level=WARN"); n != 2 {
		t.Errorf("%d warnings:\n%s", n, got)
	}
}

func TestDNSBeforeTheClientIsReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNetwork(acceptAll)
		n.resolve = func(int, string) []byte { return resolved("192.0.2.1") }
		s := newServer(t, n, io.Discard)
		ready := make(chan struct{})
		var waiting atomic.Int32
		s.WaitReady = func() error {
			waiting.Add(1)
			select {
			case <-ready:
				return nil
			case <-time.After(2 * time.Minute):
				return errors.New("the client has not started yet")
			}
		}
		d := newDNSTest(t, s)
		const from = "127.0.0.1:1000"

		// Nobody waits as long as WaitReady does.
		d.ask(1, "a.example", typeA, from)
		time.Sleep(10 * time.Second)
		d.ask(2, "b.example", typeA, from)
		d.ask(3, "name.onion", typeA, from) // needs no exit
		d.expect(dnsAnswer{3, codeNoName, typeA, from})
		time.Sleep(lookupWindow - 10*time.Second)
		synctest.Wait()
		d.expect(dnsAnswer{1, codeFailure, typeA, from})
		time.Sleep(time.Second)
		close(ready)
		d.expect(dnsAnswer{2, codeSuccess, typeA, from})
		if len(d.answers) != 0 || waiting.Load() != 2 || len(n.exits("a.example")) != 0 {
			t.Errorf("%d more answers, %d questions had to wait, exits were asked %v", len(d.answers), waiting.Load(), n.begins)
		}
		d.checkNoneLeft()
		time.Sleep(2 * time.Minute) // for WaitReady
	})
}

func TestDNSLookupEndsWithTheServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNetwork(acceptAll)
		n.resolve = func(int, string) []byte { return nil }
		var log syncBuffer
		d := newDNSTest(t, newServer(t, n, &log))
		ctx, closeServer := context.WithCancel(t.Context())
		d.handle(ctx, []byte(dnsMessage(1, encoded("a.example"), typeA)), netip.MustParseAddrPort("127.0.0.1:1000"))
		synctest.Wait()
		closeServer()
		synctest.Wait()
		if len(n.ended) != 1 || len(d.answers) != 0 || strings.Contains(log.String(), "level=WARN") {
			t.Errorf("%d streams were ended, %d answers, logged:\n%s", len(n.ended), len(d.answers), log.String())
		}
	})
}

func TestDNSCloseBeforeTheClientIsReady(t *testing.T) {
	ready, waiting := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(ready) }) // after startDNS has seen ServeDNS return
	s := &Server{WaitReady: func() error {
		close(waiting)
		<-ready
		return nil
	}}
	dns, _ := startDNS(t, newFakeNetwork(acceptAll), s) // which waits for ServeDNS to return
	conn, err := net.Dial("udp", dns)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte(dnsMessage(1, encoded("a.example"), typeA))); err != nil {
		t.Fatal(err)
	}
	<-waiting
}

func TestDNSClose(t *testing.T) {
	n := newFakeNetwork(acceptAll)
	asked := make(chan struct{}, 1)
	n.resolve = func(int, string) []byte {
		asked <- struct{}{}
		return nil
	}
	s := &Server{}
	dns, _ := startDNS(t, n, s)
	conn, err := net.Dial("udp", dns)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte(dnsMessage(1, encoded("a.example"), typeA))); err != nil {
		t.Fatal(err)
	}
	<-asked
	if err := s.Close(); err != nil {
		t.Error(err)
	}
	select {
	case <-n.ended: // the stream of the lookup
	case <-time.After(10 * time.Second):
		t.Error("the lookup goes on after Close")
	}
}

func TestServeDNSRefuses(t *testing.T) {
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	s := &Server{Logger: slog.New(slog.DiscardHandler)}
	if err := s.ServeDNS(conn); err == nil || errors.Is(err, net.ErrClosed) {
		t.Errorf("at an address that others can reach: %v", err)
	}

	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip("no IPv6")
	}
	defer func() { _ = local.Close() }()
	_ = s.Close()
	if err := s.ServeDNS(local); !errors.Is(err, net.ErrClosed) {
		t.Errorf("after Close: %v", err)
	}
}
