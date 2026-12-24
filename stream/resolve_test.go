package stream_test

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/stream"
)

// answer returns one of the answers in a RESOLVED message.
func answer(kind byte, value string) []byte {
	return slices.Concat([]byte{kind, byte(len(value))}, []byte(value), []byte{0, 0, 0, 60})
}

func TestResolve(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	ipv4, ipv6 := answer(4, string(v4.AsSlice())), answer(6, string(v6.AsSlice()))
	for name, tc := range map[string]struct {
		cmd    uint8 // of the answer; RESOLVED if 0
		body   []byte
		want   []netip.Addr
		reason uint8 // in the EndError
	}{
		"IPv4":              {body: ipv4, want: []netip.Addr{v4}},
		"IPv6":              {body: ipv6, want: []netip.Addr{v6}},
		"both":              {body: slices.Concat(ipv4, ipv6), want: []netip.Addr{v4, v6}},
		"with another type": {body: slices.Concat(answer(0, "a.example"), answer(9, ""), ipv4), want: []netip.Addr{v4}},
		"transient error":   {body: answer(0xF0, "Error resolving hostname"), reason: 2},
		"permanent error":   {body: answer(0xF1, ""), reason: 2},
		"no answers":        {reason: 2},
		"only a host name":  {body: answer(0, "a.example"), reason: 2},
		"END":               {cmd: circuit.RelayEnd, body: []byte{4}, reason: 4},
		"address too long":  {body: answer(4, "12345"), reason: 2},
		"cut in the value":  {body: ipv4[:5]},
		"cut in the TTL":    {body: ipv4[:9]},
		"cut in the header": {body: slices.Concat(ipv4, []byte{4})},
		"CONNECTED":         {cmd: circuit.RelayConnected},
	} {
		t.Run(name, func(t *testing.T) {
			c, fc := openCircuit(t)
			go func() {
				m := fc.next(t, circuit.RelayResolve)
				if string(m.data) != "www.example.com\x00" {
					t.Errorf("relay was asked for %q", m.data)
				}
				cmd := tc.cmd
				if cmd == 0 {
					cmd = circuit.RelayResolved
				}
				fc.send(exit, cmd, m.streamID, tc.body)
			}()
			var got []netip.Addr
			err := within(t, "Resolve", func() (err error) {
				got, err = stream.Resolve(c, "www.example.com")
				return err
			})
			if !slices.Equal(got, tc.want) || (err == nil) != (tc.want != nil) {
				t.Errorf("Resolve = %v, %v; want %v", got, err, tc.want)
			}
			var end *stream.EndError
			if errors.As(err, &end) != (tc.reason != 0) || end != nil && end.Reason != tc.reason {
				t.Errorf("error is %v, want reason %d", err, tc.reason)
			}
			if n := c.StreamCount(); n != 0 {
				t.Errorf("%d streams are left", n)
			}
			if tc.cmd == circuit.RelayConnected {
				return // The relay believes that there is a stream, so it gets an END
			}
			// There is no stream that would have to be closed.
			begin(t, c)
			if m := <-fc.msgs; m.cmd != circuit.RelayBegin {
				t.Errorf("relay got command %d after its answer", m.cmd)
			}
		})
	}
}

// Only one kind of failure means that there is no such name.
func TestErrNotFound(t *testing.T) {
	for name, tc := range map[string]struct {
		cmd  uint8
		body []byte
		want bool
	}{
		"permanent error": {circuit.RelayResolved, answer(0xF1, ""), true},
		"transient error": {circuit.RelayResolved, answer(0xF0, ""), false},
		"no answers":      {circuit.RelayResolved, nil, false},
		"END":             {circuit.RelayEnd, []byte{2}, false},
	} {
		c, fc := openCircuit(t)
		go func() { fc.send(exit, tc.cmd, fc.next(t, circuit.RelayResolve).streamID, tc.body) }()
		err := within(t, "Resolve", func() error { _, err := stream.Resolve(c, "www.example.com"); return err })
		if err == nil || errors.Is(err, stream.ErrNotFound) != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestResolvePTR(t *testing.T) {
	for _, tc := range []struct {
		addr, asked string
		body        []byte
		want        string // an error if empty
		reason      uint8  // in the EndError
	}{
		{"192.0.2.1", "1.2.0.192.in-addr.arpa", answer(0, "a.example"), "a.example", 0},
		{"::ffff:192.0.2.1", "1.2.0.192.in-addr.arpa", answer(0, "a.example"), "a.example", 0},
		{"2001:db8::1f", "f.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
			slices.Concat(answer(4, "\xc0\x00\x02\x01"), answer(0, "a.example"), answer(0, "b.example")), "a.example", 0},
		{"192.0.2.1", "1.2.0.192.in-addr.arpa", answer(4, "\xc0\x00\x02\x01"), "", 2},
		{"192.0.2.1", "1.2.0.192.in-addr.arpa", answer(0xF1, ""), "", 2},
	} {
		c, fc := openCircuit(t)
		go func() {
			m := fc.next(t, circuit.RelayResolve)
			if string(m.data) != tc.asked+"\x00" {
				t.Errorf("%s: relay was asked for %q", tc.addr, m.data)
			}
			fc.send(exit, circuit.RelayResolved, m.streamID, tc.body)
		}()
		var got string
		err := within(t, "ResolvePTRContext", func() (err error) {
			got, err = stream.ResolvePTRContext(t.Context(), c, netip.MustParseAddr(tc.addr))
			return err
		})
		var end *stream.EndError
		if got != tc.want || (err == nil) != (tc.want != "") || errors.As(err, &end) && end.Reason != tc.reason {
			t.Errorf("%s: %q, %v; want %q", tc.addr, got, err, tc.want)
		}
	}
}

func TestResolveSendsNoOnionName(t *testing.T) {
	c, fc := openCircuit(t)
	for _, name := range []string{"name.onion", "www.Name.ONION.", "name.onion\x00.example", "a.example\x00", strings.Repeat("a", 600)} {
		err := within(t, "Resolve", func() error { _, err := stream.Resolve(c, name); return err })
		if err == nil {
			t.Errorf("Resolve(%.20q) succeeded", name)
		}
	}
	if n := c.StreamCount(); n != 0 {
		t.Errorf("%d streams are left", n)
	}
	begin(t, c)
	if m := <-fc.msgs; m.cmd != circuit.RelayBegin {
		t.Errorf("relay got command %d with %q", m.cmd, m.data)
	}
}
