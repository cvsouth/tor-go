package bridge

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

const fingerprint = "0123456789ABCDEF0123456789abcdef01234567"

func TestParse(t *testing.T) {
	long := strings.Repeat("x", 506) // with "url=" as long as it may be
	for name, test := range map[string]struct {
		line        string
		transport   string
		addr        string
		fingerprint string
		args        string // as the transport gets them
	}{
		"plain":                       {"192.0.2.1:9001 " + fingerprint, "", "192.0.2.1:9001", fingerprint, ""},
		"without a fingerprint":       {"192.0.2.1:9001", "", "192.0.2.1:9001", "", ""},
		"IPv6":                        {"[2001:db8::1]:9001 " + fingerprint, "", "[2001:db8::1]:9001", fingerprint, ""},
		"without a port":              {"192.0.2.1 " + fingerprint, "", "192.0.2.1:443", fingerprint, ""},
		"IPv6 without a port":         {"[2001:db8::1]", "", "[2001:db8::1]:443", "", ""},
		"IPv6 without brackets":       {"2001:db8::1", "", "[2001:db8::1]:443", "", ""},
		"IPv4 written as IPv6":        {"[::ffff:192.0.2.1]:9001", "", "192.0.2.1:9001", "", ""},
		"fingerprint in groups":       {"192.0.2.1:9001 0123 4567 89AB CDEF 0123  4567 89ab cdef 0123 4567", "", "192.0.2.1:9001", fingerprint, ""},
		"spaces, tabs and line end":   {" \t192.0.2.1:9001\t " + fingerprint + "\r\n", "", "192.0.2.1:9001", fingerprint, ""},
		"from a torrc":                {"Bridge 192.0.2.1:9001", "", "192.0.2.1:9001", "", ""},
		"transport, from a torrc":     {"bridge obfs4 192.0.2.1:9001", "obfs4", "192.0.2.1:9001", "", ""},
		"transport":                   {"obfs4 192.0.2.1:9001 " + fingerprint + " cert=ab/c+d== iat-mode=0", "obfs4", "192.0.2.1:9001", fingerprint, "cert=ab/c+d==;iat-mode=0"},
		"transport, no arguments":     {"meek_lite 192.0.2.1:9001 " + fingerprint, "meek_lite", "192.0.2.1:9001", fingerprint, ""},
		"transport, no fingerprint":   {"obfs4 [2001:db8::1]:9001 cert=x iat-mode=0", "obfs4", "[2001:db8::1]:9001", "", "cert=x;iat-mode=0"},
		"transport named like hex":    {"abc123 192.0.2.1:9001", "abc123", "192.0.2.1:9001", "", ""},
		"arguments to be escaped":     {`x 192.0.2.1:9001 a=;\ b=`, "x", "192.0.2.1:9001", "", `a=\;\\;b=`},
		"longest arguments":           {"x 192.0.2.1:9001 url=" + long, "x", "192.0.2.1:9001", "", "url=" + long},
		"fingerprint of only zeroes":  {"192.0.2.1:9001 " + strings.Repeat("0", 40), "", "192.0.2.1:9001", "", ""},
		"quotes from pt_config.json":  {`    "obfs4 192.0.2.1:9001 ` + fingerprint + ` cert=x iat-mode=0",` + "\r", "obfs4", "192.0.2.1:9001", fingerprint, "cert=x;iat-mode=0"},
		"quotes, last line":           {`'192.0.2.1:9001'`, "", "192.0.2.1:9001", "", ""},
		"transport in capitals":       {"OBFS4 192.0.2.1:9001", "obfs4", "192.0.2.1:9001", "", ""},
		"dummy address for snowflake": {"snowflake 0.0.3.0:1 url=https://example.com/", "snowflake", "0.0.3.0:1", "", "url=https://example.com/"},
	} {
		b, err := Parse(test.line)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var identity [20]byte
		_, _ = hex.Decode(identity[:], []byte(test.fingerprint))
		if b.Transport != test.transport || b.Addr != netip.MustParseAddrPort(test.addr) || b.Identity != identity || b.EncodedArgs() != test.args {
			t.Errorf("%s: got %q, %v, %x, %q", name, b.Transport, b.Addr, b.Identity, b.EncodedArgs())
		}
	}
}

// TestParseErrors also checks that an error does not tell what is in the line, because
// errors end up in logs, which people publish.
func TestParseErrors(t *testing.T) {
	for name, line := range map[string]string{
		"empty":                       "",
		"only a transport":            "obfs4",
		"only the word Bridge":        "Bridge",
		"port 0":                      "192.0.2.77:0",
		"port too high":               "192.0.2.77:65536",
		"no port after the colon":     "192.0.2.77:",
		"name instead of an address":  "bridge.example.com:9001",
		"IPv6 with a zone":            "[fe80::77%eth0]:9001",
		"short fingerprint":           "192.0.2.77:9001 " + fingerprint[1:],
		"long fingerprint":            "192.0.2.77:9001 " + fingerprint + "0",
		"fingerprint that is not hex": "192.0.2.77:9001 x" + fingerprint[1:],
		"arguments but no transport":  "192.0.2.77:9001 " + fingerprint + " cert=secret77",
		"two fingerprints":            "obfs4 192.0.2.77:9001 " + fingerprint + " " + fingerprint,
		"argument without a key":      "obfs4 192.0.2.77:9001 " + fingerprint + " =secret77",
		"argument without =":          "obfs4 192.0.2.77:9001 cert=x secret77",
		"arguments too long":          "obfs4 192.0.2.77:9001 cert=" + strings.Repeat("secret77", 64),
		"too long once escaped":       "obfs4 192.0.2.77:9001 cert=" + strings.Repeat(";", 255),
	} {
		b, err := Parse(line)
		if err == nil {
			t.Errorf("%s: accepted as %v:%x:%s", name, b.Addr, b.Identity, b.EncodedArgs())
			continue
		}
		for _, secret := range []string{"77", fingerprint[1:10], "example"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error has a part of the line: %v", name, err)
			}
		}
	}
}

func TestParseList(t *testing.T) {
	lines, err := ParseList("\ufeff192.0.2.1:9001\r\n\r\n  # obfs4 192.0.2.2:9001\r\n\tobfs4 192.0.2.3:9001 cert=x\r\nBridge 192.0.2.4:9001")
	var addrs []string
	for _, b := range lines {
		addrs = append(addrs, b.Transport+" "+b.Addr.String())
	}
	if want := []string{" 192.0.2.1:9001", "obfs4 192.0.2.3:9001", " 192.0.2.4:9001"}; err != nil || !slices.Equal(addrs, want) {
		t.Errorf("got %q, %v; want %q", addrs, err, want)
	}

	_, err = ParseList("192.0.2.1:9001\n\nUseBridges 1\n")
	if err == nil || !strings.HasPrefix(err.Error(), "line 3: ") {
		t.Errorf("wrong line 3: error is %v", err)
	}
	if lines, err := ParseList("# none\n\n"); err != nil || lines != nil {
		t.Errorf("file without bridges: got %d, %v", len(lines), err)
	}
}

// TestLineIsSecret puts a line into everything that a log can be written with.
func TestLineIsSecret(t *testing.T) {
	b, err := Parse("obfs4 192.0.2.77:9001 " + fingerprint + " cert=secret")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for _, value := range []any{b, &b, []Line{b}, struct{ B Line }{b}} {
			fmt.Fprintf(&out, verb+"\n", value)
		}
	}
	options := &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{} // Its digits can be those of a secret by chance
		}
		return a
	}}
	for _, handler := range []slog.Handler{slog.NewJSONHandler(&out, options), slog.NewTextHandler(&out, options)} {
		slog.New(handler).Info("bridge", "line", b, "pointer", &b, "list", []Line{b}, "struct", struct{ B Line }{b})
	}
	for _, secret := range []string{"77", "4d", "9001", "9,1", "2329", fingerprint[:4], "1,35,69", "secret", "736563", "obfs4"} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("%q is in:\n%s", secret, &out)
		}
	}
	if !strings.Contains(out.String(), "[bridge]") {
		t.Errorf("nothing was logged:\n%s", &out)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("obfs4 192.0.2.1:9001 " + fingerprint + ` cert=x a=;\`)
	f.Add("[2001:db8::1]:9001 " + fingerprint)
	f.Add("Bridge 2001:db8::1")
	f.Add("Bridge Bridge 8::")
	f.Add("snowflake 192.0.2.3:80 url=https://example.com/ ice=stun:example.com:3478")
	f.Fuzz(func(t *testing.T, line string) {
		b, err := Parse(line)
		if err != nil {
			return
		}
		if !b.Addr.IsValid() || b.Addr.Port() == 0 || len(b.EncodedArgs()) > maxEncodedArgs {
			t.Fatalf("%q: accepted address %v and %d bytes of arguments", line, b.Addr, len(b.EncodedArgs()))
		}
		// The line written out again means the same.
		again, err := Parse(fmt.Sprintf("%s %s %x %s", b.Transport, b.Addr, b.Identity, strings.Join(b.Args, " ")))
		if err != nil || again.Transport != b.Transport || again.Addr != b.Addr || again.Identity != b.Identity || !slices.Equal(again.Args, b.Args) {
			t.Fatalf("%q: got %q %v %x %q and then %q %v %x %q, %v", line, b.Transport, b.Addr, b.Identity, b.Args,
				again.Transport, again.Addr, again.Identity, again.Args, err)
		}
	})
}
