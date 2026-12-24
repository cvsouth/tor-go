package directory

import (
	"compress/zlib"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// fetchTestBridge fetches the descriptor that a bridge of C Tor 0.4.9.18 on a private test
// network has sent, at a time when its certificates are valid.
func fetchTestBridge(t *testing.T, addr string, identity [20]byte, ed25519ID [32]byte) (relay *Relay, err error) {
	t.Helper()
	text, err := os.ReadFile("testdata/bridge-descriptor.txt")
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)))
		circ, bridge := newFakeDirectory(t, func(_ string, w io.Writer) {
			_, _ = io.WriteString(w, "HTTP/1.0 200 OK\r\nContent-Encoding: deflate\r\n\r\n")
			z := zlib.NewWriter(w)
			_, _ = z.Write(text)
			_ = z.Close()
		})
		relay, err = FetchBridgeDescriptor(circ, netip.MustParseAddrPort(addr), identity, ed25519ID, time.Minute)
		if got := bridge.requested(); !slices.Equal(got, []string{"/tor/server/authority.z"}) {
			t.Errorf("requests %q differ from C Tor's", got)
		}
	})
	return relay, err
}

func TestFetchBridgeDescriptor(t *testing.T) {
	var identity [20]byte
	var ed25519ID [32]byte
	_, _ = hex.Decode(identity[:], []byte("668856480EAEFCD2B8A44F4B342EB9A5FCD2AE09"))
	_, _ = hex.Decode(ed25519ID[:], []byte("00A00A486CE54349E6749DC6798E8BB056339F324E53AA6F8FBC006AB03A321E"))

	for _, test := range []struct{ line, ipv4, ipv6 string }{
		{"10.233.0.10:9001", "10.233.0.10:9001", "[fd00:b1d:e9::10]:9001"},
		{"192.0.2.1:443", "192.0.2.1:443", "[fd00:b1d:e9::10]:9001"},
		{"[2001:db8::1]:443", "10.233.0.10:9001", "[2001:db8::1]:443"},
	} {
		r, err := fetchTestBridge(t, test.line, identity, ed25519ID)
		if err != nil {
			t.Fatal(err)
		}
		if ipv4, ipv6 := fmt.Sprintf("%s:%d", r.Address, r.ORPort), netip.AddrPortFrom(r.IPv6, r.IPv6ORPort).String(); ipv4 != test.ipv4 || ipv6 != test.ipv6 {
			t.Errorf("bridge at %s has the addresses %s and %s, want %s and %s", test.line, ipv4, ipv6, test.ipv4, test.ipv6)
		}
		if r.Identity != identity || r.Ed25519ID != ed25519ID || !r.HasEd25519 || !r.HasNtorKey ||
			fmt.Sprintf("%X", r.NtorOnionKey) != "6A5EBF96E3C0F238BD68233C4703D08C3FCDC37EBBD14B2C48037E0E587FCD3D" {
			t.Errorf("keys of the bridge: %+v", r)
		}
		if want := []string{"ed25519:VE5eDE7F+EDfwR0m5vLdw+8TJ5hn0iAojTFlk2jeENg"}; !slices.Equal(r.FamilyIDs, want) {
			t.Errorf("families %q, want %q", r.FamilyIDs, want)
		}
	}

	// The link has proved that the relay at its end is another one.
	for name, id := range map[string]struct {
		rsa     [20]byte
		ed25519 [32]byte
	}{
		"RSA identity":     {[20]byte{1}, ed25519ID},
		"Ed25519 identity": {identity, [32]byte{1}},
		"no identities":    {},
	} {
		_, err := fetchTestBridge(t, "10.233.0.10:9001", id.rsa, id.ed25519)
		if err == nil {
			t.Errorf("%s: accepted the descriptor of another relay", name)
		} else if strings.Contains(err.Error(), "668856") || strings.Contains(err.Error(), "10.233") {
			t.Errorf("%s: the error says which bridge it is: %v", name, err)
		}
	}
}

// TestSlowBridgeDescriptor checks that a bridge that sends its descriptor very slowly cannot make
// the client wait for longer than it says.
func TestSlowBridgeDescriptor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		circ, _ := newFakeDirectory(t, func(_ string, w io.Writer) {
			_, _ = io.WriteString(w, "HTTP/1.0 200 OK\r\n\r\n")
			for range 1000 {
				time.Sleep(time.Second)
				_, _ = io.WriteString(w, "x")
			}
		})
		start := time.Now()
		_, err := FetchBridgeDescriptor(circ, netip.MustParseAddrPort("192.0.2.1:443"), [20]byte{}, [32]byte{}, 45*time.Second)
		if took := time.Since(start); !errors.Is(err, errFetchTimeout) || took != 45*time.Second {
			t.Errorf("the client gave up after %v with %v, want 45 s", took, err)
		}
	})
}
