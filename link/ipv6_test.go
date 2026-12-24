package link

import (
	"bytes"
	"net"
	"net/netip"
	"testing"

	"github.com/cvsouth/tor-go/cell"
)

// TestHandshakeOverIPv6 connects to a relay at an IPv6 address, and checks that the
// client tells the relay that address, as C Tor does.
func TestHandshakeOverIPv6(t *testing.T) {
	const addr = "[2001:db8::1]:9001"
	relay := newFakeRelay(t)
	netinfo := make(chan cell.Cell, 1)
	dial := line{}.dial(func(conn net.Conn) {
		netinfo <- relay.accept(conn)
		waitForClose(conn)
	})
	links := &Links{Dial: func(got string) (net.Conn, error) {
		if got != addr {
			t.Errorf("client connects to %s, want %s", got, addr)
		}
		return dial(got)
	}}

	share, err := links.Get(Relay{Addr: addr, Ed25519ID: [32]byte(relay.identity)}, newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = share.Link.Close() }()
	want := buildNetInfo(netip.MustParseAddrPort(addr).Addr())
	if got := <-netinfo; !bytes.Equal(got, want) {
		t.Errorf("client sent %x, want %x", got, want)
	}
}
