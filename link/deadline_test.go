package link

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

// fakeRelay is what a relay needs for its side of the link handshake.
type fakeRelay struct {
	identity ed25519.PublicKey
	tls      *tls.Config
	cells    []cell.Cell // what it sends in the handshake
}

func newFakeRelay(t *testing.T) *fakeRelay {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	identityPub, identityPriv, _ := ed25519.GenerateKey(rand.Reader)
	signingPub, signingPriv, _ := ed25519.GenerateKey(rand.Reader)
	certs := buildCertsPayload([]certEntry{
		{4, buildTestTorCert(4, 0x01, [32]byte(signingPub), identityPriv)},
		{5, buildTestTorCertNoExtension(5, 0x03, sha256.Sum256(der), signingPriv)},
	})
	return &fakeRelay{
		identity: identityPub,
		tls: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		},
		cells: []cell.Cell{
			cell.NewVersionsCell([]uint16{4, 5}),
			cell.NewVarCell(0, cell.CmdCerts, certs),
			cell.NewVarCell(0, cell.CmdAuthChallenge, make([]byte, 34)),
			cell.NewFixedCell(0, cell.CmdNetInfo),
		},
	}
}

// dialFakeRelay does a real Handshake with a relay on the loopback interface.
// Once the relay's side of the handshake is done, serve runs with its end of the
// connection, which closes when serve returns.
func dialFakeRelay(t *testing.T, serve func(*tls.Conn, *cell.Reader)) *Link {
	t.Helper()
	relay := newFakeRelay(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := ln.Accept()
		_ = ln.Close()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.(*net.TCPConn).SetReadBuffer(4096) // so that it fills up quickly
		tc := tls.Server(conn, relay.tls)
		w, r := cell.NewWriter(tc), cell.NewReader(bufio.NewReader(tc))
		if _, err := r.ReadVersionsCell(); err != nil {
			return
		}
		for _, c := range relay.cells {
			if err := w.WriteCell(c); err != nil {
				return
			}
		}
		if _, err := r.ReadCell(); err != nil { // the client's NETINFO
			return
		}
		serve(tc, r)
	}()

	l, err := Handshake(ln.Addr().String(), newTestLogger())
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// TestRelayThatStopsReadingKillsLink verifies that a relay which keeps the
// connection open but stops reading cannot block senders forever: every write
// fails and the link dies, also if cells are waiting for a circuit to read them.
func TestRelayThatStopsReadingKillsLink(t *testing.T) {
	t.Run("read loop waiting for data", func(t *testing.T) { testStalledRelay(t, 0) })
	t.Run("cells in the queue", func(t *testing.T) { testStalledRelay(t, 40) })
}

// An upload goes on after the network was away for a few minutes, like an open stream on
// which nothing is waiting to be sent.
func TestWriteSurvivesOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, relay := net.Pipe()
		defer func() { _ = relay.Close() }()
		go func() {
			time.Sleep(4 * time.Minute)
			_, _ = relay.Read(make([]byte, 1000))
		}()
		conn := &deadlineConn{Conn: client, timeout: writeTimeout}
		if _, err := conn.Write(make([]byte, 1000)); err != nil {
			t.Errorf("Write: %v", err)
		}
	})
}

// testStalledRelay uses a relay that sends the given number of cells and then
// neither reads nor writes.
func testStalledRelay(t *testing.T, cells int) {
	const circID = 0x80000001
	l := dialFakeRelay(t, func(c *tls.Conn, _ *cell.Reader) {
		for range cells {
			_, _ = c.Write(cell.NewFixedCell(circID, cell.CmdRelay))
		}
		<-t.Context().Done()
	})
	dc := l.conn.NetConn().(*deadlineConn)
	if dc.timeout != writeTimeout {
		t.Fatalf("write timeout after Handshake = %v, want %v", dc.timeout, writeTimeout)
	}
	dc.timeout = 200 * time.Millisecond
	_ = dc.Conn.(*net.TCPConn).SetWriteBuffer(4096) // so that it fills up quickly

	cr, err := l.RegisterCircuit(circID)
	if err != nil {
		t.Fatalf("RegisterCircuit: %v", err)
	}
	l.StartReadLoop()

	const senders = 4
	errs := make(chan error, senders)
	for range senders {
		go func() {
			for {
				if err := l.Writer.WriteCell(cell.NewFixedCell(circID, cell.CmdRelay)); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	timeout := time.After(10 * time.Second)
	for i := range senders {
		select {
		case err := <-errs:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("WriteCell: %v, want a timeout", err)
			}
		case <-timeout:
			t.Fatalf("%d of %d senders still blocked", senders-i, senders)
		}
	}
	select {
	case <-cr.Done: // closed when the read loop exits
	case <-timeout:
		t.Fatal("read loop still running after a write timed out")
	}
	if _, err := l.RegisterCircuit(circID + 1); err == nil {
		t.Fatal("link still accepts circuits after a write timed out")
	}
}

// TestFailedWriteEndsLink verifies that a link takes no more circuits as soon as a write
// on it has failed. Its read loop may notice later, and a request that looks for another
// circuit in the meantime must not get one on the same link.
func TestFailedWriteEndsLink(t *testing.T) {
	l := dialFakeRelay(t, func(c *tls.Conn, _ *cell.Reader) {
		_ = c.NetConn().(*net.TCPConn).SetLinger(0) // so that closing it sends a reset
	})
	// The read loop does not run, so only the write can notice.
	for start := time.Now(); l.Writer.WriteCell(cell.NewFixedCell(0x80000001, cell.CmdRelay)) == nil; {
		if time.Since(start) > 10*time.Second {
			t.Fatal("no write failed after the relay had reset the connection")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-l.LinkDone():
	default:
		t.Error("link still counts as open after a write failed")
	}
	if !l.lost.Load() {
		t.Error("link does not count as lost, though the reset need not have come from the relay")
	}
}

// TestClosedLinkIsNotLost verifies that a write which fails because this end has closed
// the link does not make it count as lost: the relay is told.
func TestClosedLinkIsNotLost(t *testing.T) {
	l := dialFakeRelay(t, func(*tls.Conn, *cell.Reader) { <-t.Context().Done() })
	_ = l.Close()
	if _, err := l.conn.NetConn().Write([]byte("x")); err == nil {
		t.Fatal("write on a closed link worked")
	}
	if l.lost.Load() {
		t.Error("link counts as lost")
	}
}

// TestIdleLinkOutlivesWriteTimeout verifies that the deadline applies to a write
// in progress only, not to an idle link or to its read loop.
func TestIdleLinkOutlivesWriteTimeout(t *testing.T) {
	const circID = 0x80000001
	l := dialFakeRelay(t, func(c *tls.Conn, r *cell.Reader) {
		for { // echo
			got, err := r.ReadCell()
			if err != nil {
				return
			}
			_, _ = c.Write(got)
		}
	})
	const timeout = 500 * time.Millisecond
	l.conn.NetConn().(*deadlineConn).timeout = timeout

	cr, err := l.RegisterCircuit(circID)
	if err != nil {
		t.Fatalf("RegisterCircuit: %v", err)
	}
	l.StartReadLoop()
	for i := range 2 {
		if i > 0 {
			time.Sleep(timeout + timeout/5)
		}
		if err := l.Writer.WriteCell(cell.NewFixedCell(circID, cell.CmdRelay)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		if _, err := cr.ReadCell(); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}
}

// TestExplicitWriteDeadline verifies that a deadline set by a caller, such as
// the one crypto/tls sets while closing, is not replaced by the per-write one,
// and that clearing it brings the per-write one back.
func TestExplicitWriteDeadline(t *testing.T) {
	past := time.Now().Add(-time.Second)
	tests := []struct {
		name    string
		timeout time.Duration
		set     func(c *deadlineConn)
	}{
		{"SetWriteDeadline", time.Hour, func(c *deadlineConn) { _ = c.SetWriteDeadline(past) }},
		{"SetDeadline", time.Hour, func(c *deadlineConn) { _ = c.SetDeadline(past) }},
		{"SetWriteDeadline cleared", 20 * time.Millisecond, func(c *deadlineConn) {
			_ = c.SetWriteDeadline(time.Now().Add(time.Hour))
			_ = c.SetWriteDeadline(time.Time{})
		}},
		{"SetDeadline cleared", 20 * time.Millisecond, func(c *deadlineConn) {
			_ = c.SetDeadline(time.Now().Add(time.Hour))
			_ = c.SetDeadline(time.Time{})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			local, remote := net.Pipe() // nobody reads, so a write blocks
			defer func() { _ = remote.Close() }()
			c := &deadlineConn{Conn: local, timeout: tt.timeout}
			tt.set(c)
			errc := make(chan error, 1)
			go func() { _, err := c.Write([]byte("x")); errc <- err }()
			select {
			case err := <-errc:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("Write: %v, want a timeout", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("write did not time out")
			}
		})
	}
}
