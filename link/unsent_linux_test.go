package link

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// connect returns both ends of a connection that was opened like one to a relay.
func connect(t *testing.T) (client, relay net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if client, err = dialTCP(l.Addr().String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if relay, err = l.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	return client, relay
}

// What the relay cannot take yet has to wait in the client, except for a little.
func TestSystemHoldsLittle(t *testing.T) {
	const siocOutQNSD = 0x894B // how much is not sent yet
	conn, _ := connect(t)
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}

	// Nobody reads, so some of this soon has to wait. The sizes are those of the TLS
	// records with 8 cells and with 1.
	link := &deadlineConn{Conn: conn, timeout: 200 * time.Millisecond}
	unsent := int32(0)
	for i := 0; err == nil; i++ {
		_ = raw.Control(func(fd uintptr) {
			var now int32
			_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, siocOutQNSD, uintptr(unsafe.Pointer(&now)))
			unsent = max(unsent, now)
		})
		_, err = link.Write(make([]byte, []int{4134, 536}[i%2]))
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Write: %v, want a timeout", err)
	}
	if unsent < maxUnsent/2 || unsent > maxUnsent+4134 {
		t.Errorf("the system held up to %d bytes that it had not sent, want about %d", unsent, maxUnsent)
	}
}

// A write that the system only takes in parts is complete all the same.
func TestLargeWriteIsComplete(t *testing.T) {
	conn, relay := connect(t)
	data := make([]byte, 1<<20)
	for i := range data {
		data[i] = byte(i % 251)
	}
	go func() {
		if n, err := writeWithin(conn, data); n != len(data) || err != nil {
			t.Errorf("wrote %d of %d bytes, %v", n, len(data), err)
		}
		_ = conn.Close()
	}()
	_ = relay.SetReadDeadline(time.Now().Add(10 * time.Second))
	if got, err := io.ReadAll(relay); !bytes.Equal(got, data) || err != nil {
		t.Errorf("read %d of %d bytes or the wrong ones, %v", len(got), len(data), err)
	}
}
