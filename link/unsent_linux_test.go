package link

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// What the relay cannot take yet has to wait in the client, except for a little.
func TestSystemHoldsLittle(t *testing.T) {
	const siocOutQNSD = 0x894B // how much is not sent yet
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	conn, err := dialTCP(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	// Nobody reads, so some of this soon has to wait. The sizes are those of the TLS
	// records with 8 cells and with 1.
	link := &deadlineConn{Conn: conn, timeout: 200 * time.Millisecond}
	unsent, written := int32(0), 0
	for i := 0; err == nil; i++ {
		var n int
		n, err = link.Write(make([]byte, []int{4134, 536}[i%2]))
		written += n
		raw, rawErr := conn.(*net.TCPConn).SyscallConn()
		if rawErr != nil {
			t.Fatal(rawErr)
		}
		_ = raw.Control(func(fd uintptr) {
			var now int32
			_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, siocOutQNSD, uintptr(unsafe.Pointer(&now)))
			unsent = max(unsent, now)
		})
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Write: %v, want a timeout", err)
	}
	if unsent < maxUnsent/2 || unsent > maxUnsent+4134 {
		t.Errorf("the system held up to %d bytes that it had not sent, want about %d", unsent, maxUnsent)
	}
	// All that was written arrives, also from a write that did not fit in at once.
	relay, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relay.Close() }()
	_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1<<16)
	for got := 0; got < written; {
		n, err := relay.Read(buf)
		if err != nil {
			t.Fatalf("Read after %d of %d bytes: %v", got, written, err)
		}
		got += n
	}
}
