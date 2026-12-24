package link

import (
	"net"
	"syscall"
)

// maxUnsent is how much the system may hold for a link before it has sent it. All else
// waits in the client. There a cell of a quiet circuit is behind one write of a busy one at
// most, while the system sends everything in order. It would hold up to 250 kB for each
// upload, which take 16 seconds on a line with 128 kbit/s. Nobody would wait that long for
// an answer. What is on its way to the relay does not count, so this does not limit the
// speed.
const maxUnsent = 16 << 10

// limitUnsent sets the limit for a new connection.
func limitUnsent(_, _ string, c syscall.RawConn) error {
	const tcpNotSentLowat = 25
	return c.Control(func(fd uintptr) {
		// The link works without the limit too, so an error does not matter.
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotSentLowat, maxUnsent)
	})
}

// beforeSend is only set in programs that are built with the race detector.
var beforeSend func(fd int)

// writeWithin writes p like conn.Write, but keeps to the limit. The system only looks at
// it when it begins a new packet, and it would add up to 64 kB to the last one that is
// waiting. MSG_EOR has each write end its packet.
func writeWithin(conn net.Conn, p []byte) (int, error) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return conn.Write(p)
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return 0, err
	}
	written := 0
	var failed error
	err = raw.Write(func(fd uintptr) bool {
		if beforeSend != nil {
			beforeSend(int(fd))
		}
		for written < len(p) {
			var n int
			n, failed = syscall.SendmsgN(int(fd), p[written:], nil, nil, syscall.MSG_EOR|syscall.MSG_NOSIGNAL)
			switch failed {
			case nil:
				written += n
			case syscall.EINTR:
			case syscall.EAGAIN:
				return false // This is called again when there is room
			default:
				return true
			}
		}
		return true
	})
	if err == nil {
		err = failed
	}
	return written, err
}
