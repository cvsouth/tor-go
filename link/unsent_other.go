//go:build !linux

package link

import (
	"net"
	"syscall"
)

// limitUnsent and writeWithin limit on Linux how much the system holds for a link before
// it has sent it. Here it holds as much as it likes.
func limitUnsent(_, _ string, _ syscall.RawConn) error { return nil }

func writeWithin(conn net.Conn, p []byte) (int, error) { return conn.Write(p) }
