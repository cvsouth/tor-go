package socks

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
)

// socketTable is where Linux lists its TCP sockets for IPv4. Other systems have no such file.
var socketTable = "/proc/net/tcp" // Changed by tests

// readSockets reads the table. For the addresses of the two ends of a connection, it tells
// whether a program still has the first end open. If not, the system may go on sending what
// is left. It is empty if there is no table.
func readSockets() map[[2]string]bool {
	table, err := os.ReadFile(socketTable)
	if err != nil {
		return nil
	}
	sockets := make(map[[2]string]bool)
	for line := range strings.Lines(string(table)) {
		// Number, both addresses, state, queues, timer, retransmits, user, timeout, inode. A
		// closed socket has no inode.
		if f := strings.Fields(line); len(f) > 9 {
			sockets[[2]string{f[1], f[2]}] = f[9] != "0"
		}
	}
	return sockets
}

// inTable returns an address as it is written in the table, or "" if it cannot be in it.
func inTable(addr net.Addr) string {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || tcp.IP.To4() == nil {
		return ""
	}
	return fmt.Sprintf("%08X:%04X", binary.NativeEndian.Uint32(tcp.IP.To4()), tcp.Port)
}

// checkSockets finds out from the system which applications have closed their connections. It
// returns the uploads for which the system does not tell: an application can also be on
// another computer or in a container, and then the table does not have its end.
func checkSockets(unknown waits) (untold waits, gone bool) {
	sockets := readSockets()
	untold = make(waits)
	for u, since := range unknown {
		open, ok := sockets[[2]string{inTable(u.conn.RemoteAddr()), inTable(u.conn.LocalAddr())}]
		switch {
		case !ok:
			untold[u] = since
		case !open:
			u.leftBehind()
			gone = true
		}
	}
	return untold, gone
}
