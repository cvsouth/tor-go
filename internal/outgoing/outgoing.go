// Package outgoing makes the connections to other computers. All code in this module that
// needs one has to use TCP for it; a test looks for other ways. So there is one place that
// decides what the client connects to. With bridges that matters: a connection to anything
// else would show that somebody uses Tor.
package outgoing

import (
	"net"
	"sync/atomic"
)

// Func connects to addr, an IP address with a port. d has the options for that.
type Func func(d *net.Dialer, addr string) (net.Conn, error)

var replacement atomic.Pointer[Func]

// Replace has f make all connections from now on, until restore is called.
func Replace(f Func) (restore func()) {
	old := replacement.Swap(&f)
	return func() { replacement.Store(old) }
}

// TCP connects to addr, an IP address with a port.
func TCP(d *net.Dialer, addr string) (net.Conn, error) {
	if f := replacement.Load(); f != nil {
		return (*f)(d, addr)
	}
	return d.Dial("tcp", addr)
}
