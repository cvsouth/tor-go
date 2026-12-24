package link

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// writeTimeout is how long one write to a relay may block before the link is
// treated as dead. A write only blocks while the system holds as much as it may
// (see limitUnsent), and it resumes once part of that has been sent. So this is a
// limit on making no progress at all, not on how long a transfer takes. It leaves
// uploads time for outages that TCP recovers from. If somebody waits for an answer
// meanwhile, the link is closed earlier (see deadAfter).
const writeTimeout = 5 * time.Minute

// deadlineConn is the TCP connection underneath a link's TLS connection. It
// gives every write its own deadline, so that a relay which keeps the
// connection open but stops reading cannot block senders forever.
//
// It sits below TLS because crypto/tls also writes by itself, from Read (key
// updates) and Close (close_notify). TLS lets one of these writes through at a
// time, so senders waiting their turn do not extend the deadline of a stuck one.
type deadlineConn struct {
	net.Conn
	timeout   time.Duration
	onTimeout func() // called when a write times out; set before the link is shared

	mu       sync.Mutex // orders changes of explicit with the deadline on Conn
	explicit bool       // a caller's own write deadline is in force
}

// Write writes p. A TLS connection is unusable after a write has timed out, so
// a timeout closes the connection, which also ends the link's read loop.
func (c *deadlineConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if !c.explicit {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.timeout))
	}
	c.mu.Unlock()

	n, err := writeWithin(c.Conn, p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		_ = c.Close()
		if c.onTimeout != nil {
			c.onTimeout()
		}
	}
	return n, err
}

// SetDeadline sets the read and write deadlines. A non-zero write deadline
// replaces the per-write one until it is cleared.
func (c *deadlineConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.explicit = !t.IsZero()
	return c.Conn.SetDeadline(t)
}

// SetWriteDeadline sets the write deadline. A non-zero deadline replaces the
// per-write one until it is cleared.
func (c *deadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.explicit = !t.IsZero()
	return c.Conn.SetWriteDeadline(t)
}
