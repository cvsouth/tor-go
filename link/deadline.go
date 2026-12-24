package link

import (
	"cmp"
	"errors"
	"fmt"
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

const (
	// handshakeTimeout is for the whole handshake after the connection was accepted.
	handshakeTimeout = 30 * time.Second
	// answerTimeout is how long a relay may send nothing at all during the handshake,
	// where each step needs an answer. The time that it took to connect is added, as an
	// answer takes that long too: it can be seconds on a slow line that is busy. It is
	// the same as the timeout for connecting.
	answerTimeout = 10 * time.Second
	// lateRead is how long a read may take if it was made too late.
	lateRead = time.Second
)

// deadlineConn is the TCP connection underneath a link's TLS connection. It
// gives every write its own deadline, so that a relay which keeps the
// connection open but stops reading cannot block senders forever. During the
// handshake, so has every read, for relays that accept connections but do not answer.
//
// It sits below TLS because crypto/tls also writes by itself, from Read (key
// updates) and Close (close_notify). TLS lets one of these writes through at a
// time, so senders waiting their turn do not extend the deadline of a stuck one.
type deadlineConn struct {
	net.Conn
	timeout time.Duration
	onError func(error) // called when a write fails; set before the link is shared

	mu       sync.Mutex // orders changes of explicit with the deadline on Conn
	explicit bool       // a caller's own write deadline is in force

	handshakeEnd time.Time     // when the handshake has to be done; zero after it
	answer       time.Duration // limit for each read until then
}

// startHandshake sets the deadlines for the handshake. It takes the time that it took to
// connect, and Relay.HandshakeTimeout.
func (c *deadlineConn) startHandshake(connecting, limit time.Duration) {
	c.answer = answerTimeout + connecting
	if limit > 0 {
		c.answer = limit
	}
	c.handshakeEnd = time.Now().Add(cmp.Or(limit, handshakeTimeout))
	_ = c.SetDeadline(c.handshakeEnd)
}

// endHandshake clears the deadlines of startHandshake.
func (c *deadlineConn) endHandshake() {
	c.handshakeEnd = time.Time{}
	_ = c.SetDeadline(time.Time{})
}

// Read reads into p.
func (c *deadlineConn) Read(p []byte) (int, error) {
	if c.handshakeEnd.IsZero() {
		return c.Conn.Read(p)
	}
	n, err := c.readWithin(c.answer, p)
	if errors.Is(err, os.ErrDeadlineExceeded) && time.Now().Before(c.handshakeEnd) {
		// If this computer was too busy to read in time, the answer may be there.
		if n, err = c.readWithin(lateRead, p); errors.Is(err, os.ErrDeadlineExceeded) {
			err = fmt.Errorf("relay sent nothing for %v: %w", (c.answer + lateRead).Round(time.Second), err)
		}
	}
	return n, err
}

func (c *deadlineConn) readWithin(d time.Duration, p []byte) (int, error) {
	deadline := time.Now().Add(d)
	if deadline.After(c.handshakeEnd) {
		deadline = c.handshakeEnd
	}
	_ = c.SetReadDeadline(deadline)
	return c.Conn.Read(p)
}

// Write writes p. A TLS connection is unusable after a write has failed, so that
// closes the connection, which also ends the link's read loop.
func (c *deadlineConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if !c.explicit {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.timeout))
	}
	c.mu.Unlock()

	n, err := writeWithin(c.Conn, p)
	if err != nil {
		_ = c.Close()
		if c.onError != nil {
			c.onError(err)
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
