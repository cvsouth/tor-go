// Package warnlimit keeps a warning about something that goes wrong all the time from
// filling the log.
package warnlimit

import (
	"sync"
	"time"
)

// interval is how long a reason is not logged again.
const interval = time.Minute

// Limit decides which warnings to log. The zero value is ready for use.
type Limit struct {
	mu     sync.Mutex
	logged map[string]time.Time // when each reason was last logged, for up to interval
}

// Allow reports whether to log a warning with this reason now: if it is a new one, or
// was last logged a minute ago or longer. The reason must not contain anything that
// differs each time, such as an address.
func (l *Limit) Allow(reason string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for r, at := range l.logged {
		if now.Sub(at) >= interval {
			delete(l.logged, r)
		}
	}
	if _, recent := l.logged[reason]; recent {
		return false
	}
	if l.logged == nil {
		l.logged = make(map[string]time.Time)
	}
	l.logged[reason] = now
	return true
}
