package stream

import (
	"testing"
	"time"
)

// SetBeginTimeout changes how long Begin waits, until the test ends.
func SetBeginTimeout(t *testing.T, d time.Duration) {
	old := beginTimeout
	beginTimeout = d
	t.Cleanup(func() { beginTimeout = old })
}
