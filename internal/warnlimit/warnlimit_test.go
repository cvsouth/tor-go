package warnlimit

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

func TestLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l Limit
		allowed := map[string]int{}
		for second := range 10 * 60 { // two reasons in turn, and one that comes later
			reasons := []string{"refused", "timeout"}
			if second >= 90 {
				reasons = append(reasons, "disk full")
			}
			for _, reason := range reasons {
				if l.Allow(reason) {
					allowed[reason]++
				}
			}
			if second == 90 && allowed["disk full"] != 1 {
				t.Error("a new reason was not logged at once")
			}
			time.Sleep(time.Second)
		}
		if allowed["refused"] != 10 || allowed["timeout"] != 10 || allowed["disk full"] != 9 {
			t.Errorf("logged %v in 10 minutes, want each once a minute", allowed)
		}
	})
}

func TestLimitForgets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l Limit
		for i := range 1000 {
			l.Allow(fmt.Sprint(i))
			time.Sleep(time.Second)
		}
		if n := len(l.logged); n > 61 {
			t.Errorf("remembers %d reasons", n)
		}
	})
}
