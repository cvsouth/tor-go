package main

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

// attempts runs startUp until the given number of attempts has failed and one more
// succeeds. It returns when each was made, counted from the first.
func attempts(failures int, clock func() time.Time, online func() bool) []time.Duration {
	start := time.Now()
	var made []time.Duration
	startUp(func() error {
		made = append(made, time.Since(start))
		if len(made) <= failures {
			return errors.New("no luck")
		}
		return nil
	}, clock, online)
	return made
}

// TestStartUpBacksOff verifies that a client that cannot start keeps trying, and
// that it waits longer and longer, so that it does not flood the authorities.
func TestStartUpBacksOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		made := attempts(100, timeOfDay, func() bool { return true })
		if len(made) != 101 {
			t.Fatalf("%d attempts, want 101", len(made))
		}
		upper := minRefreshRetry + time.Second
		var last time.Duration
		for i := range made[1:] {
			wait := made[i+1] - made[i]
			if wait < minRefreshRetry || wait > min(upper, maxRefreshRetry) {
				t.Errorf("wait %d is %v, want %v to %v", i, wait, minRefreshRetry, min(upper, maxRefreshRetry))
			}
			upper = max(minRefreshRetry+time.Second, wait*3)
			last = max(last, wait)
		}
		if last < 10*time.Minute {
			t.Errorf("the longest wait is %v, so the waits do not grow", last)
		}
	})
}

// TestStartUpWaitsForNetwork verifies that the client starts soon after the network
// connection comes up, however long that takes, and that the attempts it made
// without one do not make it wait longer afterwards.
func TestStartUpWaitsForNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const up = 5*time.Hour + 7*time.Minute
		start := time.Now()
		online := func() bool { return time.Since(start) >= up }
		made := attempts(20, timeOfDay, online)

		first := slices.IndexFunc(made, func(at time.Duration) bool { return at >= up })
		if first < 0 || made[first] > up+changeCheckInterval {
			t.Fatalf("attempts at %v, want one within %v of %v", made, changeCheckInterval, up)
		}
		if limit := int(up/maxRefreshRetry) + 1; first > limit {
			t.Errorf("%d attempts without a network, want at most %d", first, limit)
		}
		if wait := made[first+1] - made[first]; wait > minRefreshRetry+time.Second {
			t.Errorf("waited %v after the first attempt with a network, want about %v", wait, minRefreshRetry)
		}
	})
}

// TestStartUpNoticesClock verifies that the client tries again soon after the clock
// is set, in either direction, but not because of a small correction.
func TestStartUpNoticesClock(t *testing.T) {
	for _, tc := range []struct {
		set    time.Duration
		notice bool
	}{
		{26 * time.Hour, true}, {-26 * time.Hour, true}, {2 * time.Second, false}, {-2 * time.Second, false},
	} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			clock := func() time.Time {
				if time.Since(start) >= 20*time.Second {
					return timeOfDay().Add(tc.set)
				}
				return timeOfDay()
			}
			made := attempts(1, clock, func() bool { return true })
			if soon := made[1] <= 20*time.Second+changeCheckInterval; soon != tc.notice {
				t.Errorf("clock set by %v after 20s: tried again after %v", tc.set, made[1])
			}
		})
	}
}

// TestFetchNewerConsensusWrongClock verifies that the client recognises a wrong
// clock, and does not go on to download the same consensus from every directory.
func TestFetchNewerConsensusWrongClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(48 * time.Hour)
		sent := map[string]*directory.Consensus{
			"future":  hourlyConsensus(time.Now().Add(6 * time.Hour)),
			"expired": hourlyConsensus(time.Now().Add(-4 * time.Hour)),
			"good":    hourlyConsensus(time.Now().Add(-time.Hour)),
		}
		verify := func(text string, _ []directory.KeyCert) (*directory.Consensus, error) {
			if sent[text] == nil {
				return nil, errors.New("bad signature")
			}
			return sent[text], nil
		}
		for _, tc := range []struct {
			name    string
			servers []string
			asked   int
			message string // "" if a consensus is found
		}{
			{"slow clock", []string{"forged", "future", "good"}, 2, "clock is slow"},
			{"fast clock", []string{"expired", "forged", "expired", "good"}, 3, "clock seems to be fast"},
			{"one directory out of date", []string{"expired", "good"}, 2, ""},
			{"nothing else to ask", []string{"expired", "forged"}, 2, "no directory supplied"},
		} {
			asked := 0
			fetch := func(server dirServer) (*bootstrapData, error) {
				asked++
				return &bootstrapData{consensusText: server.name}, nil
			}
			_, err := fetchNewerConsensus(testServers(tc.servers...), fetch, verify, nil,
				&directory.Cache{Dir: t.TempDir()}, testLogger())
			if (err == nil) != (tc.message == "") || err != nil && !strings.Contains(err.Error(), tc.message) {
				t.Errorf("%s: error %v, want %q", tc.name, err, tc.message)
			}
			if asked != tc.asked {
				t.Errorf("%s: asked %d directories, want %d", tc.name, asked, tc.asked)
			}
		}
	})
}

// TestNotReady verifies that the user is told what the client waits for.
func TestNotReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		slow := &clockError{now: now, validAfter: now.Add(6 * time.Hour), validUntil: now.Add(9 * time.Hour)}
		fast := &clockError{now: now, validAfter: now.Add(-9 * time.Hour), validUntil: now.Add(-6 * time.Hour)}
		other := errors.New("no directory supplied a valid new consensus")
		for _, tc := range []struct {
			name    string
			err     error
			offline bool
			want    []string
		}{
			{"slow clock", slow, false, []string{"clock is slow", clockTime(now), clockTime(slow.validAfter), "check the date", "Trying again in 1m30s"}},
			{"fast clock", fast, false, []string{"clock seems to be fast", clockTime(now), clockTime(fast.validUntil), "check the date", "Trying again in 1m30s"}},
			{"no network", other, true, []string{"no network connection", "will start when there is one"}},
			{"other", other, false, []string{other.Error(), "firewall", "clock says " + clockTime(now)[:10], "Trying again in 1m30s"}},
		} {
			got := notReady(tc.err, tc.offline, 90*time.Second)
			for _, want := range append(tc.want, "Not ready", "proxy is not running", "Ctrl-C") {
				if !strings.Contains(got, want) {
					t.Errorf("%s: %q is missing from:\n%s", tc.name, want, got)
				}
			}
		}
	})
}

func TestHasNetwork(t *testing.T) {
	saved := directory.DirAuthorities
	defer func() { directory.DirAuthorities = saved }()
	directory.DirAuthorities = []directory.DirAuthority{{Address: "not an address"}}
	if hasNetwork() {
		t.Error("found a route to an address that does not exist")
	}
	directory.DirAuthorities = append(directory.DirAuthorities, directory.DirAuthority{Address: "127.0.0.1", ORPort: 9})
	if !hasNetwork() {
		t.Error("found no route to this computer")
	}
}

// TestInterruptWhileNotReady runs the client in another process, where it cannot
// start, and verifies that it says so, keeps running, and ends on Ctrl-C.
func TestInterruptWhileNotReady(t *testing.T) {
	const child = "TOR_CLIENT_TEST_NOT_READY"
	if os.Getenv(child) != "" {
		directory.DirAuthorities = nil // so that it fails at once, without the network
		main()
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("cannot send an interrupt to another process")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestInterruptWhileNotReady$")
	cmd.Env = append(os.Environ(), child+"=1", "HOME="+t.TempDir())
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	timeout := time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() })
	lines, waiting := bufio.NewScanner(out), false
	for lines.Scan() {
		if strings.Contains(lines.Text(), "Press Ctrl-C to quit") {
			waiting = true
			if err := cmd.Process.Signal(os.Interrupt); err != nil {
				t.Error(err)
			}
		}
	}
	_ = cmd.Wait()
	if !waiting {
		t.Error("the client ended instead of waiting")
	}
	if !timeout.Stop() {
		t.Error("the client did not end on Ctrl-C")
	}
}
