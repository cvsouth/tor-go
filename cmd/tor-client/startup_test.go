package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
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

// withBridges and withoutBridges are how long startUp waits at least for the next attempt.
var withBridges, withoutBridges = (&circuitBuilder{bridges: bridges{}}).startRetry, new(circuitBuilder).startRetry

// attempts runs startUp until the given number of attempts has failed and one more
// succeeds. It returns when each was made, counted from the first.
func attempts(failures int, online func() bool, startRetry func(time.Duration) time.Duration) []time.Duration {
	start := time.Now()
	var made []time.Duration
	startUp(func() error {
		made = append(made, time.Since(start))
		if len(made) <= failures {
			return errors.New("no luck")
		}
		return nil
	}, overIPv4(online), newAppRequests(), startRetry)
	return made
}

// TestStartUpBacksOff verifies that a client that cannot start keeps trying, and
// that it waits longer and longer, so that it does not flood the authorities. With bridges
// it begins with a second or two.
func TestStartUpBacksOff(t *testing.T) {
	for name, startRetry := range map[string]func(time.Duration) time.Duration{"bridges": withBridges, "no bridges": withoutBridges} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { testBackOff(t, startRetry) })
		})
	}
}

func testBackOff(t *testing.T, startRetry func(time.Duration) time.Duration) {
	made := attempts(100, func() bool { return true }, startRetry)
	if len(made) != 101 {
		t.Fatalf("%d attempts, want 101", len(made))
	}
	var last, longest time.Duration
	for i := range made[1:] {
		wait, least := made[i+1]-made[i], startRetry(made[i])
		if upper := min(max(least+time.Second, last*3), maxRefreshRetry); wait < least || wait > upper {
			t.Errorf("wait %d is %v, want %v to %v", i, wait, least, upper)
		}
		last, longest = wait, max(longest, wait)
	}
	if longest < 10*time.Minute {
		t.Errorf("the longest wait is %v, so the waits do not grow", longest)
	}
}

// TestStartUpWaitsForNetwork verifies that the client starts soon after the network
// connection comes up, however long that takes, and that the attempts it made
// without one do not make it wait longer afterwards.
func TestStartUpWaitsForNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const up = 5*time.Hour + 7*time.Minute
		start := time.Now()
		online := func() bool { return time.Since(start) >= up }
		made := attempts(20, online, withoutBridges)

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

// TestStartUpAfterInterruption verifies that a client with bridges tries again soon after an
// interruption of the network connection, although it had failed for long before that.
func TestStartUpAfterInterruption(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		online := func() bool { return time.Since(start) < time.Hour || time.Since(start) >= 3*time.Hour }
		made := attempts(100, online, withBridges)
		first := slices.IndexFunc(made, func(at time.Duration) bool { return at >= 3*time.Hour })
		if wait := made[first+1] - made[first]; wait > 2*time.Second {
			t.Errorf("waited %v after the first attempt, want 1 to 2 seconds", wait)
		}
	})
}

// TestStartUpWithCacheButNoNetwork verifies that a client that has all it needs in
// its cache still waits for a network connection.
func TestStartUpWithCacheButNoNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const up = 42 * time.Second
		start := time.Now()
		made := attempts(0, func() bool { return time.Since(start) >= up }, withoutBridges)
		if took := time.Since(start); took < up || took > up+changeCheckInterval || len(made) != 2 {
			t.Errorf("started after %v and %d attempts, want 2 attempts and just over %v", took, len(made), up)
		}
	})
}

// TestStartUpOnRequest verifies that a client that cannot reach the directories tries
// again soon if an application asks, but not more often than it may, and that this
// changes nothing if there is no network or if only the clock is wrong.
func TestStartUpOnRequest(t *testing.T) {
	const works = 10 * time.Hour // until the user has logged in to the network
	unreachable := errors.New("unreachable")
	for _, tc := range []struct {
		name       string
		err        error
		offline    bool
		every      time.Duration // between requests
		min, max   int           // attempts until then
		startRetry func(time.Duration) time.Duration
		least      time.Duration // between attempts, after the first half minute
	}{
		{"asks all the time", unreachable, false, time.Second, 540, 601, withoutBridges, minRefreshRetry},
		{"asks every 20 minutes", unreachable, false, 20 * time.Minute, 30, 200, withoutBridges, minRefreshRetry},
		{"no network", unreachable, true, time.Second, 20, 21, withoutBridges, 0},
		{"wrong clock", &clockError{}, false, time.Second, 20, 100, withoutBridges, minRefreshRetry},
		{"asks all the time, bridges", unreachable, false, time.Second, 2300, 3610, withBridges, 10 * time.Second},
		// By chance, one run in 1,100 has more than 100. If requests counted, it would be 540.
		{"wrong clock, bridges", &clockError{}, false, time.Second, 20, 200, withBridges, minRefreshRetry},
	} {
		synctest.Test(t, func(t *testing.T) {
			start, requests := time.Now(), newAppRequests()
			working := func() bool { return time.Since(start) >= works }
			var last time.Time
			made := 0
			go func() {
				defer close(requests.started)
				startUp(func() error {
					if wait := time.Since(last); wait < tc.least && time.Since(start) > 30*time.Second {
						t.Errorf("%s: two attempts within %v", tc.name, wait)
					}
					last = time.Now()
					if made++; working() {
						return nil
					}
					return tc.err
				}, overIPv4(func() bool { return !tc.offline || working() }), requests, tc.startRetry)
			}()
			for ; time.Since(start) < works; time.Sleep(tc.every) {
				go func() { _ = requests.wait(t.Context()) }()
			}
			asked := time.Now()
			if err := requests.wait(t.Context()); tc.err == unreachable && err != nil {
				t.Errorf("%s: a request after the login: %v", tc.name, err)
			}
			if took := time.Since(asked); tc.err == unreachable && took > tc.least+changeCheckInterval {
				t.Errorf("%s: started %v after the request", tc.name, took)
			}
			<-requests.started // which can be later than the end of the request
			if made < tc.min || made > tc.max {
				t.Errorf("%s: %d attempts, want %d to %d", tc.name, made, tc.min, tc.max)
			}
		})
	}
}

// TestRequestsWait verifies how long a request waits for the client to start.
func TestRequestsWait(t *testing.T) {
	for starts, want := range map[time.Duration]time.Duration{
		0: 0, 30 * time.Second: 30 * time.Second, 3 * time.Minute: maxHold,
	} {
		synctest.Test(t, func(t *testing.T) {
			requests, start := newAppRequests(), time.Now()
			time.AfterFunc(starts, func() { close(requests.started) })
			synctest.Wait()
			err := requests.wait(t.Context())
			if took := time.Since(start); took != want || (err == nil) != (starts <= maxHold) {
				t.Errorf("client starts after %v: waited %v, error %v", starts, took, err)
			}
			time.Sleep(starts) // the timer has to end before the test
		})
	}
}

// setClockAt makes the clock differ from the time by the given amount from the
// given moment on.
func setClockAt(t *testing.T, at time.Time, by time.Duration) {
	saved := timeOfDay
	t.Cleanup(func() { timeOfDay = saved })
	timeOfDay = func() time.Time {
		if now := time.Now().Round(0); time.Since(at) < 0 {
			return now
		} else {
			return now.Add(by)
		}
	}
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
			setClockAt(t, time.Now().Add(20*time.Second), tc.set)
			made := attempts(1, func() bool { return true }, withoutBridges)
			if soon := made[1] <= 20*time.Second+changeCheckInterval; soon != tc.notice {
				t.Errorf("clock set by %v after 20s: tried again after %v", tc.set, made[1])
			}
		})
	}
}

// TestFetchNewerConsensusWrongClock verifies that the client uses a consensus that
// is not valid according to its clock if there is no better one, that a single
// server cannot make it do so, and that it does not download the same consensus
// from every server.
func TestFetchNewerConsensusWrongClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(96 * time.Hour)
		hours := func(h int) *directory.Consensus { return hourlyConsensus(time.Now().Add(time.Duration(h) * time.Hour)) }
		// The names say from when each is valid. They are valid for 3 hours.
		sent := map[string]*directory.Consensus{
			"+30h": hours(30), "+6h": hours(6), "-1h": hours(-1), "-8h": hours(-8), "-9h": hours(-9), "-40h": hours(-40),
		}
		verify := func(text string, _ []directory.KeyCert) (*directory.Consensus, error) {
			if sent[text] == nil {
				return nil, errors.New("bad signature")
			}
			return sent[text], nil
		}
		for _, tc := range []struct {
			name    string
			current string
			servers []string
			asked   int
			use     string
			err     string
		}{
			{"slow clock", "", []string{"forged", "+6h", "-1h"}, 2, "+6h", ""},
			{"slow clock, nothing newer", "+6h", []string{"+6h", "+6h", "-1h"}, 2, "+6h", ""},
			{"slow clock, nothing newer, says the server", "+6h", []string{"304", "304", "-1h"}, 2, "+6h", ""},
			{"very slow clock", "", []string{"+30h", "-1h"}, 1, "", "clock is slow"},
			{"fast clock", "", []string{"-9h", "forged", "-8h", "-1h"}, 3, "-8h", ""},
			{"fast clock, the first is newer", "", []string{"-8h", "-9h", "-1h"}, 2, "-8h", ""},
			{"fast clock, newer than the current one", "-9h", []string{"-8h", "-8h", "-1h"}, 2, "-8h", ""},
			{"fast clock, nothing newer", "-8h", []string{"-9h", "-8h", "-1h"}, 2, "-8h", ""},
			{"fast clock, nothing newer, says the server", "-8h", []string{"304", "304", "-1h"}, 2, "-8h", ""},
			{"fast clock, the second agrees with the first", "", []string{"-8h", "304", "-1h"}, 2, "-8h", ""},
			{"one server says there is nothing newer", "-8h", []string{"304", "-1h"}, 2, "-1h", ""},
			{"only one server answers, and has nothing newer", "-8h", []string{"304", "forged"}, 2, "-8h", ""},
			{"very fast clock", "", []string{"-40h", "-40h", "-1h"}, 2, "", "clock seems to be fast"},
			{"one server out of date", "", []string{"-8h", "-1h"}, 2, "-1h", ""},
			{"only one server answers", "", []string{"forged", "-8h", "forged"}, 3, "-8h", ""},
			{"no server answers", "-8h", []string{"forged", "forged"}, 2, "", "no directory supplied"},
			{"current one is valid", "-1h", []string{"-8h", "-8h", "-1h"}, 2, "", "no directory supplied"},
			{"current one is valid, nothing newer", "-1h", []string{"304", "304", "304"}, 3, "", "no directory supplied"},
		} {
			asked := 0
			fetch := func(server dirServer, _ *directory.Consensus) (*bootstrapData, error) {
				asked++
				if server.name == "304" {
					return nil, fmt.Errorf("fetch: %w", directory.ErrNotModified)
				}
				return &bootstrapData{consensusText: server.name}, nil
			}
			cache := &directory.Cache{Dir: t.TempDir()}
			got, err := fetchNewerConsensus(testServers(tc.servers...), fetch, verify, sent[tc.current], cache, testLogger())
			if got != sent[tc.use] || (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: got %+v, %v; want that of %q, error %q", tc.name, got, err, tc.use, tc.err)
			}
			if asked != tc.asked {
				t.Errorf("%s: asked %d servers, want %d", tc.name, asked, tc.asked)
			}
			cached := tc.use
			if tc.use == tc.current {
				cached = ""
			}
			if text, _ := cache.LoadRecentConsensus(directory.ReasonablyLiveTime); text != cached {
				t.Errorf("%s: cached the consensus of %q, want that of %q", tc.name, text, cached)
			}
		}
	})
}

// TestWarnAboutClock verifies that the client, when it uses a consensus that is not
// valid according to the clock, tells the user, and otherwise does not.
func TestWarnAboutClock(t *testing.T) {
	for hours, want := range map[time.Duration]string{6: "clock is slow", -8: "clock seems to be fast", -1: ""} {
		var out strings.Builder
		warnAboutClock(hourlyConsensus(time.Now().Add(hours*time.Hour)), slog.New(slog.NewTextHandler(&out, nil)))
		if want == "" && out.Len() > 0 || !strings.Contains(out.String(), want) {
			t.Errorf("valid from %d hours from now: got %q, want %q", hours, out.String(), want)
		}
	}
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
			{"only the network is missing", nil, true, []string{"no network connection", "will start when there is one"}},
			{"other", other, false, []string{other.Error(), "firewall", "clock says " + clockTime(now)[:10], "Trying again in 1m30s, or sooner if an application"}},
		} {
			got := notReady(tc.err, tc.offline, 90*time.Second, time.Minute)
			for _, want := range append(tc.want, "Not ready", "Applications have to wait", "Ctrl-C") {
				if !strings.Contains(got, want) {
					t.Errorf("%s: %q is missing from:\n%s", tc.name, want, got)
				}
			}
		}
		if got := notReady(other, false, 61*time.Second, time.Minute); strings.Contains(got, "sooner") || !strings.Contains(got, "Trying again in 1m1s.") {
			t.Errorf("an application cannot shorten the wait, but the client says:\n%s", got)
		}
	})
}

// TestInterruptWhileNotReady runs the client in another process, where it cannot
// start, and verifies that it says so, keeps running, lets a request wait, and ends on
// Ctrl-C.
func TestInterruptWhileNotReady(t *testing.T) {
	const child = "TOR_CLIENT_TEST_NOT_READY"
	if os.Getenv(child) != "" {
		directory.DirAuthorities = nil // so that it fails at once, without the network
		os.Args = []string{"tor-client", "-socks-addr", "127.0.0.1:0"}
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
	lines, notReady, waiting, proxy := bufio.NewScanner(out), false, false, ""
	for lines.Scan() {
		if _, addr, ok := strings.Cut(lines.Text(), "Starting SOCKS5 proxy on "); ok {
			proxy = strings.TrimSuffix(addr, "...")
		}
		// The two messages can come in either order.
		notReady = notReady || strings.Contains(lines.Text(), "Press Ctrl-C to quit")
		if notReady && proxy != "" && !waiting {
			waiting = true
			checkRequestWaits(t, proxy)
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

// checkRequestWaits verifies that the proxy accepts a request and does not answer it. It
// is for an onion service, as the circuit pool would let other requests wait too.
func checkRequestWaits(t *testing.T, proxy string) {
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Error(err)
		return
	}
	defer func() { _ = conn.Close() }()
	var reply [2]byte
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = conn.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply != [2]byte{5, 0} {
		t.Errorf("handshake: got %v, %v", reply, err)
	}
	const service = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
	_, _ = conn.Write(slices.Concat([]byte{5, 1, 0, 3, byte(len(service))}, []byte(service), []byte{0, 80}))
	_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := conn.Read(reply[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the request did not wait: got %v, %v", reply[:n], err)
	}
}
