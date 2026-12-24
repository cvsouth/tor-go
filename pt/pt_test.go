package pt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

var bridgeAddr = netip.MustParseAddrPort("192.0.2.77:9001")

// logBuffer is what a program was logged with.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// hideTest takes the place of the function that hides addresses.
func hideTest(text string) string { return strings.ReplaceAll(text, "secret", "[hidden]") }

// startTest starts the test binary as a transport program that behaves as mode says.
func startTest(t *testing.T, mode string) (*Program, *logBuffer) {
	t.Helper()
	t.Setenv(modeVariable, mode)
	t.Setenv("TOR_PT_PROXY", "socks5://192.0.2.1:1")
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logs := &logBuffer{}
	p := Start(path, []string{"fake", "other"}, "state dir", hideTest, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(p.Close)
	return p, logs
}

// greet connects to a bridge and returns what the program has understood.
func greet(t *testing.T, p *Program, addr netip.AddrPort, args string) string {
	t.Helper()
	conn, err := p.Dial(new(net.Dialer), "fake", addr, args)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// The first bytes to the bridge may be on their way before the greeting is read.
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	greeting, echo, _ := strings.Cut(string(got), "\n")
	if echo != "hello" {
		t.Errorf("the bridge got %q", echo)
	}
	return greeting
}

func TestDial(t *testing.T) {
	p, logs := startTest(t, "works")
	long := strings.Repeat("0123456789", 51)
	ipv6 := netip.MustParseAddrPort("[2001:db8::77]:443")
	for _, test := range []struct {
		addr       netip.AddrPort
		args, want string
	}{
		{bridgeAddr, "", `0501 00 192.0.2.77:9001 "" ""`},
		{ipv6, "", `0501 00 [2001:db8::77]:443 "" ""`},
		{bridgeAddr, "cert=x;iat-mode=0", `0502 0002 192.0.2.77:9001 "cert=x;iat-mode=0" "\x00"`},
		{bridgeAddr, long[:255], fmt.Sprintf(`0502 0002 192.0.2.77:9001 %q "\x00"`, long[:255])},
		{bridgeAddr, long[:256], fmt.Sprintf(`0502 0002 192.0.2.77:9001 %q "5"`, long[:255])},
		{bridgeAddr, long, fmt.Sprintf(`0502 0002 192.0.2.77:9001 %q %q`, long[:255], long[255:])},
	} {
		if got := greet(t, p, test.addr, test.args); got != test.want {
			t.Errorf("the program got %s, want %s", got, test.want)
		}
	}
	if _, err := p.Dial(new(net.Dialer), "fake", bridgeAddr, long+"1"); err == nil {
		t.Error("arguments that do not fit into SOCKS5: no error")
	}
	for _, transport := range []string{"other", "unknown"} {
		if _, err := p.Dial(new(net.Dialer), transport, bridgeAddr, ""); err == nil || !strings.Contains(err.Error(), "does not offer") {
			t.Errorf("transport %s: %v", transport, err)
		}
	}

	p.Close()
	if _, err := p.Dial(new(net.Dialer), "fake", bridgeAddr, ""); err == nil {
		t.Error("connected through a program that has ended")
	}
	stateDir, err := filepath.Abs("state dir")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		fmt.Sprintf("level=INFO msg=%q", "pluggable transport program: wants \"fake,other\" in\n"+stateDir),
		`level=WARN msg="pluggable transport program: unquoted"`,
		`level=WARN msg="pluggable transport program cannot offer a transport"`,
		`"SOMETHING-NEW x"`, "TYPE=version", "text on standard error, [hidden]", "it is broken, [hidden]", "refused by [hidden]",
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log does not have %s:\n%s", want, logs)
		}
	}
}

// TestDialAnswers has programs answer in unusual ways.
func TestDialAnswers(t *testing.T) {
	for _, test := range []struct{ mode, args, want, wantErr string }{
		{"answers with a name", "key=secret", `0502 0002 192.0.2.77:9001 "key=secret" "\x00"`, ""},
		{"answers with IPv6", "key=secret", `0502 0002 192.0.2.77:9001 "key=secret" "\x00"`, ""},
		{"takes no arguments", "key=secret", `0502 0002 192.0.2.77:9001 "" ""`, ""}, // C Tor goes on without them, too
		{"refuses arguments", "key=secret", "", "refuses the arguments"},
		{"wants a password", "", "", "without a password"},
		{"bridge refuses", "key=secret", "", "connection refused"},
	} {
		t.Run(test.mode, func(t *testing.T) {
			p, _ := startTest(t, test.mode)
			if test.wantErr == "" {
				if got := greet(t, p, bridgeAddr, test.args); got != test.want {
					t.Errorf("the program got %s, want %s", got, test.want)
				}
				return
			}
			_, err := p.Dial(new(net.Dialer), "fake", bridgeAddr, test.args)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Errorf("error %v, want %q", err, test.wantErr)
			} else if strings.Contains(err.Error(), "77") || strings.Contains(err.Error(), "secret") {
				t.Errorf("the error says which bridge it is: %v", err)
			}
		})
	}
}

// TestProgramsThatFail starts programs that cannot be used. They are started again, and
// connections wait for one that works.
func TestProgramsThatFail(t *testing.T) {
	for mode, want := range map[string]string{
		"ends at once":                "exit status 3",
		"another version":             "does not speak version 1",
		"no version":                  "VERSION-ERROR no-version",
		"error in environment":        "ENV-ERROR no state directory, [hidden]",
		"SOCKS4":                      "it wants socks4 for fake",
		"address of another computer": "the address for [hidden] is not on this computer",
		"error after a transport":     "it wants [hidden] for other",
		"incomplete line":             "incomplete CMETHOD",
	} {
		t.Run(mode, func(t *testing.T) {
			p, logs := startTest(t, mode)
			waited := make(chan error, 1)
			go func() {
				_, _, err := p.proxyFor("fake")
				waited <- err
			}()
			waitForRestarts(t, logs, 2)
			for _, want := range []string{want, "in=10ms", "in=20ms"} {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("the log does not have %q:\n%s", want, logs)
				}
			}
			select {
			case err := <-waited:
				t.Errorf("a connection did not wait for a program that works (%v)", err)
			default:
			}
		})
	}

	p := Start("/no such program", []string{"fake"}, "", hideTest, slog.New(slog.DiscardHandler))
	began := time.Now()
	p.Close()
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("a program that does not exist was given up after %v", took)
	}
}

// TestNothingAfterError checks that a program is not used any more after an error, whatever it
// writes until it has ended.
func TestNothingAfterError(t *testing.T) {
	p := &Program{ctx: t.Context(), hide: hideTest, logger: slog.New(slog.DiscardHandler), methods: make(map[string]netip.AddrPort), changed: make(chan struct{})}
	for range 2 {
		var errs []error
		handle := p.follow(func(err error) { errs = append(errs, err) })
		offer := func() {
			handle("CMETHOD fake socks5 127.0.0.1:1")
			handle("CMETHODS DONE")
		}
		handle("VERSION 1")
		offer()
		if addr, _, err := p.proxyFor("fake"); err != nil || addr.Port() != 1 || errs != nil {
			t.Fatalf("a program that works: %v, %v, %v", addr, err, errs)
		}
		_, changed, _ := p.proxyFor("fake")
		handle("PROXY-ERROR something")
		handle("VERSION 2")
		offer()
		select {
		case <-changed:
		default:
			t.Error("connections do not get to know of the error")
		}
		if len(errs) != 1 || p.ready || len(p.methods) != 0 {
			t.Errorf("after an error: errors %v, ready: %v, methods %v", errs, p.ready, p.methods)
		}
	}
}

// TestWrongProgram checks that a program which is none for pluggable transports is ended at
// once if it is Tor, or else after some time, and that it is not started again.
func TestWrongProgram(t *testing.T) {
	saved := startTimeout
	t.Cleanup(func() { startTimeout = saved })
	for mode, tt := range map[string]struct {
		timeout time.Duration
		why     string
	}{
		"is Tor":       {time.Hour, "but Tor itself"},
		"says nothing": {500 * time.Millisecond, "it did not say so in 500ms"},
	} {
		t.Run(mode, func(t *testing.T) {
			startTimeout = tt.timeout
			p, logs := startTest(t, mode)
			if mode == "is Tor" {
				waitFor(t, "line of Tor", func() bool { return strings.Contains(logs.String(), "[notice] Tor ") })
			}
			began := time.Now()
			_, err := p.Dial(new(net.Dialer), "fake", bridgeAddr, "")
			if err == nil || !strings.Contains(err.Error(), "not a program for pluggable transports") {
				t.Errorf("error is %v", err)
			}
			// The steps for other programs would take 2 seconds, in which Tor could connect.
			if took := time.Since(began); took > startTimeout+3*stopTimeout/2 || mode == "is Tor" && took > 3*stopTimeout/2 {
				t.Errorf("it took %v to end the program", took)
			}
			select {
			case <-p.ended:
			case <-time.After(10 * time.Second):
				t.Error("the program still runs")
			}
			if text := logs.String(); !strings.Contains(text, tt.why) || strings.Contains(text, "starting it again") {
				t.Errorf("the log does not say why the program was ended, or it was started again:\n%s", text)
			}
		})
	}
}

// TestSlowProgram checks that a program which speaks the protocol, but does not get ready, is
// started again, and that one which is ready is left alone.
func TestSlowProgram(t *testing.T) {
	saved := startTimeout
	startTimeout = 500 * time.Millisecond
	t.Cleanup(func() { startTimeout = saved })
	_, logs := startTest(t, "slow")
	waitForRestarts(t, logs, 2)
	if !strings.Contains(logs.String(), "it was not ready after 500ms") {
		t.Errorf("the log does not say why the program was ended:\n%s", logs)
	}

	p, logs := startTest(t, "quotes Tor")
	greet(t, p, bridgeAddr, "")
	time.Sleep(2 * startTimeout)
	greet(t, p, bridgeAddr, "")
	if text := logs.String(); strings.Contains(text, "starting it again") || strings.Contains(text, "was ended") {
		t.Errorf("a program that works was ended:\n%s", text)
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no %s after 30 seconds", what)
		}
	}
}

// waitForRestarts waits until a program has ended n times. After that, there is no address
// left at which it took connections.
func waitForRestarts(t *testing.T, logs *logBuffer, n int) {
	t.Helper()
	waitFor(t, "restart", func() bool { return strings.Count(logs.String(), "starting it again") >= n })
}

// TestRestart uses a program that dies while it is used. A connection that is made while it
// is away waits for it.
func TestRestart(t *testing.T) {
	p, logs := startTest(t, "dies")
	for n := range 3 {
		conn, err := p.Dial(new(net.Dialer), "fake", bridgeAddr, "")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, conn) // until the program dies
		_ = conn.Close()
		waitForRestarts(t, logs, n+1)
	}
}

// TestDeathBeforeChild connects when the program has died, but a child of it holds its output
// open.
func TestDeathBeforeChild(t *testing.T) {
	p, _ := startTest(t, "dies before its child")
	for range 2 {
		conn, err := p.Dial(new(net.Dialer), "fake", bridgeAddr, "")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, conn) // until the program dies
		_ = conn.Close()
	}
}

// TestDeathIsNoticedLater connects when the program has died, but this is not known yet. The
// old address refuses connections then, or takes one and closes it, at the latest within the
// answer.
func TestDeathIsNoticedLater(t *testing.T) {
	for name, answer := range map[string]string{
		"refuses": "", "closes": "", "in the answer": "\x05\x00\x05\x00", "in a name": "\x05\x00\x05\x00\x00\x03",
		"in an address": "\x05\x00\x05\x00\x00\x01\x7f",
	} {
		t.Run(name, func(t *testing.T) {
			accepts := name != "refuses"
			p, _ := startTest(t, "works")
			works, _, err := p.proxyFor("fake")
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			tried := make(chan struct{})
			if accepts {
				go func() {
					defer close(tried)
					if conn, err := ln.Accept(); err == nil {
						if _, err := conn.Write([]byte(answer)); answer != "" && err == nil {
							_, _ = io.CopyN(io.Discard, conn, 3+10) // all that the client sends, or it could not read the answer
						}
						_ = conn.Close()
					}
				}()
			} else {
				_ = ln.Close()
				time.AfterFunc(50*time.Millisecond, func() { close(tried) })
			}
			set := func(addr netip.AddrPort) {
				p.setReady(false)
				p.mu.Lock()
				p.methods["fake"] = addr
				p.mu.Unlock()
				p.setReady(true)
			}
			set(ln.Addr().(*net.TCPAddr).AddrPort())
			go func() {
				<-tried
				set(works)
			}()
			conn, err := p.Dial(new(net.Dialer), "fake", bridgeAddr, "")
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
		})
	}
}

// TestConnectTimeout has a program that does not answer, and one with a slow bridge: once
// it is connected, the bridge can take as long as it wants.
func TestConnectTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, program := net.Pipe()
		go serveSOCKS(program, "never connects")
		began := time.Now()
		if err := connect(conn, bridgeAddr, "x"); err == nil || errors.Is(err, errNoAnswer) || time.Since(began) != connectTimeout {
			t.Errorf("error after %v: %v", time.Since(began), err)
		}
		_ = conn.Close()

		conn, program = net.Pipe()
		go serveSOCKS(program, "slow bridge")
		if err := connect(conn, bridgeAddr, "x"); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, make([]byte, 10)); err != nil {
			t.Errorf("read from a slow bridge: %v", err)
		}
		_ = conn.Close()
	})
}

func TestProgramThatIsNeverReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		methods := map[string]netip.AddrPort{"fake": netip.MustParseAddrPort("127.0.0.1:1")}
		p := &Program{ctx: t.Context(), methods: methods, changed: make(chan struct{})}
		if _, err := p.Dial(new(net.Dialer), "fake", bridgeAddr, ""); err == nil || !strings.Contains(err.Error(), "has not started") {
			t.Errorf("error is %v", err)
		}
	})
}

// TestClose ends programs of both kinds: those that end when their input is closed, and
// others, which get SIGTERM. Both have the time to end by themselves. Windows has no
// SIGTERM, so there the others are killed.
func TestClose(t *testing.T) {
	for _, mode := range []string{"works", "ignores its input"} {
		t.Run(mode, func(t *testing.T) {
			p, logs := startTest(t, mode)
			conn, err := p.Dial(new(net.Dialer), "fake", bridgeAddr, "")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			began := time.Now()
			p.Close()
			if took := time.Since(began); took > 10*time.Second {
				t.Errorf("Close took %v", took)
			}
			// The end of the process closes the connection.
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.Copy(io.Discard, conn); os.IsTimeout(err) {
				t.Error("the program still runs")
			}
			if !strings.Contains(logs.String(), "goodbye") && (mode == "works" || runtime.GOOS != "windows") {
				t.Errorf("the program could not end by itself:\n%s", logs)
			}
			if strings.Contains(logs.String(), "starting it again") {
				t.Errorf("the program was started again:\n%s", logs)
			}
		})
	}
}

// dyingClient is a client that starts a program, writes where it listens, and waits to be
// killed.
func dyingClient(program string) {
	_ = os.Setenv(modeVariable, program)
	path, _ := os.Executable()
	p := Start(path, []string{"fake"}, "", hideTest, slog.New(slog.DiscardHandler))
	addr, _, err := p.proxyFor("fake")
	if err != nil {
		panic(err)
	}
	fmt.Println(addr)
	time.Sleep(time.Hour)
}

// TestProgramEndsWithKilledClient kills a client, which can do nothing about its program
// then. This must work on all systems. Linux also ends one that does not look at its input.
func TestProgramEndsWithKilledClient(t *testing.T) {
	for _, mode := range []string{"works", "ignores its input"} {
		if mode == "works" || runtime.GOOS == "linux" {
			t.Run(mode, func(t *testing.T) { testKilledClient(t, mode) })
		}
	}
}

func testKilledClient(t *testing.T, program string) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	client := exec.Command(path)
	client.Env = append(os.Environ(), modeVariable+"=client that dies: "+program)
	out, err := client.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	var addr string
	_, err = fmt.Fscanln(out, &addr)
	conn, dialErr := net.Dial("tcp", addr)
	_ = client.Process.Kill()
	_ = client.Wait()
	if err != nil || dialErr != nil {
		t.Fatalf("connect to the program: %v, %v", err, dialErr)
	}
	defer func() { _ = conn.Close() }()
	waitFor(t, "end of the program", func() bool {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err != nil
	})
}

func TestEnvironment(t *testing.T) {
	p := &Program{transports: []string{"obfs4", "webtunnel"}, stateDir: "/state"}
	got := p.environment([]string{"PATH=/bin", "TOR_PT_PROXY=x", "tor_pt_client_transports=y", "HOME=/h"})
	want := []string{"PATH=/bin", "HOME=/h", "TOR_PT_MANAGED_TRANSPORT_VER=1", "TOR_PT_CLIENT_TRANSPORTS=obfs4,webtunnel",
		"TOR_PT_STATE_LOCATION=/state", "TOR_PT_EXIT_ON_STDIN_CLOSE=1"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if runtime.GOOS == "windows" && processAttributes() == nil {
		t.Error("the program would open a window")
	}
}

func TestLineWriter(t *testing.T) {
	var lines []string
	w := &lineWriter{line: func(line string) { lines = append(lines, line) }}
	long := strings.Repeat("x", maxLine)
	for _, part := range []string{"one\ntw", "o\r\n\nthr", "", "ee", "\n", long, "y", "y\nfour\nfive"} {
		if n, err := w.Write([]byte(part)); n != len(part) || err != nil {
			t.Errorf("Write: %d, %v", n, err)
		}
	}
	if want := []string{"one", "two", "", "three", long, "four"}; !slices.Equal(lines, want) {
		t.Errorf("got %.100q, want %.100q", lines, want)
	}
}

func FuzzHandleLine(f *testing.F) {
	f.Add(`VERSION 1`)
	f.Add(`CMETHOD fake socks5 127.0.0.1:1`)
	f.Add(`CMETHOD fake socks5 [::1]:1`)
	f.Add(`LOG SEVERITY=error MESSAGE="a \"b\" \303\244\n"`)
	f.Add(`STATUS TYPE=version VERSION="1" x=y =`)
	f.Fuzz(func(t *testing.T, line string) {
		p := &Program{hide: hideTest, logger: slog.New(slog.DiscardHandler), methods: make(map[string]netip.AddrPort), changed: make(chan struct{})}
		p.ctx = t.Context()
		_ = p.handleLine(line)
		for name, addr := range p.methods {
			if !addr.Addr().IsLoopback() {
				t.Errorf("transport %q is at %v", name, addr)
			}
		}
	})
}
