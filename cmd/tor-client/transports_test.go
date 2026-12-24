package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/bridge"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/internal/outgoing"
)

// TestMain has the test binary act as a program for pluggable transports if the client
// starts it as one.
func TestMain(m *testing.M) {
	if names := os.Getenv("TOR_PT_CLIENT_TRANSPORTS"); names != "" {
		transportProgram(strings.Split(names, ","))
		return
	}
	os.Exit(m.Run())
}

// transportProgram is a program with transports that connect to the port on this computer
// that a bridge line has in the argument "port", wherever the bridge is said to be. What it
// does with the connection is up to others: this is only about what the client does.
func transportProgram(names []string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	fmt.Println("VERSION 1")
	for _, name := range names {
		fmt.Println("CMETHOD", name, "socks5", ln.Addr())
	}
	fmt.Println("CMETHODS DONE")
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				panic(err)
			}
			go carryToBridge(conn)
		}
	}()
	_, _ = io.Copy(io.Discard, os.Stdin) // until the client ends
}

func carryToBridge(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	read := func(n byte) []byte {
		b := make([]byte, n)
		_, _ = io.ReadFull(r, b)
		return b
	}
	read(read(2)[1]) // the methods
	_, _ = conn.Write([]byte{5, 2})
	args := string(read(read(2)[1]))
	read(read(1)[0]) // the password
	_, _ = conn.Write([]byte{1, 0})
	addr := map[byte]byte{1: 4, 4: 16}
	to := read(addr[read(4)[3]] + 2)
	// The program tells the client which bridge it is, in all ways that it could.
	fmt.Printf("LOG SEVERITY=notice MESSAGE=\"bridge %v with %s\"\n", net.IP(to[:len(to)-2]), args)
	fmt.Fprintln(os.Stderr, args)
	// It also names an address that it got from a name server.
	fmt.Println(`LOG SEVERITY=warning MESSAGE="dial tcp 203.0.113.9:443: connect: connection refused"`)
	fmt.Fprintln(os.Stderr, "dial tcp [2001:db8::9]:443: connect: connection refused")
	for _, arg := range strings.Split(args, ";") {
		if port, ok := strings.CutPrefix(arg, "port="); ok {
			bridge, err := net.Dial("tcp", "127.0.0.1:"+port)
			if err != nil {
				_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
				return
			}
			_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			go func() { _, _ = io.Copy(bridge, r); _ = bridge.Close() }()
			_, _ = io.Copy(conn, bridge)
		}
	}
}

// testTransports has the test binary as the program for the transport.
func testTransports(t *testing.T, name string) transports {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return transports{name: path}
}

// behindTransports returns bridge lines with the transport that lead to the bridges, in which
// the addresses are placeholders. It has the bridges expect these.
func (n *bridgeNet) behindTransports(name string) (lines []bridge.Line) {
	n.t.Helper()
	for i, b := range n.bridges {
		_, port, _ := net.SplitHostPort(b.ln.Addr().String())
		text := fmt.Sprintf("%s 192.0.2.%d:80 %x cert=SecretOfTheBridge port=%s url=https://hidden%d.example.org/path", name, 71+i, b.identity, port, i)
		line, err := bridge.Parse(text)
		if err != nil {
			n.t.Fatal(err)
		}
		b.publicAddr = line.Addr
		n.withTransport = append(n.withTransport, text)
		lines = append(lines, line)
	}
	return lines
}

// closePrograms ends the programs of the client at the end of the test.
func (c *bridgeClient) closePrograms() {
	c.t.Cleanup(func() {
		for _, b := range c.bridges {
			if b.program != nil {
				b.program.Close()
			}
		}
	})
}

// TestTransports runs clients whose bridges are behind a transport, dead ones too. They must
// not connect to the addresses in the lines themselves, nor to anything else.
func TestTransports(t *testing.T) {
	for _, dead := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("%d dead", dead), func(t *testing.T) {
			n, dir := newBridgeNet(t, 2), t.TempDir()
			for _, b := range n.bridges[:dead] {
				_ = b.ln.Close()
			}
			unchanged := n.useGuards(dir)
			c := n.clientWith(dir, testTransports(t, "fake"), n.behindTransports("fake")...)
			err := c.start(nil)
			if works := dead < 2; (err == nil) != works {
				t.Fatalf("the client starts: %v", err)
			} else if works {
				if err := c.use(); err != nil {
					t.Error(err)
				}
			} else if !strings.Contains(err.Error(), "none of the bridges works. If this computer is online and the program") {
				t.Errorf("no bridge works, but the client says %v", err)
			}
			if info, err := os.Stat(filepath.Join(dir, "pt_state")); err != nil || info.Mode().Perm()&0077 != 0 && runtime.GOOS != "windows" {
				t.Errorf("the directory for the program: %v, %v", info, err)
			}
			if !unchanged() {
				t.Error("the client changed its guards")
			}
		})
	}
}

// TestProgramWithTransport runs the client as a program of its own with a transport.
func TestProgramWithTransport(t *testing.T) {
	n := newBridgeNet(t, 1)
	n.behindTransports("fake")
	n.run(func(line string) bool {
		_, addr, ready := strings.Cut(line, "--socks5-hostname ")
		if ready {
			proxy, _, _ := strings.Cut(addr, " ")
			echoThrough(t, proxy)
		}
		return ready
	})
}

// TestTemporaryState checks that a client without a home directory removes the directory for
// the files of its transport programs when it ends.
func TestTemporaryState(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cannot send an interrupt to another process")
	}
	n := newBridgeNet(t, 1)
	n.behindTransports("fake")
	temp, file := t.TempDir(), filepath.Join(t.TempDir(), "bridges")
	if err := os.WriteFile(file, []byte(n.withTransport[0]), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProgramWithBridges$")
	// Without HOME it would find the real home directory, but nothing can be created in a file.
	cmd.Env = append(os.Environ(), childVariable+"="+file, "HOME="+file, "TMPDIR="+temp)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	timeout := time.AfterFunc(time.Minute, func() { _ = cmd.Process.Kill() })
	defer timeout.Stop()
	left := func() []string {
		dirs, _ := filepath.Glob(filepath.Join(temp, "tor-client-*"))
		return dirs
	}
	for lines := bufio.NewScanner(out); lines.Scan(); {
		if strings.Contains(lines.Text(), "--socks5-hostname ") {
			if got := left(); len(got) != 1 {
				t.Errorf("while the client runs there are %q, want one directory", got)
			}
			if err := cmd.Process.Signal(os.Interrupt); err != nil {
				t.Error(err)
			}
		}
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the client ended with %v", err)
	}
	if got := left(); len(got) > 0 {
		t.Errorf("the client left %q", got)
	}
}

// TestTransportIsNotReplaced checks that a client whose transport program is gone does not
// connect to the bridge without it.
func TestTransportIsNotReplaced(t *testing.T) {
	n := newBridgeNet(t, 1)
	lines := n.behindTransports("fake")
	lines[0].Addr = n.bridges[0].ln.Addr().(*net.TCPAddr).AddrPort() // It would answer there
	n.bridges[0].publicAddr = lines[0].Addr
	c := n.clientWith(t.TempDir(), testTransports(t, "fake"), lines...)
	c.bridges[lines[0].Addr].program.Close()
	if err := c.start(nil); err == nil {
		t.Error("the client works without its transport")
	}
	if got := n.bridges[0].conns.Load(); got != 0 {
		t.Errorf("the client made %d connections to its bridge without the transport", got)
	}
}

// TestPlainAndTransport uses a bridge with a transport and one without.
func TestPlainAndTransport(t *testing.T) {
	for i := range 2 {
		n := newBridgeNet(t, 2)
		_ = n.bridges[1-i].ln.Close() // so that the client has to use the other one
		plain := n.bridges[0].line()
		lines := append(n.behindTransports("fake")[1:], plain)
		n.bridges[0].publicAddr = plain.Addr
		c := n.clientWith(t.TempDir(), testTransports(t, "fake"), lines...)
		if err := errors.Join(c.start(nil), c.use()); err != nil {
			t.Errorf("only bridge %d works: %v", i+1, err)
		}
	}
}

// TestStartPrograms checks that a program is started once for all transports that the bridges
// need, and not at all if they need none.
func TestStartPrograms(t *testing.T) {
	programs := transports{"a": "/program 1", "b": "/program 1", "c": "/program 2", "unused": "/program 3"}
	for _, tc := range []struct {
		lines []string
		same  bool // whether both bridges have the same program
	}{
		{[]string{"a 192.0.2.71:1", "b 192.0.2.72:1"}, true},
		{[]string{"a 192.0.2.71:1", "a 192.0.2.72:1"}, true},
		{[]string{"a 192.0.2.71:1", "c 192.0.2.72:1"}, false},
	} {
		cb := newCircuitBuilder(testLogger())
		cb.guards.Dir = t.TempDir()
		restore := outgoing.Replace(nil)
		if err := cb.useBridges(parseLines(t, tc.lines), programs, false); err != nil {
			t.Fatal(err)
		}
		restore()
		first, second := cb.bridges[cb.guards.Bridges[0]].program, cb.bridges[cb.guards.Bridges[1]].program
		if first == nil || second == nil || (first == second) != tc.same {
			t.Errorf("%q: programs %p and %p, want the same: %v", tc.lines, first, second, tc.same)
		}
		if cb.tempState != "" {
			t.Errorf("the client would remove %s when it ends", cb.tempState)
		}
		first.Close()
		second.Close()
	}

	cb := newCircuitBuilder(testLogger())
	cb.guards.Dir = t.TempDir()
	defer outgoing.Replace(nil)()
	if err := cb.useBridges(parseLines(t, []string{"192.0.2.71:1"}), programs, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cb.guards.Dir, "pt_state")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("there is a directory for the files of programs, though none is needed (%v)", err)
	}
}

// TestTransportPatience checks that only bridges get more time whose transport needs it.
func TestTransportPatience(t *testing.T) {
	cb := newCircuitBuilder(testLogger())
	cb.guards.Dir = t.TempDir()
	defer outgoing.Replace(nil)()
	if err := cb.useBridges(parseLines(t, []string{"snowflake 192.0.2.71:1", "x 192.0.2.72:1", "obfs4 192.0.2.73:1", "webtunnel 192.0.2.74:1", "192.0.2.75:1"}),
		transports{"snowflake": "/x", "x": "/x", "obfs4": "/x", "webtunnel": "/x"}, false); err != nil {
		t.Fatal(err)
	}
	for i, want := range []time.Duration{2 * time.Minute, 2 * time.Minute, 0, 0, 0} {
		b := cb.bridges[cb.guards.Bridges[i]]
		if got := b.linkTo().HandshakeTimeout; got != want {
			t.Errorf("%s has %v for its handshake, want %v", b.name, got, want)
		}
		if b.program != nil {
			b.program.Close()
		}
	}
}

func TestTransportState(t *testing.T) {
	dir, err := transportState("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(dir) }()
	info, err := os.Stat(dir)
	if err != nil || !filepath.IsAbs(dir) || info.Mode().Perm()&0077 != 0 && runtime.GOOS != "windows" {
		t.Errorf("without a home directory, programs use %s (%v, %v)", dir, info, err)
	}

	cb := newCircuitBuilder(testLogger())
	cb.guards.Dir = filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(cb.guards.Dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	defer outgoing.Replace(nil)()
	if err := cb.useBridges(parseLines(t, []string{"x 192.0.2.71:1"}), transports{"x": "/x"}, false); err == nil {
		t.Error("the client starts, although there is no place for the files of the program")
	}
}

func parseLines(t *testing.T, texts []string) (lines []bridge.Line) {
	t.Helper()
	for _, text := range texts {
		line, err := bridge.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	return lines
}

// TestTransportFlag checks what the flag accepts, and that mistakes are found. Something that
// may be a bridge line is not repeated then.
func TestTransportFlag(t *testing.T) {
	saved := flag.CommandLine
	t.Cleanup(func() { flag.CommandLine = saved })
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tor, link := filepath.Join(dir, "Tor.exe"), filepath.Join(dir, "lyrebird.exe")
	if err := os.WriteFile(tor, nil, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tor, link); err != nil {
		t.Logf("not trying a symbolic link: %v", err) // Windows only allows them to some
		link = tor
	}
	const missing, wrong = "value of -transport is missing", "tor is not a program for pluggable transports"
	for _, tc := range []struct {
		args    []string
		want    []string // the transports
		wantErr string
	}{
		{[]string{}, nil, ""},
		{[]string{"-transport", "obfs4=" + program}, []string{"obfs4"}, ""},
		{[]string{"-transport", "obfs4,webtunnel=" + program, "-transport", "snowflake=" + program}, []string{"obfs4", "snowflake", "webtunnel"}, ""},
		{[]string{"-transport", "snowflake, OBFS4 =" + program}, []string{"obfs4", "snowflake"}, ""},
		{[]string{"-transport", "obfs4"}, nil, "form name=program"},
		{[]string{"-transport", "=" + program}, nil, "form name=program"},
		{[]string{"-transport", "obfs4="}, nil, "program for obfs4"},
		{[]string{"-transport", "obfs4=" + filepath.Join(t.TempDir(), "gone")}, nil, "program for obfs4"},
		{[]string{"-transport", "obfs4=" + tor}, nil, wrong},
		{[]string{"-transport", "snowflake=" + program, "-transport", "obfs4=" + link}, nil, wrong},
		{[]string{"-transport", "-bridge=192.0.2.77:443"}, nil, missing},
		{[]string{"-transport", "-bridge=" + program}, nil, missing},
		{[]string{"-transport", "-bridge", "192.0.2.77:443"}, nil, missing},
		{[]string{"-debug-log", "\u2013transport=obfs4=" + program}, nil, "option for transports was not understood"},
		{[]string{"-debug-log", "transport=obfs4=" + program, "-transport", "snowflake=" + program}, nil, "option for transports was not understood"},
	} {
		flag.CommandLine = flag.NewFlagSet("tor-client", flag.ContinueOnError)
		flag.CommandLine.SetOutput(io.Discard)
		flag.String("debug-log", "", "")
		read := transportFlag()
		if err := flag.CommandLine.Parse(tc.args); err != nil {
			t.Errorf("%q: %v", tc.args, err)
		}
		programs, err := read(tc.args)
		for name, path := range programs {
			if path != program {
				t.Errorf("%q: %s is at %s", tc.args, name, path)
			}
		}
		if got := slices.Sorted(maps.Keys(programs)); !slices.Equal(got, tc.want) {
			t.Errorf("%q: got %q, want %q", tc.args, got, tc.want)
		}
		if text := fmt.Sprint(err); (err != nil) != (tc.wantErr != "") || !strings.Contains(text, tc.wantErr) || strings.Contains(text, "192.0.2") {
			t.Errorf("%q: the error is %q, want %q", tc.args, text, tc.wantErr)
		}
	}
}

// TestClientIsNoTransport checks that a client which another one starts as a program for a
// transport ends at once. Without this check, the one here prints its version and ends too.
func TestClientIsNoTransport(t *testing.T) {
	const child = "TOR_CLIENT_TEST_TRANSPORT"
	if os.Getenv(child) != "" {
		os.Args = []string{"tor-client", "-version"}
		main()
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestClientIsNoTransport$")
	cmd.Env = append(os.Environ(), child+"=1", "TOR_PT_MANAGED_TRANSPORT_VER=1", "HOME="+t.TempDir())
	out, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.HasPrefix(string(out), "ENV-ERROR ") {
		t.Errorf("ended with %v and wrote %q, want exit status 2 and ENV-ERROR", err, out)
	}
}

// logBuffer collects what several goroutines log.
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

// TestTransportsAreSecret checks that the logs do not say which bridge is used, although the
// program writes all that it knows about it.
func TestTransportsAreSecret(t *testing.T) {
	n := newBridgeNet(t, 1)
	lines := n.behindTransports("fake")
	bridgeNames.Store(hideBridges(lines))
	t.Cleanup(func() { bridgeNames.Store(nil) })
	normal, debug := captureLogs(t, func(logger *slog.Logger) {
		c := &bridgeClient{circuitBuilder: newCircuitBuilder(logger), t: t, cache: &directory.Cache{Dir: t.TempDir()}}
		c.guards.Dir, c.guards.Logger = t.TempDir(), logger
		defer outgoing.Replace(nil)()
		if err := c.useBridges(lines, testTransports(t, "fake"), false); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(c.start(nil), c.use()); err != nil {
			t.Error(err)
		}
		c.bridges[lines[0].Addr].program.Close() // so that all is logged
	})
	for name, text := range map[string]string{"output": normal, "debug log": debug} {
		for _, secret := range []string{"192.0.2.71", "203.0.113.9", "2001:db8::9", "SecretOfTheBridge", "hidden0", fmt.Sprintf("%x", lines[0].Identity)} {
			if strings.Contains(strings.ToLower(text), strings.ToLower(secret)) {
				t.Errorf("the %s has %s:\n%s", name, secret, text)
			}
		}
		if !strings.Contains(text, "bridge [bridge 1] with cert=[bridge 1]") {
			t.Errorf("the %s does not have what the program logs:\n%s", name, text)
		}
	}
}

func TestArgSecrets(t *testing.T) {
	line := parseLines(t, []string{"x 192.0.2.71:1 cert=AbCdEfGh iat-mode=0 url=https://a.example.org:8443/path?x=y ver=0.0.1 addr=203.0.113.9:443 front=name.example.net servername=b.example.org,c.example.org"})[0]
	want := []string{"AbCdEfGh", "https://a.example.org:8443/path?x=y", "a.example.org:8443", "a.example.org", "203.0.113.9:443", "203.0.113.9", "name.example.net",
		"b.example.org,c.example.org", "b.example.org", "c.example.org"}
	if got := argSecrets(line); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
