package pt

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

// modeVariable has the test binary act as a transport program, or as a client that
// starts one. Its value says how it behaves.
const modeVariable = "TOR_GO_TEST_TRANSPORT"

func TestMain(m *testing.M) {
	switch mode := os.Getenv(modeVariable); mode {
	case "":
		minRestartDelay = 10 * time.Millisecond
		// With the race detector, each program would sleep for a second when it ends.
		_ = os.Setenv("GORACE", "atexit_sleep_ms=0")
		os.Exit(m.Run())
	default:
		if program, ok := strings.CutPrefix(mode, "client that dies: "); ok {
			dyingClient(program)
		}
		transportProgram(mode)
	}
}

// transportProgram is a transport program. Its transports are called fake and other. The
// first one sends everything back that the client says to the bridge, after the address and
// the arguments that it got.
func transportProgram(mode string) {
	fmt.Fprintln(os.Stderr, "text on standard error, secret")
	switch mode {
	case "ends at once":
		os.Exit(3)
	case "child":
		time.Sleep(2 * killDelay)
		return
	case "is Tor":
		fmt.Println("Dec 24 04:26:54.700 [notice] Tor 0.4.9.18 running on Linux with Libevent 2.1.12-stable.")
		signal.Ignore(syscall.SIGTERM) // It does not look at its input either
		time.Sleep(time.Minute)
	case "says nothing":
		time.Sleep(time.Minute)
	case "slow":
		fmt.Println("VERSION 1")
		_, _ = io.Copy(io.Discard, os.Stdin)
	case "quotes Tor":
		fmt.Println("VERSION 1")
		fmt.Println("[notice] Tor 0.4.9.18 is what this program works with")
		describeTransports(mode)
	case "another version":
		fmt.Println("VERSION 2")
	case "no version":
		fmt.Println("VERSION-ERROR no-version")
	case "error in environment":
		fmt.Println("ENV-ERROR no state directory, secret")
	default:
		fmt.Println("VERSION 1")
		describeTransports(mode)
	}
	if mode == "ignores its input" {
		terminated := make(chan os.Signal, 1)
		signal.Notify(terminated, syscall.SIGTERM)
		<-terminated
	} else {
		_, _ = io.Copy(io.Discard, os.Stdin) // until the client closes it
	}
	time.Sleep(10 * time.Millisecond)
	fmt.Println(`LOG SEVERITY=notice MESSAGE="goodbye"`)
}

func describeTransports(mode string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				panic(err)
			}
			go serveSOCKS(conn, mode)
		}
	}()
	addr := ln.Addr().String()
	switch mode {
	case "SOCKS4":
		fmt.Println("CMETHOD fake socks4 " + addr)
	case "address of another computer":
		fmt.Println("CMETHOD secret socks5 192.0.2.1:9001")
	case "error after a transport":
		fmt.Println("CMETHOD fake socks5 " + addr)
		fmt.Println("CMETHOD other secret " + addr)
	case "incomplete line":
		fmt.Println("CMETHOD fake socks5")
	default:
		fmt.Println(`STATUS TYPE=version IMPLEMENTATION="fake" VERSION="1"`)
		fmt.Println("SOMETHING-NEW x")
		wants := fmt.Sprintf("wants %q in\n%s", os.Getenv("TOR_PT_CLIENT_TRANSPORTS"), os.Getenv("TOR_PT_STATE_LOCATION"))
		fmt.Printf("LOG SEVERITY=notice MESSAGE=%q\n", wants)
		fmt.Println("LOG SEVERITY=warning MESSAGE=unquoted")
		fmt.Println(`LOG SEVERITY=warning MESSAGE="refused by secret"`)
		fmt.Println("CMETHOD fake socks5 " + addr)
		fmt.Println("CMETHOD-ERROR other it is broken, secret")
	}
	fmt.Println("CMETHODS DONE")
}

// serveSOCKS is the program's SOCKS5 proxy.
func serveSOCKS(conn net.Conn, mode string) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	read := func(n int) []byte {
		b := make([]byte, n)
		_, _ = io.ReadFull(r, b)
		return b
	}
	hello := read(2)
	methods := read(int(hello[1]))
	var user, pass []byte
	if mode == "wants a password" {
		_, _ = conn.Write([]byte{5, 2})
		return
	}
	if len(methods) == 2 && mode != "takes no arguments" {
		_, _ = conn.Write([]byte{5, 2})
		user = read(int(read(2)[1]))
		pass = read(int(read(1)[0]))
		if mode == "refuses arguments" {
			_, _ = conn.Write([]byte{1, 1})
			return
		}
		_, _ = conn.Write([]byte{1, 0})
	} else {
		_, _ = conn.Write([]byte{5, 0})
	}
	request := read(4)
	ip, _ := netip.AddrFromSlice(read(map[byte]int{1: 4, 4: 16}[request[3]]))
	port := read(2)
	addr := netip.AddrPortFrom(ip, uint16(port[0])<<8|uint16(port[1]))
	greeting := fmt.Sprintf("%x %x %v %q %q\n", hello, methods, addr, user, pass)
	switch mode {
	case "bridge refuses":
		_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	case "never connects":
		_, _ = io.Copy(io.Discard, r)
		return
	case "slow bridge":
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		time.Sleep(time.Hour)
		_, _ = conn.Write([]byte(greeting))
	case "answers with a name":
		_, _ = conn.Write([]byte("\x05\x00\x00\x03\x04name\x00\x50" + greeting))
	case "answers with IPv6":
		_, _ = conn.Write([]byte("\x05\x00\x00\x04" + strings.Repeat("x", 18) + greeting))
	default:
		_, _ = conn.Write([]byte("\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50" + greeting))
	}
	if mode == "dies before its child" {
		path, _ := os.Executable()
		child := exec.Command(path)
		child.Env = append(os.Environ(), modeVariable+"=child")
		child.Stdout = os.Stdout
		if err := child.Start(); err != nil {
			panic(err)
		}
	}
	if strings.HasPrefix(mode, "dies") {
		time.Sleep(10 * time.Millisecond)
		os.Exit(1)
	}
	_, _ = io.Copy(conn, r)
}
