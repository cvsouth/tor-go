package pt

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
)

// follow returns a function that handles the lines of a new run of the program, until there is
// an error in one. fail gets the error and ends the program, which takes some time. Meanwhile,
// it is not used any more, whatever it writes.
func (p *Program) follow(fail func(error)) func(line string) {
	failed := false
	return func(line string) {
		if failed {
			return
		}
		if err := p.handleLine(line); err != nil {
			failed = true
			p.setReady(false)
			fail(err)
		}
	}
}

// handleLine handles a line that the program has written to its standard output. After an
// error, the program is of no use.
func (p *Program) handleLine(line string) error {
	keyword, args, _ := strings.Cut(line, " ")
	switch keyword {
	case "VERSION":
		if args != "1" {
			return errors.New("it does not speak version 1 of the protocol")
		}
		p.speaks.Store(true)
	case "VERSION-ERROR", "ENV-ERROR", "PROXY-ERROR":
		return fmt.Errorf("it reports %s", p.hide(line))
	case "CMETHOD":
		return p.addMethod(strings.Fields(args))
	case "CMETHOD-ERROR":
		p.logger.Warn("pluggable transport program cannot offer a transport", "program", p.name, "err", p.hide(args))
	case "CMETHODS":
		p.setReady(true)
	case "LOG":
		p.log(args)
	default: // STATUS, or something newer
		p.logLine(line)
		if strings.Contains(line, "[notice] Tor ") && !p.speaks.Load() { // The first line of C Tor
			return fmt.Errorf("%w but Tor itself, which would connect without the bridges", errWrongProgram)
		}
	}
	return nil
}

func (p *Program) logLine(line string) {
	p.logger.Debug("pluggable transport program wrote a line", "program", p.name, "text", p.hide(line))
}

// addMethod notes where the program takes connections for a transport.
func (p *Program) addMethod(args []string) error {
	if len(args) < 3 {
		return errors.New("it wrote an incomplete CMETHOD line")
	}
	if args[1] != "socks5" {
		return fmt.Errorf("it wants %s for %s, which is not supported", p.hide(args[1]), p.hide(args[0]))
	}
	addr, err := netip.ParseAddrPort(args[2])
	if err != nil || !addr.Addr().IsLoopback() {
		// The client promises to connect to nothing but bridges.
		return fmt.Errorf("the address for %s is not on this computer", p.hide(args[0]))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.methods[args[0]] = addr
	return nil
}

// log logs what follows LOG: SEVERITY=notice MESSAGE="text".
func (p *Program) log(args string) {
	values := keyValues(args)
	level := slog.LevelDebug
	switch values["SEVERITY"] {
	case "error", "warning":
		level = slog.LevelWarn
	case "notice":
		level = slog.LevelInfo
	}
	text, ok := values["MESSAGE"]
	if !ok {
		text = args
	}
	p.logger.Log(p.ctx, level, "pluggable transport program: "+p.hide(text), "program", p.name)
}

// keyValues reads items of the form key=value or key="quoted value", with spaces between
// them. It stops at one that is malformed.
func keyValues(s string) map[string]string {
	values := make(map[string]string)
	for {
		key, rest, ok := strings.Cut(strings.TrimLeft(s, " "), "=")
		if !ok {
			return values
		}
		value, after, _ := strings.Cut(rest, " ")
		if strings.HasPrefix(rest, `"`) {
			quoted, err := strconv.QuotedPrefix(rest)
			if err != nil {
				return values
			}
			value, _ = strconv.Unquote(quoted)
			after = rest[len(quoted):]
		}
		values[key], s = value, after
	}
}

// maxLine is how much of a line lineWriter keeps.
const maxLine = 64 * 1024

// lineWriter calls line for each line that is written to it.
type lineWriter struct {
	line func(string)
	rest []byte // The beginning of the next line
}

func (w *lineWriter) Write(b []byte) (int, error) {
	n := len(b)
	for {
		end, after, found := bytes.Cut(b, []byte("\n"))
		w.rest = append(w.rest, end[:min(len(end), maxLine-len(w.rest))]...)
		if !found {
			return n, nil
		}
		w.line(strings.TrimRight(string(w.rest), "\r"))
		w.rest, b = w.rest[:0], after
	}
}
