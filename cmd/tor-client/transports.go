package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cvsouth/tor-go/bridge"
	"github.com/cvsouth/tor-go/pt"
)

// transportPatience is how long a relay behind a pluggable transport may take for the link
// handshake. Some say that they have connected before they begin to look for a way to the
// bridge, which can take snowflake more than a minute. Those in promptTransports do not, so
// they get no more time than a relay without a transport.
const transportPatience = 2 * time.Minute

var promptTransports = []string{"obfs4", "webtunnel"}

// transports has the path of the program for each pluggable transport that the user has set.
type transports map[string]string

// transportFlag defines the flag that sets them, for example obfs4=/usr/bin/lyrebird. As in a
// torrc, there can be more than one name: obfs4,snowflake=/usr/bin/lyrebird. The function that
// it returns has to be called after flag.Parse, for the reasons that bridgeFlags has.
func transportFlag() func(args []string) (transports, error) {
	var texts []string
	flag.Func("transport", "connect to bridges that need a pluggable transport by means of the program for it, given as `name=program`, for example obfs4=/usr/bin/lyrebird. Can be given several times",
		func(text string) error {
			texts = append(texts, text)
			return nil
		})
	return func(args []string) (transports, error) {
		if err := misread(args, len(texts), "transport"); err != nil {
			return nil, err
		}
		programs := make(transports)
		for _, text := range texts {
			names, name, found := strings.Cut(text, "=")
			if strings.HasPrefix(names, "-") {
				return nil, missingValue("transport")
			}
			if !found || names == "" {
				return nil, errors.New("the value of -transport does not have the form name=program")
			}
			path, err := exec.LookPath(name)
			if err != nil {
				return nil, fmt.Errorf("cannot use the program for %s: %w", names, err)
			}
			if isTor(path) {
				return nil, errors.New("tor is not a program for pluggable transports, and it would connect to the Tor network directly. " +
					"The one in the Tor Expert Bundle is lyrebird, in the folder pluggable_transports next to tor")
			}
			for _, transport := range strings.Split(names, ",") {
				programs[strings.ToLower(strings.TrimSpace(transport))] = path
			}
		}
		return programs, nil
	}
}

// isTor reports whether the program is C Tor, going by its name or that of the file that it is
// a symbolic link to. Without arguments, Tor starts as an ordinary client.
func isTor(path string) bool {
	target, _ := filepath.EvalSymlinks(path)
	return slices.ContainsFunc([]string{path, target}, func(file string) bool {
		return strings.TrimSuffix(strings.ToLower(filepath.Base(file)), ".exe") == "tor"
	})
}

// startPrograms starts the programs that the bridges need. They end with this process.
func (cb *circuitBuilder) startPrograms(programs transports) error {
	needed := make(map[string][]string) // names of transports, by path of the program
	for _, b := range cb.bridges {
		if name := b.line.Transport; name != "" && !slices.Contains(needed[programs[name]], name) {
			needed[programs[name]] = append(needed[programs[name]], name)
		}
	}
	if len(needed) == 0 {
		return nil
	}
	state, err := transportState(cb.guards.Dir)
	if err != nil {
		return fmt.Errorf("the programs for pluggable transports need a directory: %w", err)
	}
	if cb.guards.Dir == "" {
		cb.tempState = state
	}
	for path, names := range needed {
		program := pt.Start(path, names, state, hideRelays, cb.logger)
		for _, b := range cb.bridges {
			if b.line.Transport != "" && programs[b.line.Transport] == path {
				b.program = program
			}
		}
	}
	return nil
}

// whyUnused returns why the client does not use one of the lines, or "" if it does.
func whyUnused(line bridge.Line, lines []bridge.Line, programs transports) string {
	switch {
	case line.Transport != "" && programs[line.Transport] == "":
		return "it needs the pluggable transport " + line.Transport +
			". Set the program for that, for example with -transport " + line.Transport + "=/usr/bin/lyrebird"
	case line.Transport == "" && slices.ContainsFunc(lines, func(other bridge.Line) bool {
		return other.Addr == line.Addr && other.Transport != ""
	}): // A connection without it would show others what is at that address
		return "another line has the same address with a pluggable transport"
	}
	return ""
}

// transportState returns the directory that the programs can keep files in. dir is the one
// for the files of the client, or empty if there is none.
func transportState(dir string) (string, error) {
	if dir == "" {
		return os.MkdirTemp("", "tor-client-")
	}
	dir = filepath.Join(dir, "pt_state")
	return dir, os.MkdirAll(dir, 0700)
}
