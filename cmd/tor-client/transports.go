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

	"github.com/cvsouth/tor-go/pt"
)

// transportPatience is how long a relay behind a pluggable transport may take for the link
// handshake. Some say that they have connected before they begin to look for a way to the
// bridge, which can take snowflake more than a minute.
const transportPatience = 2 * time.Minute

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
			for _, transport := range strings.Split(names, ",") {
				programs[transport] = path
			}
		}
		return programs, nil
	}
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
	for path, names := range needed {
		program := pt.Start(path, names, state, cb.logger)
		for _, b := range cb.bridges {
			if b.line.Transport != "" && programs[b.line.Transport] == path {
				b.program = program
			}
		}
	}
	return nil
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
