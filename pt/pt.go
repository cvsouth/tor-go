// Package pt runs pluggable transports: programs that disguise the connection to a bridge,
// for example lyrebird for obfs4. It starts them and connects through them by the "managed
// proxy" protocol of pt-spec, version 1, as C Tor does.
package pt

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// readyTimeout is how long to wait for a program that is starting. It normally takes
	// far less than a second.
	readyTimeout = 10 * time.Second
	// stopTimeout is how long a program that was told to end may take for it.
	stopTimeout = time.Second
	// killDelay is how long the program may take for all steps of that before it is killed. When
	// it has ended, a child of it can hold its output open, which is read for as long.
	killDelay = 2 * stopTimeout
	// maxRestartDelay limits the wait before a program that has ended is started again. C
	// Tor waits a second each time. Here the wait grows, for a program that cannot work.
	maxRestartDelay = time.Minute
)

// Changed by tests.
var (
	minRestartDelay = time.Second
	// startTimeout is how long a program may take to get ready before it is ended. It is much
	// more than readyTimeout, for a computer that is very busy.
	startTimeout = time.Minute
)

// errWrongProgram means that the program does not speak the protocol at all. Nobody knows what
// it does instead, so it is not started again.
var errWrongProgram = errors.New("it is not a program for pluggable transports")

// Program is a program that offers transports. It is started again whenever it ends.
type Program struct {
	path       string
	name       string // For logs
	transports []string
	stateDir   string
	hide       func(string) string
	logger     *slog.Logger

	ctx    context.Context // Done when the program is to end for good
	cancel func()
	ended  chan struct{} // Closed when it has

	speaks atomic.Bool // Whether it has begun to speak the protocol, now or before

	mu      sync.Mutex
	wrong   error                     // Set if it was ended for good because of errWrongProgram
	methods map[string]netip.AddrPort // Where it takes connections for each transport
	ready   bool                      // Whether methods is complete
	changed chan struct{}             // Closed when ready changes
}

// Start starts the program at path for the transports. It may keep files in stateDir. What it
// writes can name addresses that only it knows, so all of that goes through hide before it is
// logged or part of an error.
func Start(path string, transports []string, stateDir string, hide func(string) string, logger *slog.Logger) *Program {
	if abs, err := filepath.Abs(stateDir); err == nil {
		stateDir = abs // as pt-spec wants it
	}
	p := &Program{
		path: path, name: filepath.Base(path), transports: transports, stateDir: stateDir, hide: hide, logger: logger,
		ended: make(chan struct{}), methods: make(map[string]netip.AddrPort), changed: make(chan struct{}),
	}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	go p.keepRunning()
	return p
}

// Close ends the program and waits for it. If the client dies without calling it, the
// program ends too, because its standard input is closed then.
func (p *Program) Close() {
	p.cancel()
	<-p.ended
}

func (p *Program) keepRunning() {
	defer close(p.ended)
	runtime.LockOSThread() // Linux ends the program with the thread that has started it
	defer runtime.UnlockOSThread()
	delay := minRestartDelay
	for {
		began := time.Now()
		err := p.run()
		if p.ctx.Err() != nil {
			return
		}
		if errors.Is(err, errWrongProgram) {
			p.logger.Error("pluggable transport program was ended", "program", p.name, "err", err)
			p.mu.Lock()
			p.wrong = err
			p.mu.Unlock()
			p.cancel()
			return
		}
		if time.Since(began) > maxRestartDelay {
			delay = minRestartDelay
		}
		p.logger.Warn("pluggable transport program ended, starting it again", "program", p.name, "err", err, "in", delay)
		select {
		case <-time.After(delay):
		case <-p.ctx.Done():
			return
		}
		delay = min(2*delay, maxRestartDelay)
	}
}

// run runs the program until it ends, it breaks the protocol, or p.ctx is done.
func (p *Program) run() error {
	ctx, cancel := context.WithCancelCause(p.ctx)
	defer cancel(nil)
	cmd := exec.CommandContext(ctx, p.path)
	cmd.Env = p.environment(os.Environ())
	cmd.SysProcAttr = processAttributes()
	cmd.Stdout = &lineWriter{line: p.follow(cancel)}
	cmd.Stderr = &lineWriter{line: p.logLine}
	defer time.AfterFunc(startTimeout, func() {
		if err := p.checkReady(); err != nil {
			cancel(err)
		}
	}).Stop()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	// The steps of pt-spec to end a program: close its input, SIGTERM, and SIGKILL. The
	// last one is up to cmd.Wait. Windows only has the first one and the last one.
	cmd.WaitDelay = killDelay
	cmd.Cancel = func() error {
		if errors.Is(context.Cause(ctx), errWrongProgram) {
			return cmd.Process.Kill() // It may be about to connect to something
		}
		time.AfterFunc(stopTimeout, func() { _ = cmd.Process.Signal(syscall.SIGTERM) })
		return stdin.Close()
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	err = cmd.Wait()
	p.setReady(false)
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if err == nil {
		err = errors.New("it reported no error")
	}
	return err
}

// environment returns the environment for the program: that of the client, with what
// pt-spec says to tell it.
func (p *Program) environment(own []string) []string {
	var env []string
	for _, v := range own {
		if !strings.HasPrefix(strings.ToUpper(v), "TOR_PT_") {
			env = append(env, v)
		}
	}
	return append(env,
		"TOR_PT_MANAGED_TRANSPORT_VER=1",
		"TOR_PT_CLIENT_TRANSPORTS="+strings.Join(p.transports, ","),
		"TOR_PT_STATE_LOCATION="+p.stateDir,
		"TOR_PT_EXIT_ON_STDIN_CLOSE=1",
	)
}

// checkReady returns an error if the program has not said all about its transports yet.
func (p *Program) checkReady() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.ready:
		return nil
	case p.speaks.Load():
		return fmt.Errorf("it was not ready after %v", startTimeout)
	default:
		return fmt.Errorf("%w: it did not say so in %v", errWrongProgram, startTimeout)
	}
}

// setReady notes whether the program has said all about its transports.
func (p *Program) setReady(ready bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !ready {
		clear(p.methods)
	}
	p.ready = ready
	close(p.changed)
	p.changed = make(chan struct{})
}

// proxyFor returns the address at which the program takes connections for the transport.
// If the program is starting, it waits for that. The channel is closed when it has ended.
func (p *Program) proxyFor(transport string) (netip.AddrPort, <-chan struct{}, error) {
	timeout := time.NewTimer(readyTimeout)
	defer timeout.Stop()
	for {
		p.mu.Lock()
		addr, ready, changed := p.methods[transport], p.ready, p.changed
		p.mu.Unlock()
		switch {
		case ready && addr.IsValid():
			return addr, changed, nil
		case ready:
			return netip.AddrPort{}, nil, fmt.Errorf("%s does not offer the transport", p.name)
		}
		select {
		case <-changed:
		case <-timeout.C:
			return netip.AddrPort{}, nil, fmt.Errorf("%s has not started to work as a program for pluggable transports", p.name)
		case <-p.ctx.Done():
			p.mu.Lock()
			defer p.mu.Unlock()
			return netip.AddrPort{}, nil, fmt.Errorf("%s was ended: %w", p.name, cmp.Or(p.wrong, p.ctx.Err()))
		}
	}
}
