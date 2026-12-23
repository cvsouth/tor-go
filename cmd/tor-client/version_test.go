package main

import (
	"errors"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"testing"
)

func TestVersionFrom(t *testing.T) {
	module := func(v string) *debug.BuildInfo { return &debug.BuildInfo{Main: debug.Module{Version: v}} }
	for _, tt := range []struct {
		name string
		set  string
		info *debug.BuildInfo
		want string
	}{
		{"release build", "v0.1.80", module("v0.1.80"), "v0.1.80"},
		{"the version set at build time wins", "v0.1.80", module("v0.1.79"), "v0.1.80"},
		{"go run or go install of a version", "dev", module("v0.1.80"), "v0.1.80"},
		{"go build in a checkout", "dev", module("v0.1.81-0.20261223183843-534f7ac28906+dirty"), "v0.1.81-0.20261223183843-534f7ac28906+dirty"},
		{"go run in a checkout", "dev", module("(devel)"), "dev"},
		{"no module version", "dev", module(""), "dev"},
		{"no build information", "dev", nil, "dev"},
	} {
		if got := versionFrom(tt.set, tt.info); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

// TestVersionFlag runs this test binary again as the program itself. It must
// print the version and exit, without a connection or a file in the home directory.
func TestVersionFlag(t *testing.T) {
	if os.Getenv("TOR_CLIENT_RUN_MAIN") == "1" {
		os.Args = []string{"tor-client", "-version"}
		main()
		os.Exit(0) // main has returned; do not run the rest of the tests
	}
	home := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestVersionFlag$")
	cmd.Env = append(os.Environ(), "TOR_CLIENT_RUN_MAIN=1", "HOME="+home, "USERPROFILE="+home)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("tor-client -version: %v\n%s", err, out)
	}
	if got, want := strings.TrimSpace(string(out)), "Daphne Tor Client "+currentVersion(); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Errorf("home directory has %d entries (%v), want none", len(entries), err)
	}
}

// TestUnexpectedArgument verifies that the client does not start if it is given an
// argument that it would ignore, such as a flag without its dash.
func TestUnexpectedArgument(t *testing.T) {
	const child = "TOR_CLIENT_TEST_ARGUMENTS"
	if args := os.Getenv(child); args != "" {
		os.Args = append([]string{"tor-client"}, strings.Fields(args)...)
		main()
		os.Exit(0)
	}
	// A client that ignores the argument ends here too, but with another status.
	for _, args := range []string{"-version debug-log", "-socks-addr 192.0.2.1:0 version"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestUnexpectedArgument$")
		cmd.Env = append(os.Environ(), child+"="+args, "HOME="+t.TempDir())
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 {
			t.Errorf("%s: ended with %v, want exit status 2", args, err)
		}
		if got := string(out); !strings.Contains(got, "unexpected argument") || !strings.Contains(got, "-socks-addr address") {
			t.Errorf("%s: printed %q, want the argument and the usage", args, got)
		}
	}
}
