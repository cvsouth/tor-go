package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/onion"
)

// Addresses and keys from C Tor's src/test/test_hs_client.c.
const (
	service1  = "4acth47i6kxnvkewtm6q7ib2s3ufpo5sqbsnzjpbi7utijcltosqemad"
	service2  = "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid"
	key1      = "zdsyvn2jq534ugyiuzgjy4267jbtzcjbsgedhshzx5mforyxtryq"
	key2      = "fdreqzjqso7d2ac7qscrxfl5qfpamdvgy5d6cxejcgzc3hvhurmq"
	keyLine1  = service1 + ":descriptor:x25519:" + key1
	keyLine2  = service2 + ":descriptor:x25519:" + key2
	keyLine1b = service1 + ":descriptor:x25519:" + key2
)

func TestParseOnionKey(t *testing.T) {
	want, _ := onion.DecodeOnion(service1)
	for _, text := range []string{
		keyLine1, keyLine1 + "\n", " " + keyLine1 + " \r\n", strings.ReplaceAll(keyLine1, ":", " : "),
		service1 + ":descriptor:x25519:" + strings.ToUpper(key1),
		service1 + ".onion:descriptor:x25519:" + key1, // C Tor also accepts it, although its manual does not
	} {
		service, key, err := parseOnionKey(text)
		if err != nil || service != want {
			t.Errorf("%q: %v", text, err)
			continue
		}
		if got := onionKeyEncoding.EncodeToString(key.Bytes()); !strings.EqualFold(got, key1) {
			t.Errorf("%q: got key %s", text, got)
		}
	}

	for name, text := range map[string]string{
		"empty":                "",
		"no fields":            "secret",
		"public key":           "descriptor:x25519:" + key1,
		"field too many":       keyLine1 + ":secret",
		"other type":           service1 + ":dscriptor:x25519:" + key1,
		"other key type":       service1 + ":descriptor:x448:" + key1,
		"short key":            keyLine1[:len(keyLine1)-1],
		"long key":             keyLine1 + "a",
		"key not in base32":    keyLine1[:len(keyLine1)-1] + "1",
		"key with a line feed": keyLine1[:80] + "\n" + keyLine1[80:len(keyLine1)-1],
		"zero key":             service1 + ":descriptor:x25519:" + strings.Repeat("a", 52),
		"bad address":          strings.Replace(keyLine1, "4acth", "4actg", 1),
		"no address":           ":descriptor:x25519:" + key1,
		"two lines":            keyLine1 + "\n" + keyLine2,
	} {
		_, _, err := parseOnionKey(text)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		for _, secret := range []string{"4act", key1[:8], "secret"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error has what is in the file: %v", name, err)
			}
		}
	}
}

// keyDir returns a private directory with the given files.
func keyDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		writeKeyFile(t, dir, name, text)
	}
	return dir
}

func writeKeyFile(t *testing.T, dir, name, text string) {
	t.Helper()
	// Only the permissions of the directory matter.
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0644); err != nil {
		t.Fatal(err)
	}
}

// checkKey checks which key the client has for a service, "" for none.
func checkKey(t *testing.T, k *onionKeys, address, want, when string) {
	t.Helper()
	got := ""
	service, _ := onion.DecodeOnion(address)
	if key := k.find(service); key != nil {
		got = strings.ToLower(onionKeyEncoding.EncodeToString(key.Bytes()))
	}
	if got != want {
		t.Errorf("%s, the key is %q, want %q", when, got, want)
	}
}

func openTestKeys(t *testing.T, dir string, logger *slog.Logger) *onionKeys {
	t.Helper()
	keys, err := openOnionKeys(dir, logger)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// TestOnionKeyFilesChange checks that the client sees changes without a restart.
func TestOnionKeyFilesChange(t *testing.T) {
	dir := keyDir(t, map[string]string{"alice.auth_private": keyLine1})
	keys := openTestKeys(t, dir, testLogger())
	checkKey(t, keys, service1, key1, "at first")
	checkKey(t, keys, service2, "", "without a file")

	writeKeyFile(t, dir, "bob.auth_private", keyLine2)
	checkKey(t, keys, service2, key2, "after the file was added")
	if err := os.Remove(filepath.Join(dir, "bob.auth_private")); err != nil {
		t.Fatal(err)
	}
	checkKey(t, keys, service2, "", "after the file was removed")

	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	checkKey(t, keys, service1, "", "when others can open the directory")
}

// TestOnionKeyProblems checks that the log says what is wrong with the files, and names
// neither a file nor a service nor a key.
func TestOnionKeyProblems(t *testing.T) {
	dir := keyDir(t, map[string]string{
		"1-bad.auth_private":       "secret",
		service1 + ".auth_private": keyLine1,
		"again.auth_private":       keyLine1b,
		"bob.auth":                 keyLine2,
		".auth_private":            keyLine2,
		"too-long.auth_private":    strings.Repeat("secret", 1000),
		"carol.auth_private2":      keyLine2,
	})
	if err := os.Mkdir(filepath.Join(dir, "folder.auth_private"), 0700); err != nil {
		t.Fatal(err)
	}
	normal, debug := captureLogs(t, func(logger *slog.Logger) {
		keys := openTestKeys(t, dir, logger)
		checkKey(t, keys, service1, key1, "with two files")
		checkKey(t, keys, service2, "", "with files of other names")
		checkKey(t, keys, service2, "", "again")
	})
	for _, want := range []string{
		"keys=1",
		"3 of 8 files ignored",
		"file 1 of the 5 .auth_private files in alphabetical order: it does not have the form",
		"file 3 of the 5 .auth_private files in alphabetical order: a file before it is for the same onion service",
		"file 4 of the 5 .auth_private files in alphabetical order: it is not a file with a key",
		"file 5 of the 5 .auth_private files in alphabetical order: it is not a file with a key",
	} {
		if n := strings.Count(normal, want); n != 1 {
			t.Errorf("%q is in the output %d times, want once:\n%s", want, n, normal)
		}
	}
	for _, name := range []string{service1, service2, key1, key2, "secret", dir, "again", "bob", "carol", "folder", "too-long", "1-bad"} {
		if strings.Contains(strings.ToLower(normal+debug), strings.ToLower(name)) {
			t.Errorf("the log has %q:\n%s%s", name, normal, debug)
		}
	}
}

func TestOnionKeysNeedPrivateDirectory(t *testing.T) {
	file := filepath.Join(keyDir(t, map[string]string{"f": keyLine1}), "f")
	missing := filepath.Join(t.TempDir(), "missing")
	for _, dir := range []string{file, missing} {
		if _, err := openOnionKeys(dir, testLogger()); err == nil || strings.Contains(err.Error(), dir) {
			t.Errorf("%s: %v", dir, err)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	for _, mode := range []os.FileMode{0701, 0710, 0720, 0755, 0777} {
		dir := keyDir(t, map[string]string{"a.auth_private": keyLine1})
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := openOnionKeys(dir, testLogger()); err == nil {
			t.Errorf("a directory with mode %o was accepted", mode)
		}
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != mode {
			t.Errorf("the mode %o was changed", mode)
		}
	}
}

func TestExplainKeyError(t *testing.T) {
	without, with := &onionKeys{}, &onionKeys{dir: "keys"}
	other := errors.New("other")
	for _, tc := range []struct {
		keys *onionKeys
		err  error
		want string
	}{
		{without, nil, "<nil>"},
		{without, other, "other"},
		{without, onion.ErrNeedsClientKey, "see -onion-auth-dir"},
		{with, onion.ErrNeedsClientKey, "put a key for it into the directory given with -onion-auth-dir"},
		{with, onion.ErrWrongClientKey, "which -onion-auth-key prints"},
	} {
		err := tc.err
		if err != nil {
			err = fmt.Errorf("resolve onion service: %w", err)
		}
		if got := tc.keys.explain(err); !errors.Is(got, tc.err) || !strings.Contains(fmt.Sprint(got), tc.want) {
			t.Errorf("%v became %v", tc.err, got)
		}
	}
}

// authKey runs the client with -onion-auth-key and returns what it prints to stdout.
func authKey(t *testing.T, dir, address string, wantStatus int) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if status := runOnionAuthKey(dir, address, &stdout, &stderr); status != wantStatus {
		t.Errorf("exit status %d, want %d; it printed %q", status, wantStatus, stderr.String())
	}
	return stdout.String()
}

func TestOnionAuthKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "keys")
	first := authKey(t, dir, service1+".onion", 0)
	for _, address := range []string{service1, "www." + strings.ToUpper(service1) + ".onion."} {
		if again := authKey(t, dir, address, 0); again != first {
			t.Errorf("printed %q for %s, and before that %q", again, address, first)
		}
	}
	second := authKey(t, dir, "WWW."+strings.ToUpper(service2)+".Onion.", 0)
	if second == first {
		t.Error("two services have the same key")
	}

	// The line is the public half of the key in the file, which has C Tor's name for it.
	for service, printed := range map[string]string{service1: first, service2: second} {
		path := filepath.Join(dir, service+".auth_private")
		text, err := os.ReadFile(path)
		if err != nil || !strings.HasPrefix(string(text), service+":descriptor:x25519:") {
			t.Fatalf("the file has %q, %v", text, err)
		}
		_, key, err := parseOnionKey(string(text))
		if err != nil {
			t.Fatal(err)
		}
		if want := "descriptor:x25519:" + onionKeyEncoding.EncodeToString(key.PublicKey().Bytes()) + "\n"; printed != want {
			t.Errorf("printed %q, want %q", printed, want)
		}
		checkMode(t, path, 0600)
	}
	checkMode(t, dir, 0700)
	if keys, problems, err := readOnionKeys(dir); len(keys) != 2 || len(problems) != 0 || err != nil {
		t.Errorf("the client reads %d keys, %q, %v", len(keys), problems, err)
	}
}

// TestOnionAuthKeyAtOnce has several runs that all find no key for the service. The public
// key that each of them prints must be that of the private key that is kept.
func TestOnionAuthKeyAtOnce(t *testing.T) {
	for range 10 {
		dir := keyDir(t, nil)
		printed := make([]string, 8)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range printed {
			wg.Go(func() {
				<-start
				printed[i] = authKey(t, dir, service1, 0)
			})
		}
		close(start)
		wg.Wait()
		kept := authKey(t, dir, service1, 0)
		for _, line := range printed {
			if line != kept {
				t.Fatalf("a run printed %q, but the key that is kept is %q", line, kept)
			}
		}
	}
}

// TestOnionAuthKeyWaits has another run that has not yet finished its file, which can happen
// where there are no hard links.
func TestOnionAuthKeyWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = service1 + ".auth_private"
		dir := keyDir(t, map[string]string{name: ""})
		go func() {
			time.Sleep(200 * time.Millisecond)
			writeKeyFile(t, dir, name, keyLine1)
		}()
		_, key, err := parseOnionKey(keyLine1)
		if err != nil {
			t.Fatal(err)
		}
		want := "descriptor:x25519:" + onionKeyEncoding.EncodeToString(key.PublicKey().Bytes()) + "\n"
		if printed := authKey(t, dir, service1, 0); printed != want {
			t.Errorf("printed %q, want %q", printed, want)
		}
	})
}

func checkMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if info, err := os.Stat(path); runtime.GOOS != "windows" && (err != nil || info.Mode().Perm() != want) {
		t.Errorf("%s: %v, %v; want mode %o", path, info, err, want)
	}
}

func TestOnionAuthKeyFails(t *testing.T) {
	// It never replaces a file.
	broken := keyLine1 + "x"
	dir := keyDir(t, map[string]string{service1 + ".auth_private": broken})
	for _, args := range [][2]string{{dir, service1}, {"", service1}, {dir, "example.com"}, {dir, "../" + service1[3:]}} {
		if out := authKey(t, args[0], args[1], 1); out != "" {
			t.Errorf("%q: printed %q", args, out)
		}
	}
	if text, _ := os.ReadFile(filepath.Join(dir, service1+".auth_private")); string(text) != broken {
		t.Errorf("the file was changed to %q", text)
	}
}

// TestClientFailsWithoutItsKeys verifies that a client that cannot protect or read the
// user's keys does not start.
func TestClientFailsWithoutItsKeys(t *testing.T) {
	const env = "TOR_CLIENT_ONION_AUTH_DIR"
	if dir := os.Getenv(env); dir != "" {
		os.Args = []string{"tor-client", "-socks-addr", "127.0.0.1:0", "-onion-auth-dir", dir}
		main()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestClientFailsWithoutItsKeys$")
	cmd.Env = append(os.Environ(), env+"="+filepath.Join(t.TempDir(), "missing"), "HOME="+t.TempDir())
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "-onion-auth-dir") {
		t.Errorf("client ended with %v, want exit status 1; it printed %q", err, out)
	}
}
