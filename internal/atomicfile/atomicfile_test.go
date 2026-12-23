package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func check(t *testing.T, path, want string) {
	t.Helper()
	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Errorf("%s has %q, %v; want %q", filepath.Base(path), got, err, want)
	}
}

// TestWriteReplaces verifies that the old file is replaced and not changed, which
// could leave a mixture or a part of it. A second name for the old file shows that.
func TestWriteReplaces(t *testing.T) {
	dir := t.TempDir()
	path, old := filepath.Join(dir, "a.json"), filepath.Join(dir, "old")
	if err := Write(path, []byte("the first")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, old); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	if err := Write(path, []byte("second")); err != nil {
		t.Fatal(err)
	}
	check(t, path, "second")
	check(t, old, "the first")
	if got := names(t, dir); !slices.Equal(got, []string{"a.json", "old"}) {
		t.Errorf("the directory has %q", got)
	}
}

// TestWriteFails uses a directory as the target, which a file cannot replace.
func TestWriteFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.json")
	if err := os.MkdirAll(filepath.Join(path, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("data")); err == nil {
		t.Error("no error")
	}
	if got := names(t, dir); !slices.Equal(got, []string{"a.json"}) {
		t.Errorf("the directory has %q", got)
	}
	if err := Write(filepath.Join(dir, "missing", "a.json"), []byte("data")); err == nil {
		t.Error("no error for a directory that does not exist")
	}
}

func TestWritePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such permissions: a file is protected like its directory")
	}
	path := filepath.Join(t.TempDir(), "a.json")
	for _, want := range []os.FileMode{0600, 0640, 0400} {
		if want != 0600 { // the mode of a new file
			if err := os.Chmod(path, want); err != nil {
				t.Fatal(err)
			}
		}
		if err := Write(path, []byte("data")); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("the mode is %o, want %o", got, want)
		}
	}
}

// TestWriteRemovesLeftovers verifies that crashes do not fill the disk with temporary
// files, and that nothing else is removed.
func TestWriteRemovesLeftovers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.json")
	old := time.Now().Add(-2 * leftoverAge)
	for name, modified := range map[string]time.Time{
		"a.json.1.tmp":  old,
		"a.json.2.tmp":  time.Now(), // in use by another process
		"b.json.1.tmp":  old,
		"a.json.backup": old,
	} {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, modified, modified); err != nil {
			t.Fatal(err)
		}
	}
	if err := Write(path, []byte("data")); err != nil {
		t.Fatal(err)
	}
	want := []string{"a.json", "a.json.2.tmp", "a.json.backup", "b.json.1.tmp"}
	if got := names(t, dir); !slices.Equal(got, want) {
		t.Errorf("the directory has %q, want %q", got, want)
	}
}
