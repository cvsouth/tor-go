// Package atomicfile replaces files in one step.
package atomicfile

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// leftoverAge is how old a temporary file must be before it counts as left over from
// a crash. A younger one may be in use by another process.
const leftoverAge = time.Hour

// Write writes data to the file at path. If that fails, for example because the disk
// is full, or the computer crashes meanwhile, the old file stays as it was. A new
// file can only be read by its owner; an existing one keeps its permissions.
func Write(path string, data []byte) error {
	removeLeftovers(path)
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp") // mode 0600
	if err != nil {
		return err
	}
	if old, err := os.Stat(path); err == nil {
		_ = f.Chmod(old.Mode().Perm()) // some file systems cannot do that
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// removeLeftovers removes the temporary files of writes to path that a crash cut off.
func removeLeftovers(path string) {
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), filepath.Base(path)+".") || !strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > leftoverAge {
			_ = os.Remove(filepath.Join(filepath.Dir(path), e.Name()))
		}
	}
}
