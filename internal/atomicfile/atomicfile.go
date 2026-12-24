// Package atomicfile creates and replaces files in one step.
package atomicfile

import (
	"errors"
	"io/fs"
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
	return write(path, data, os.Rename)
}

// Create is like Write, but never replaces a file: if there is one at path, the error
// wraps fs.ErrExist. So only one of several programs that do this at the same time succeeds.
func Create(path string, data []byte) error {
	return create(path, data, os.Link)
}

// create is Create, with the function that gives a file a second name.
func create(path string, data []byte, link func(oldname, newname string) error) error {
	err := write(path, data, func(temp, path string) error {
		err := link(temp, path) // Unlike os.Rename, it fails if there is a file at path
		if err == nil {
			_ = os.Remove(temp)
		}
		return err
	})
	if err == nil || errors.Is(err, fs.ErrExist) {
		return err
	}
	// Some file systems, such as FAT, have no hard links, and Android does not allow them.
	// This replaces nothing either, but a crash can leave an incomplete file.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err = fill(f, data); err != nil {
		_ = os.Remove(path)
	}
	return err
}

// write writes data to a temporary file, which place then puts at path.
func write(path string, data []byte, place func(temp, path string) error) error {
	removeLeftovers(path)
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp") // mode 0600
	if err != nil {
		return err
	}
	if old, err := os.Stat(path); err == nil {
		_ = f.Chmod(old.Mode().Perm()) // some file systems cannot do that
	}
	err = fill(f, data)
	if err == nil {
		err = place(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// fill writes data to a new file, makes sure that it is on the disk, and closes the file.
func fill(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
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
