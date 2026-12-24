package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/cvsouth/tor-go/internal/atomicfile"
	"github.com/cvsouth/tor-go/internal/warnlimit"
	"github.com/cvsouth/tor-go/onion"
)

// onionKeys is the directory with the user's keys for onion services with client
// authorization. It has the format of C Tor's ClientOnionAuthDir: a file for each service.
//
// It is read again whenever a key is needed, so new files work without a restart. What is
// logged about it names neither services nor files, as those often have the service's name.
type onionKeys struct {
	dir      string // "" if the user has none
	logger   *slog.Logger
	warnings warnlimit.Limit
}

const (
	onionKeyExtension = ".auth_private"
	maxOnionKeyFile   = 4096
)

var onionKeyEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// openOnionKeys returns an error if the directory cannot be used. Files that cannot are
// only worth a warning, as in C Tor.
func openOnionKeys(dir string, logger *slog.Logger) (*onionKeys, error) {
	k := &onionKeys{dir: dir, logger: logger}
	if dir == "" {
		return k, nil
	}
	keys, problems, err := readOnionKeys(dir)
	if err != nil {
		return nil, err
	}
	logger.Info("read the keys for onion services", "keys", len(keys))
	k.warn(problems)
	return k, nil
}

// find returns the key for a service, or nil if there is none. If there may be one that
// cannot be used, it warns the user.
func (k *onionKeys) find(service [32]byte) *ecdh.PrivateKey {
	if k.dir == "" {
		return nil
	}
	keys, problems, err := readOnionKeys(k.dir)
	if err != nil {
		k.warn([]string{err.Error()})
	}
	if keys[service] == nil {
		k.warn(problems)
	}
	return keys[service]
}

func (k *onionKeys) warn(problems []string) {
	for _, problem := range problems {
		if k.warnings.Allow(problem) {
			k.logger.Warn("problem with the keys for onion services", "problem", problem)
		}
	}
}

// explain adds to an error about a key what the user can do.
func (k *onionKeys) explain(err error) error {
	switch {
	case errors.Is(err, onion.ErrWrongClientKey):
		return fmt.Errorf("%w: ask its owner to let in your public key, which -onion-auth-key prints, or to give you a new key", err)
	case errors.Is(err, onion.ErrNeedsClientKey) && k.dir == "":
		return fmt.Errorf("%w: if you have a key, or its owner would let you in, see -onion-auth-dir", err)
	case errors.Is(err, onion.ErrNeedsClientKey):
		return fmt.Errorf("%w: put a key for it into the directory given with -onion-auth-dir, which needs no restart", err)
	}
	return err
}

// readOnionKeys returns the keys in a directory by service, and what is wrong with files
// that it does not use. If several files are for the same service, the first one counts.
func readOnionKeys(dir string) (keys map[[32]byte]*ecdh.PrivateKey, problems []string, err error) {
	if err := checkPrivateDir(dir); err != nil {
		return nil, nil, fmt.Errorf("cannot use the directory given with -onion-auth-dir: %w", err)
	}
	entries, err := os.ReadDir(dir) // in alphabetical order
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read the directory given with -onion-auth-dir: %w", withoutPath(err))
	}
	var names []string
	for _, e := range entries {
		if name := e.Name(); strings.HasSuffix(name, onionKeyExtension) && name != onionKeyExtension {
			names = append(names, name)
		}
	}
	if others := len(entries) - len(names); others > 0 {
		problems = append(problems, fmt.Sprintf("%d of %d files ignored, as their names do not end in %s", others, len(entries), onionKeyExtension))
	}

	keys = make(map[[32]byte]*ecdh.PrivateKey)
	for i, name := range names {
		service, key, err := readOnionKey(filepath.Join(dir, name))
		if err == nil && keys[service] != nil {
			err = errors.New("a file before it is for the same onion service")
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("file %d of the %d %s files in alphabetical order: %v", i+1, len(names), onionKeyExtension, err))
			continue
		}
		keys[service] = key
	}
	return keys, problems, nil
}

// checkPrivateDir returns an error unless only the user can open the directory. That
// protects all files in it, so, as in C Tor, their own permissions do not matter. C Tor
// changes the permissions of the directory if need be. But somebody may have read the keys
// by then, and if it is the wrong directory, such as /tmp, that breaks other programs.
func checkPrivateDir(dir string) error {
	info, err := os.Stat(dir)
	switch {
	case err != nil:
		return withoutPath(err)
	case !info.IsDir():
		return errors.New("it is not a directory")
	case runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0: // The mode says nothing about others on Windows
		return errors.New("other users may be able to open it, so change its permissions with chmod 700")
	}
	return nil
}

// withoutPath returns the cause of an error from package os, without the name of the file.
func withoutPath(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

func readOnionKey(path string) (service [32]byte, key *ecdh.PrivateKey, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return service, nil, withoutPath(err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxOnionKeyFile {
		return service, nil, errors.New("it is not a file with a key")
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return service, nil, withoutPath(err)
	}
	return parseOnionKey(string(text))
}

// parseOnionKey parses the contents of a file. Its errors do not quote them.
func parseOnionKey(text string) (service [32]byte, key *ecdh.PrivateKey, err error) {
	fields := strings.Split(text, ":")
	for i, field := range fields {
		fields[i] = strings.TrimSpace(field)
	}
	if len(fields) != 4 || fields[1] != "descriptor" || fields[2] != "x25519" {
		return service, nil, errors.New("it does not have the form <56 characters of the address>:descriptor:x25519:<52 characters of the key>")
	}
	if service, err = onion.DecodeOnion(fields[0]); err != nil {
		return service, nil, errors.New("it does not begin with the address of an onion service")
	}
	secret, err := onionKeyEncoding.DecodeString(strings.ToUpper(fields[3]))
	if err != nil || len(secret) != 32 || [32]byte(secret) == [32]byte{} {
		return service, nil, errors.New("the part after the last colon is not a private key of 52 characters")
	}
	key, err = ecdh.X25519().NewPrivateKey(secret)
	return service, key, err
}

// runOnionAuthKey prints the user's public key for a service, for the flag -onion-auth-key.
// It returns the exit status.
func runOnionAuthKey(dir, address string, stdout, stderr io.Writer) int {
	key, isNew, err := onionKeyFor(dir, address)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "no key for the onion service: %v\n", err)
		return 1
	}
	if isNew {
		_, _ = fmt.Fprintln(stderr, "Made a new key pair. The private key is in the directory given with -onion-auth-dir.")
	}
	_, _ = fmt.Fprintln(stderr, "Give this public key to the owner of the onion service, who has to add it to the clients that it lets in:")
	_, _ = fmt.Fprintf(stdout, "descriptor:x25519:%s\n", onionKeyEncoding.EncodeToString(key.PublicKey().Bytes()))
	return 0
}

// onionKeyFor returns the key for a service from the directory. If there is none, it makes
// one, and the directory too if need be.
func onionKeyFor(dir, address string) (key *ecdh.PrivateKey, isNew bool, err error) {
	if dir == "" {
		return nil, false, errors.New("name the directory for your keys with -onion-auth-dir")
	}
	service, err := onion.DecodeOnion(address)
	if err != nil {
		return nil, false, fmt.Errorf("that is not the address of one: %w", err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, false, err
	}
	keys, _, err := readOnionKeys(dir)
	if err != nil {
		return nil, false, err
	}
	if key := keys[service]; key != nil {
		return key, false, nil
	}

	if key, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, false, err
	}
	name := strings.ToLower(strings.TrimSuffix(address, "."))
	name = strings.TrimSuffix(name, ".onion")
	name = name[strings.LastIndexByte(name, '.')+1:]
	path := filepath.Join(dir, name+onionKeyExtension)
	line := name + ":descriptor:x25519:" + onionKeyEncoding.EncodeToString(key.Bytes()) + "\n"
	if err := atomicfile.Create(path, []byte(line)); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, false, err
	}

	// What counts is the key that is in the directory now. It is another one if a second run
	// of this command was faster. Then the file cannot always be read at once: on Windows not
	// while its temporary name is removed, and without hard links not before it is complete.
	for range 10 {
		if keys, _, err = readOnionKeys(dir); err != nil {
			return nil, false, err
		}
		if kept := keys[service]; kept != nil {
			return kept, kept.Equal(key), nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil, false, fmt.Errorf("%s exists, but there is no usable key in it", path)
}
