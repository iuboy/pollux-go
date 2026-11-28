// Package keyfile holds the checks every loader of a private key file runs
// before reading it. It sits below cert, https and tlcp so that those three
// apply one rule instead of three copies of it.
package keyfile

import (
	"errors"
	"fmt"
	"os"
	"runtime"
)

// ErrNotOwnerOnly is wrapped by every error OwnerOnly returns for a file that
// is accessible by group or others. Match it with errors.Is.
var ErrNotOwnerOnly = errors.New("private key file is accessible by group or others")

// OwnerOnly reports whether path may serve as a private key file: it must
// carry none of the group or other permission bits — read, write or execute —
// which is the rule OpenSSH applies. A plaintext private key readable by
// another account on the host is theirs for the reading, and a key saved with
// the usual umask (0644) looks exactly like that.
//
// Symlinks are followed: the mode of the file that holds the key is what
// counts. The check is skipped on Windows, where the permission bits carry no
// such meaning. Callers that manage permissions by other means — a Kubernetes
// secret volume mounts files 0644 by default — read the file themselves and
// hand the bytes to the PEM-based loader.
func OwnerOnly(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat key file: %w", err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %.3o; restrict it to its owner (chmod 600), or read the file yourself and use the PEM loader", ErrNotOwnerOnly, path, mode)
	}
	return nil
}

// OwnerOnlyAll runs OwnerOnly over each path and returns the first failure.
func OwnerOnlyAll(paths ...string) error {
	for _, p := range paths {
		if err := OwnerOnly(p); err != nil {
			return err
		}
	}
	return nil
}
