// ABOUTME: The scan lock and the suppress lock: exclusive flocks on files in the data folder.
// ABOUTME: The kernel drops a flock when its holder exits, so neither lock goes stale.

//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// ScanLock runs scan while holding scan.lock in the data folder. It never waits: when another process holds the lock,
// it returns a *ScanBusyError and does not run scan.
func ScanLock(dataDir string, scan func() error) error {
	path := join(dataDir, "scan.lock")
	return holding(path, syscall.LOCK_EX|syscall.LOCK_NB, func(err error) error {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return &ScanBusyError{Lock: path}
		}
		return fmt.Errorf("cannot lock %s: %w", path, err)
	}, scan)
}

// SuppressLock runs fn while holding suppressions.lock in the data folder, waiting for as long as another process holds
// it. The lock sits beside suppressions.json, not on it, because a write replaces that file and a lock on the replaced
// file would not hold.
func SuppressLock(dataDir string, fn func() error) error {
	path := join(dataDir, "suppressions.lock")
	return holding(path, syscall.LOCK_EX, func(err error) error {
		return fmt.Errorf("cannot lock %s: %w", path, err)
	}, fn)
}

// join names a file in the folder as Python's os.path.join does: it adds a slash only when the folder does not end in
// one and cleans nothing, so a message names the lock under the data folder as the user wrote it, ./data/scan.lock.
func join(folder, name string) string {
	if strings.HasSuffix(folder, "/") {
		return folder + name
	}
	return folder + "/" + name
}

// holding opens the lock file, takes the flock how asks for, runs fn and releases the lock by closing the file. A failed
// flock goes through refused, which names the lock, and fn does not run.
func holding(path string, how int, refused func(error) error, fn func() error) (err error) {
	handle, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := handle.Close(); err == nil {
			err = closeErr
		}
	}()
	for {
		err = syscall.Flock(int(handle.Fd()), how)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return refused(err)
	}
	return fn()
}
