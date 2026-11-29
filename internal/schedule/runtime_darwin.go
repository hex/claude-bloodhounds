// ABOUTME: Locks, compares and atomically publishes the owner-only daily scan executable.
// ABOUTME: Migration takes the old Python lock and removes only its entries inside the data folder.

package schedule

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"claude-bloodhounds/internal/store"
)

const stagePrefix = ".bloodhounds-"
const runtimeLockName = "runtime.lock"

type copyStep string

const (
	copyWritten copyStep = "write"
	copySynced  copyStep = "sync"
	copyRenamed copyStep = "rename"
)

func privateFolder(path string) error {
	info, err := os.Lstat(path)
	if err == nil && !info.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return store.PrivateDirectory(path)
}

func (m Manager) withRuntimeLock(wait bool, fn func() error) error {
	if m.beforeRuntimeLock != nil {
		m.beforeRuntimeLock()
	}
	folder := filepath.Dir(RuntimeFolder(m.Home))
	if err := privateFolder(folder); err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(folder, runtimeLockName), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	return withLock(file, wait, fn)
}

func withLock(file *os.File, wait bool, fn func() error) (err error) {
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if err = ownedRegular(file.Name(), info); err != nil {
		return err
	}
	flags := syscall.LOCK_EX
	if !wait {
		flags |= syscall.LOCK_NB
	}
	for {
		err = syscall.Flock(int(file.Fd()), flags)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if !wait && errors.Is(err, syscall.EWOULDBLOCK) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot lock %s: %w", file.Name(), err)
	}
	defer func() {
		if unlockErr := syscall.Flock(int(file.Fd()), syscall.LOCK_UN); err == nil {
			err = unlockErr
		}
	}()
	if info.Mode().Perm() != 0600 {
		if err = file.Chmod(0600); err != nil {
			return err
		}
	}
	return fn()
}

func ownedRegular(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return owned(path, info)
}

func owned(path string, info os.FileInfo) error {
	owner := info.Sys().(*syscall.Stat_t).Uid
	if int(owner) != os.Getuid() {
		return &store.UsageError{Message: fmt.Sprintf("bloodhounds: %s belongs to uid %d, not to you (uid %d).", path, owner, os.Getuid())}
	}
	return nil
}

func openCopy(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil {
		err = ownedRegular(path, info)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func digest(file *os.File) ([sha256.Size]byte, error) {
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return [sha256.Size]byte{}, err
	}
	return [sha256.Size]byte(hash.Sum(nil)), nil
}

func (m Manager) publishCopy(executable string) (bool, error) {
	dir := RuntimeFolder(m.Home)
	if err := privateFolder(dir); err != nil {
		return false, err
	}
	if err := removeStages(dir); err != nil {
		return false, err
	}
	source, err := os.Open(executable)
	if err != nil {
		return false, err
	}
	defer source.Close()
	path := RuntimePath(m.Home)
	copy, err := openCopy(path)
	if err == nil {
		defer copy.Close()
		oldHash, err := digest(copy)
		if err != nil {
			return false, err
		}
		newHash, err := digest(source)
		if err != nil {
			return false, err
		}
		if oldHash == newHash {
			info, err := copy.Stat()
			if err != nil {
				return false, err
			}
			if info.Mode().Perm() != 0700 {
				return false, copy.Chmod(0700)
			}
			return false, nil
		}
		if _, err := source.Seek(0, io.SeekStart); err != nil {
			return false, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	stage, err := os.CreateTemp(dir, stagePrefix)
	if err != nil {
		return false, err
	}
	defer stage.Close()
	if _, err = io.Copy(stage, source); err != nil {
		return false, err
	}
	if err = m.copiedThrough(copyWritten); err != nil {
		return false, err
	}
	if err = stage.Chmod(0700); err != nil {
		return false, err
	}
	if err = stage.Sync(); err != nil {
		return false, err
	}
	if err = m.copiedThrough(copySynced); err != nil {
		return false, err
	}
	if err = stage.Close(); err != nil {
		return false, err
	}
	if err = os.Rename(stage.Name(), path); err != nil {
		return false, err
	}
	return true, m.copiedThrough(copyRenamed)
}

func (m Manager) copiedThrough(step copyStep) error {
	if m.afterCopyStep != nil {
		return m.afterCopyStep(step)
	}
	return nil
}

func removeStages(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), stagePrefix) && !entry.IsDir() {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func (m Manager) removeLegacyCopies(data string, former *installedAgent) error {
	dirs := []string{data}
	if former != nil && !former.goForm && former.data != "" {
		dirs = append([]string{former.data}, dirs...)
	}
	seen := map[string]bool{}
	support, err := resolvedPath(filepath.Dir(RuntimeFolder(m.Home)))
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		path, err := resolvedPath(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if seen[path] {
			continue
		}
		seen[path] = true
		if err := removeLegacy(path, path == support); err != nil {
			return err
		}
	}
	return nil
}

func hasLegacyCopy(entries []fs.DirEntry) bool {
	return slices.ContainsFunc(entries, func(entry fs.DirEntry) bool {
		return entry.Name() == "runtime" && entry.Type()&os.ModeSymlink != 0 ||
			strings.HasPrefix(entry.Name(), ".runtime-") && entry.IsDir()
	})
}

func removeLegacy(path string, alreadyLocked bool) error {
	folder, err := os.OpenRoot(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer folder.Close()
	entries, err := fs.ReadDir(folder.FS(), ".")
	if err != nil {
		return err
	}
	if !hasLegacyCopy(entries) {
		return nil
	}
	remove := func() error {
		entries, err := fs.ReadDir(folder.FS(), ".")
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := entry.Name()
			link := entry.Type()&os.ModeSymlink != 0
			if name == "runtime" && link || strings.HasPrefix(name, ".runtime-") && link {
				if err := folder.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			} else if strings.HasPrefix(name, ".runtime-") && entry.IsDir() {
				if err := folder.RemoveAll(name); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if alreadyLocked {
		return remove()
	}
	file, err := folder.OpenFile(runtimeLockName, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	return withLock(file, true, remove)
}
