// ABOUTME: Unloads the daily job before removing the files the scheduler knows it owns.
// ABOUTME: The runtime lock and unknown entries remain in place so a retry cannot split the lock.

package schedule

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Uninstall removes the per-user schedule and names the data folder it belonged to.
func (m Manager) Uninstall(data string) (string, error) {
	const absent = "no daily scan is installed"
	exists, err := m.hasSchedule(data)
	if err != nil {
		return "", err
	}
	if !exists {
		loaded, err := m.loaded()
		if err != nil {
			return "", err
		}
		if !loaded {
			return absent, nil
		}
	}
	var message string
	err = m.withRuntimeLock(true, func() error {
		exists, err := m.hasSchedule(data)
		if err != nil {
			return err
		}
		loaded, err := m.loaded()
		if err != nil {
			return err
		}
		if !exists && !loaded {
			message = absent
			return nil
		}
		if loaded {
			if err := m.bootout(); err != nil {
				return err
			}
		}
		previous, readErr := m.readAgent()
		if err := m.removeLegacyCopies(data, previous); err != nil {
			return err
		}
		home, err := os.OpenRoot(m.Home)
		if err != nil {
			return err
		}
		defer home.Close()
		agent := filepath.Join("Library", "LaunchAgents", m.Label+".plist")
		if err := home.Remove(agent); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		message = "removed the daily scan"
		if data != "" {
			message += "; scan results stay in " + data
		}
		if previous != nil && previous.data != "" && previous.data != data && !sameFolder(previous.data, data) {
			message = "removed the daily scan; it belonged to " + previous.data + "; scan results stay there"
		}
		if readErr != nil {
			message += "; could not read the agent file: " + strings.NewReplacer("\n", "\\n", "\r", "\\r").Replace(readErr.Error())
		}
		runtimeErr := m.removeRuntime(home)
		logsErr := home.RemoveAll(filepath.Join("Library", "Logs", "claude-bloodhounds"))
		return errors.Join(runtimeErr, logsErr)
	})
	return message, err
}

func (m Manager) hasSchedule(data string) (bool, error) {
	for _, path := range []string{m.agentPath(), RuntimeFolder(m.Home), LogsFolder(m.Home)} {
		if _, err := os.Lstat(path); err == nil {
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	if data == "" {
		return false, nil
	}
	entries, err := os.ReadDir(data)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return hasLegacyCopy(entries), err
}

func (m Manager) removeRuntime(home *os.Root) error {
	relative := filepath.Join("Library", "Application Support", "claude-bloodhounds", "runtime")
	info, err := home.Lstat(relative)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	dir := RuntimeFolder(m.Home)
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if err := owned(dir, info); err != nil {
		return err
	}
	runtime, err := home.OpenRoot(relative)
	if err != nil {
		return err
	}
	defer runtime.Close()
	entries, err := fs.ReadDir(runtime.FS(), ".")
	if err != nil {
		return err
	}
	var others []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || (name != "bloodhounds" && !strings.HasPrefix(name, stagePrefix)) {
			others = append(others, name)
			continue
		}
		if name == "bloodhounds" {
			info, err := runtime.Lstat(name)
			if err != nil {
				return err
			}
			if err := owned(filepath.Join(dir, name), info); err != nil {
				return err
			}
		}
		if err := runtime.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if len(others) > 0 {
		return fmt.Errorf("runtime %s still contains %s", dir, strings.Join(others, ", "))
	}
	return home.Remove(relative)
}
