// ABOUTME: Checks the Claude Code install record a daily scan was given.
// ABOUTME: Separates a removed install from a record that cannot be read without creating any directories.

package schedule

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type InstallState int

const (
	CannotTell InstallState = iota
	NotListed
	Listed
)

// CheckInstall determines whether Claude Code still lists record. The reason is empty only for Listed.
func CheckInstall(home string, record InstallRecord) (InstallState, string) {
	state, err := checkInstall(home, record)
	if err != nil {
		return state, fmt.Sprintf("cannot tell whether %s is installed (%s)", record.name(), err)
	}
	if state == NotListed && record.PluginID == "" {
		return state, record.Path + " no longer exists"
	}
	if state == NotListed {
		return state, "Claude Code no longer lists " + record.PluginID + " as installed"
	}
	return state, ""
}

func (record InstallRecord) name() string {
	if record.PluginID != "" {
		return record.PluginID
	}
	return record.Path
}

func checkInstall(home string, record InstallRecord) (InstallState, error) {
	if record.PluginID == "" {
		skills := filepath.Join(home, ".claude", "skills")
		if !filepath.IsAbs(record.Path) || record.Path != filepath.Join(skills, filepath.Base(record.Path)) ||
			filepath.Dir(record.Path) != skills {
			return CannotTell, fmt.Errorf("expected a skills path under %s", skills)
		}
		_, err := os.Stat(record.Path)
		switch {
		case err == nil:
			return Listed, nil
		case errors.Is(err, os.ErrNotExist):
			return NotListed, nil
		default:
			return CannotTell, err
		}
	}
	if !filepath.IsAbs(record.Path) {
		return CannotTell, fmt.Errorf("plugins folder %q is not absolute", record.Path)
	}
	listed, err := marketplaceListed(filepath.Join(record.Path, "installed_plugins.json"), record.PluginID)
	if err != nil {
		return CannotTell, err
	}
	if !listed {
		return NotListed, nil
	}
	return Listed, nil
}

func marketplaceListed(path, id string) (bool, error) {
	data, err := readInstallFile(path)
	if err != nil {
		return false, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return false, fmt.Errorf("installed_plugins.json: %w", err)
	}
	var version *int
	if err := json.Unmarshal(fields["version"], &version); err != nil || version == nil {
		return false, errors.New("installed_plugins.json has no integer version")
	}
	if *version != 2 {
		return false, fmt.Errorf("installed_plugins.json has version %d, want 2", *version)
	}
	var plugins map[string]json.RawMessage
	if err := json.Unmarshal(fields["plugins"], &plugins); err != nil || plugins == nil {
		return false, errors.New("installed_plugins.json has no plugins object")
	}
	entry, ok := plugins[id]
	if !ok {
		return false, nil
	}
	var installs []map[string]json.RawMessage
	if err := json.Unmarshal(entry, &installs); err != nil || installs == nil {
		return false, fmt.Errorf("entry for %s is not a list of records", id)
	}
	for _, install := range installs {
		if install == nil {
			return false, fmt.Errorf("entry for %s is not a list of records", id)
		}
	}
	return len(installs) != 0, nil
}

// readInstallFile refuses non-regular files. Nonblocking open and the second check keep a FIFO
// substituted after the first check from holding a scheduled scan open.
func readInstallFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(file)
}
