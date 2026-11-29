// ABOUTME: Reports the installed schedule and the on-disk runtime copy's SHA-256 state.
// ABOUTME: The agent's stored data folder and record determine the schedule shown.

package schedule

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Status describes the daily schedule. It only reads the agent and copy.
func (m Manager) Status(data, root string) (string, error) {
	agent, err := m.readAgent()
	if err != nil {
		return "", err
	}
	if agent == nil {
		return "the daily scan is not installed", nil
	}
	if agent.data == "" {
		return "", fmt.Errorf("property list %q does not name a daily scan data folder", m.agentPath())
	}
	state, err := m.copyStatus()
	if err != nil {
		return "", err
	}
	loaded, err := m.loaded()
	if err != nil {
		return "", err
	}
	loadedText := "no"
	if loaded {
		loadedText = "yes"
	}
	message := fmt.Sprintf("the daily scan is installed at %s; loaded: %s; runs at 09:00 and at login; data folder: %s; copy of the CLI: %s; logs: %s",
		m.agentPath(), loadedText, agent.data, state, LogsFolder(m.Home))
	if root == "" {
		root = filepath.Dir(filepath.Dir(m.Executable))
	}
	own, known := recordForRoot(m.Home, root)
	if note, _ := m.notice(agent, data, own, known); note != "" {
		message += "\n" + note
	}
	return message, nil
}

func (m Manager) copyStatus() (string, error) {
	copy, err := openCopy(RuntimePath(m.Home))
	if errors.Is(err, os.ErrNotExist) {
		return "missing", nil
	}
	if err != nil {
		return "", err
	}
	defer copy.Close()
	source, err := os.Open(m.Executable)
	if err != nil {
		return "", err
	}
	defer source.Close()
	have, err := digest(copy)
	if err != nil {
		return "", err
	}
	want, err := digest(source)
	if err != nil {
		return "", err
	}
	if have == want {
		return "current", nil
	}
	return "differs from this plugin's binary", nil
}
