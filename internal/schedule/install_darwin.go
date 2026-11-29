// ABOUTME: Installs the daily LaunchAgent from the plugin that owns the running executable.
// ABOUTME: The per-user runtime lock covers migration, publication and launchd reload.

package schedule

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"claude-bloodhounds/internal/plist"
	"claude-bloodhounds/internal/run"
	"claude-bloodhounds/internal/store"
)

// Manager carries the paths and platform values the schedule commands use.
type Manager struct {
	Executable, Launchctl, Home, Label string
	UID                                int
	Sleep                              func(time.Duration)
	afterCopyStep                      func(copyStep) error
	beforeRuntimeLock                  func()
}

func (m Manager) agentPath() string {
	return filepath.Join(m.Home, "Library", "LaunchAgents", m.Label+".plist")
}

func (m Manager) domain() string {
	return fmt.Sprintf("gui/%d", m.UID)
}

func (m Manager) service() string {
	return m.domain() + "/" + m.Label
}

// Install takes the daily schedule for the given plugin and data folder.
func (m Manager) Install(data, root string) (string, error) {
	executable, err := resolvedPath(m.Executable)
	if err != nil {
		return "", err
	}
	if m.isCopy(executable) {
		return "", &store.UsageError{Message: "bloodhounds: run this from the plugin, not from its copy in " + RuntimeFolder(m.Home)}
	}
	record, ok := recordForRoot(m.Home, root)
	if !ok {
		return "", &store.UsageError{Message: "claude-bloodhounds: schedule install works from a plugin installed from a " +
			"marketplace or kept in ~/.claude/skills; " + root + " is neither."}
	}
	source := filepath.Join(root, "bin", "bloodhounds")
	resolvedSource, err := resolvedPath(source)
	if err != nil || executable != resolvedSource {
		return "", &store.UsageError{Message: "claude-bloodhounds: schedule install must run from " + source + "."}
	}
	data, err = resolvedPath(data)
	if err != nil {
		return "", err
	}
	content, err := agentPlist(m.Home, m.Label, data, record)
	if err != nil {
		return "", err
	}
	requireListed := func() error {
		if state, reason := CheckInstall(m.Home, record); state != Listed {
			return &store.UsageError{Message: "claude-bloodhounds: schedule install: " + reason + "."}
		}
		return nil
	}
	if err := requireListed(); err != nil {
		return "", err
	}
	var message string
	err = m.withRuntimeLock(true, func() error {
		if err := requireListed(); err != nil {
			return err
		}
		previous, readErr := m.readAgent()
		// A malformed agent can be replaced. A file we could not read is a separate I/O failure.
		if readErr != nil && previous == nil {
			return readErr
		}
		if err := m.removeLegacyCopies(data, previous); err != nil {
			return err
		}
		copied, err := m.publishCopy(executable)
		if err != nil {
			return err
		}
		if err := privateFolder(LogsFolder(m.Home)); err != nil {
			return err
		}
		loaded, err := m.loaded()
		if err != nil {
			return err
		}
		if previous != nil && bytes.Equal(previous.raw, content) {
			if loaded {
				message = "the daily scan was already installed"
				if copied {
					message += "; refreshed its copy of the CLI"
				}
				return nil
			}
		} else if err := writeAgentFile(m.agentPath(), content); err != nil {
			return err
		}
		if loaded {
			if err := m.bootout(); err != nil {
				return err
			}
		}
		if err := m.bootstrap(); err != nil {
			return err
		}
		message = "installed the daily scan: " + m.agentPath() + " runs at 09:00 and at login"
		return nil
	})
	return message, err
}

func resolvedPath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

func (m Manager) isCopy(executable string) bool {
	runtime, err := resolvedPath(RuntimePath(m.Home))
	return err == nil && executable == runtime
}

func recordForRoot(home, given string) (InstallRecord, bool) {
	if given == "" {
		return InstallRecord{}, false
	}
	path, err := filepath.Abs(given)
	if err != nil {
		return InstallRecord{}, false
	}
	skills := filepath.Join(home, ".claude", "skills")
	if filepath.Dir(path) == skills {
		return InstallRecord{Path: path}, true
	}
	plugin := filepath.Dir(path)
	market := filepath.Dir(plugin)
	cache := filepath.Dir(market)
	if filepath.Base(cache) == "cache" {
		return InstallRecord{Path: filepath.Dir(cache), PluginID: filepath.Base(plugin) + "@" + filepath.Base(market)}, true
	}
	physical, err := resolvedPath(path)
	if err != nil {
		return InstallRecord{}, false
	}
	entries, err := os.ReadDir(skills)
	if err != nil {
		return InstallRecord{}, false
	}
	for _, entry := range entries {
		candidate := filepath.Join(skills, entry.Name())
		if target, err := resolvedPath(candidate); err == nil && target == physical {
			return InstallRecord{Path: candidate}, true
		}
	}
	return InstallRecord{}, false
}

type installedAgent struct {
	raw    []byte
	data   string
	record InstallRecord
	goForm bool
}

func (m Manager) readAgent() (*installedAgent, error) {
	path := m.agentPath()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	agent := &installedAgent{raw: raw}
	args, env, err := plist.StringFields(raw, "ProgramArguments", "EnvironmentVariables")
	if err != nil {
		return agent, fmt.Errorf("property list %q: %w", path, err)
	}
	if (len(args) == 7 || len(args) == 9) && args[0] == RuntimePath(m.Home) &&
		args[1] == "scan" && args[2] == "--scheduled" && args[3] == "--data-dir" && filepath.IsAbs(args[4]) &&
		args[5] == "--installed-as" && filepath.IsAbs(args[6]) && (len(args) == 7 || args[7] == "--plugin-id" && args[8] != "") {
		agent.goForm, agent.data, agent.record.Path = true, args[4], args[6]
		if len(args) == 9 {
			agent.record.PluginID = args[8]
		}
	} else {
		agent.data = env["BLOODHOUNDS_DATA_DIR"]
	}
	return agent, nil
}

func writeAgentFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	stage, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	defer os.Remove(stage.Name())
	defer stage.Close()
	if _, err := stage.Write(data); err != nil {
		return err
	}
	if err := stage.Sync(); err != nil {
		return err
	}
	if err := stage.Close(); err != nil {
		return err
	}
	return os.Rename(stage.Name(), path)
}

func (m Manager) launch(args ...string) (run.Result, error) {
	return run.Command(m.launchctlTool(), args...)
}

func (m Manager) launchctlTool() run.Tool {
	return run.Tool{Argv: []string{m.Launchctl}, Timeout: 30 * time.Second}
}

func launchFailure(result run.Result, args ...string) error {
	text := result.Stderr
	if text == "" {
		text = result.Stdout
	}
	return fmt.Errorf("launchctl %s exited %d: %s", strings.Join(args, " "), result.Code, strings.TrimSpace(text))
}

func (m Manager) loaded() (bool, error) {
	args := []string{"print", m.service()}
	result, err := m.launch(args...)
	if err != nil {
		return false, err
	}
	return result.Code == 0, nil
}

func (m Manager) bootout() error {
	args := []string{"bootout", m.service()}
	result, err := m.launch(args...)
	if err != nil {
		return err
	}
	if result.Code != 0 && result.Code != 3 && result.Code != 113 {
		return launchFailure(result, args...)
	}
	return nil
}

func (m Manager) bootstrap() error {
	args := []string{"bootstrap", m.domain(), m.agentPath()}
	for attempt := 1; attempt <= 5; attempt++ {
		result, err := m.launch(args...)
		if err != nil {
			return err
		}
		if result.Code == 0 {
			return nil
		}
		if result.Code == 5 {
			m.Sleep(time.Duration(attempt) * 500 * time.Millisecond)
			if attempt < 5 {
				continue
			}
		}
		return launchFailure(result, args...)
	}
	panic("bootstrap loop exhausted")
}
