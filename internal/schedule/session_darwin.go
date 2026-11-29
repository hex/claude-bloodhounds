// ABOUTME: Reads the daily agent for SessionStart and refreshes only this installation's scheduled copy.
// ABOUTME: The refresh never waits for the per-user lock or calls launchctl.

package schedule

import (
	"bytes"
	"fmt"
	"path/filepath"
)

const pythonNotice = "the daily scan still runs the old Python command; run /claude-bloodhounds:schedule install"
const versionNotice = "the daily scan's agent file is from another version; run /claude-bloodhounds:schedule install"
const foreignNotice = "the daily scan belongs to an install Claude Code no longer lists, so it skips its scans; run /claude-bloodhounds:schedule install"

// Session reports schedule notices and refreshes a matching copy if the runtime lock is free.
func (m Manager) Session(data, root string) (string, error) {
	note, executable := m.sessionPlan(data, root)
	if executable == "" {
		return note, nil
	}
	err := m.withRuntimeLock(false, func() error {
		// An install or uninstall could have changed every input before we got the lock.
		note, executable = m.sessionPlan(data, root)
		if executable == "" {
			return nil
		}
		_, err := m.publishCopy(executable)
		return err
	})
	return note, err
}

func (m Manager) sessionPlan(data, root string) (note, executable string) {
	agent, err := m.readAgent()
	if err != nil || agent == nil {
		// An unreadable agent never authorizes a session refresh.
		return "", ""
	}
	own, known := recordForRoot(m.Home, root)
	note, state := m.notice(agent, data, own, known)
	if !agent.goForm || !known || own != agent.record || state != Listed || !sameFolder(data, agent.data) {
		return note, ""
	}
	executable, err = resolvedPath(m.Executable)
	if err != nil || m.isCopy(executable) {
		return note, ""
	}
	source, err := resolvedPath(filepath.Join(root, "bin", "bloodhounds"))
	if err != nil || executable != source {
		return note, ""
	}
	return note, executable
}

func (m Manager) notice(agent *installedAgent, data string, own InstallRecord, known bool) (string, InstallState) {
	if !agent.goForm {
		if sameFolder(agent.data, data) {
			return pythonNotice, CannotTell
		}
		return "", CannotTell
	}
	state, err := checkInstall(m.Home, agent.record)
	if !known || agent.record != own {
		if known && state == NotListed {
			return foreignNotice, state
		}
		return "", state
	}
	if state == CannotTell {
		return fmt.Sprintf("the daily scan cannot read %s (%s) and skips its scans", agent.record.name(), err), state
	}
	content, renderErr := agentPlist(m.Home, m.Label, agent.data, agent.record)
	if renderErr == nil && !bytes.Equal(content, agent.raw) {
		return versionNotice, state
	}
	return "", state
}

func sameFolder(first, second string) bool {
	if first == "" || second == "" {
		return false
	}
	a, aErr := resolvedPath(first)
	b, bErr := resolvedPath(second)
	return aErr == nil && bErr == nil && a == b
}
