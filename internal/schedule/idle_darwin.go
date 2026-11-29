// ABOUTME: Formats the skipped daily scan's log line and its shell-quoted removal commands.
// ABOUTME: The scheduled scan only reports these commands for the user to run.

package schedule

import (
	"fmt"
	"path/filepath"
	"strings"
)

// IdleMessage reports why the scan is idle and how to remove the daily schedule.
func IdleMessage(home string, uid int, reason string) string {
	agent := filepath.Join(home, "Library", "LaunchAgents", Label+".plist")
	return fmt.Sprintf("claude-bloodhounds: skipped the daily scan: %s. To remove the daily scan, run "+
		"/claude-bloodhounds:schedule uninstall from an installed bloodhounds, or run: launchctl bootout "+
		"gui/%d/%s; rm -f %s; rm -rf %s. Its logs stay in %s.", reason, uid, Label, shellQuote(agent),
		shellQuote(RuntimeFolder(home)), shellQuote(LogsFolder(home)))
}

// shellQuote quotes a shell word with the same ASCII allowlist and single-quote spelling as shlex.quote.
func shellQuote(text string) string {
	if text == "" {
		return "''"
	}
	if strings.IndexFunc(text, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("@%+=:,./-_", r))
	}) >= 0 {
		return "'" + strings.ReplaceAll(text, "'", `'"'"'`) + "'"
	}
	return text
}
