// ABOUTME: Renders the macOS LaunchAgent for the daily scan from the runtime copy.
// ABOUTME: Keeps schedule paths in one place so the agent and the idle scan name the same files.

package schedule

import (
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strings"
)

const Label = "com.github.hex.claude-bloodhounds"

// InstallRecord names a skills installation, or the plugins folder and id of a marketplace installation.
type InstallRecord struct {
	Path     string
	PluginID string
}

func RuntimeFolder(home string) string {
	return filepath.Join(home, "Library", "Application Support", "claude-bloodhounds", "runtime")
}

func RuntimePath(home string) string {
	return filepath.Join(RuntimeFolder(home), "bloodhounds")
}

func LogsFolder(home string) string {
	return filepath.Join(home, "Library", "Logs", "claude-bloodhounds")
}

const launchAgent = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProcessType</key>
	<string>Background</string>
	<key>ProgramArguments</key>
	<array>
%s	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>StandardErrorPath</key>
	<string>%s</string>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StartCalendarInterval</key>
	<dict>
		<key>Hour</key>
		<integer>9</integer>
		<key>Minute</key>
		<integer>0</integer>
	</dict>
</dict>
</plist>
`

// AgentPlist renders a daily 09:00 and login run using dataDir and the installation that owns the schedule.
func AgentPlist(home, dataDir string, record InstallRecord) []byte {
	argv := []string{RuntimePath(home), "scan", "--scheduled", "--data-dir", dataDir, "--installed-as", record.Path}
	if record.PluginID != "" {
		argv = append(argv, "--plugin-id", record.PluginID)
	}
	var arguments strings.Builder
	for _, arg := range argv {
		fmt.Fprintf(&arguments, "\t\t<string>%s</string>\n", escapeXML(arg))
	}
	logs := LogsFolder(home)
	return []byte(fmt.Sprintf(launchAgent, escapeXML(Label), arguments.String(),
		escapeXML(filepath.Join(logs, "scan.err.log")), escapeXML(filepath.Join(logs, "scan.out.log"))))
}

func escapeXML(text string) string {
	var out strings.Builder
	// strings.Builder.Write cannot fail.
	_ = xml.EscapeText(&out, []byte(text))
	return out.String()
}
