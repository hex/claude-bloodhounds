// ABOUTME: Renders the macOS LaunchAgent for the daily scan from the runtime copy.
// ABOUTME: Keeps schedule paths in one place so the agent and the idle scan name the same files.

package schedule

import (
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"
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

// AgentPlist renders a daily 09:00 and login run. It refuses arguments XML cannot represent exactly.
func AgentPlist(home, dataDir string, record InstallRecord) ([]byte, error) {
	return agentPlist(home, Label, dataDir, record)
}

func agentPlist(home, label, dataDir string, record InstallRecord) ([]byte, error) {
	executable := RuntimePath(home)
	for _, arg := range []struct{ name, value string }{
		{"Label", label},
		{"runtime executable", executable},
		{"--data-dir", dataDir},
		{"--installed-as", record.Path},
		{"--plugin-id", record.PluginID},
	} {
		if err := validXMLText(arg.value); err != nil {
			return nil, fmt.Errorf("%s %w", arg.name, err)
		}
	}
	argv := []string{executable, "scan", "--scheduled", "--data-dir", dataDir, "--installed-as", record.Path}
	if record.PluginID != "" {
		argv = append(argv, "--plugin-id", record.PluginID)
	}
	var arguments strings.Builder
	for _, arg := range argv {
		fmt.Fprintf(&arguments, "\t\t<string>%s</string>\n", escapeXML(arg))
	}
	logs := LogsFolder(home)
	return []byte(fmt.Sprintf(launchAgent, escapeXML(label), arguments.String(),
		escapeXML(filepath.Join(logs, "scan.err.log")), escapeXML(filepath.Join(logs, "scan.out.log")))), nil
}

// validXMLText checks XML 1.0 character ranges before EscapeText can replace a character.
func validXMLText(text string) error {
	for offset := 0; offset < len(text); {
		r, width := utf8.DecodeRuneInString(text[offset:])
		if r == utf8.RuneError && width == 1 {
			return fmt.Errorf("contains invalid UTF-8 byte 0x%02x at byte %d", text[offset], offset)
		}
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0xfffe || r == 0xffff {
			return fmt.Errorf("contains XML-invalid rune %U at byte %d", r, offset)
		}
		offset += width
	}
	return nil
}

func escapeXML(text string) string {
	var out strings.Builder
	// strings.Builder.Write cannot fail.
	_ = xml.EscapeText(&out, []byte(text))
	return out.String()
}
