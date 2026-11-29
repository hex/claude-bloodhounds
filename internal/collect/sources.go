// ABOUTME: The commands and the file the collectors read, by the names their errors and the tests use.
// ABOUTME: DefaultSources fills them for this Mac; a test replaces each command's path with a fake.
package collect

import (
	"fmt"

	"claude-bloodhounds/internal/run"
	"claude-bloodhounds/internal/store"
)

// Sources are the commands the collectors run, the folders whose apps they list, the file Remote Management leaves, the
// home folder and Claude Code's plugins root. Brew is nil when Homebrew is not installed.
type Sources struct {
	SwVers           run.Tool
	SoftwareUpdate   run.Tool
	FileVault        run.Tool
	SIP              run.Tool
	Gatekeeper       run.Tool
	Firewall         run.Tool
	Stealth          run.Tool
	Profiles         run.Tool
	SystemExtensions run.Tool
	Launchctl        run.Tool
	Lsof             run.Tool
	Brew             *run.Tool
	AppDirs          []string
	ARDFlag          string
	Home             string
	PluginsRoot      string
}

// PluginsRoot is where Claude Code keeps its plugin records: cacheDir, CLAUDE_CODE_PLUGIN_CACHE_DIR's value, when it is
// set and not empty, else ~/.claude/plugins.
func PluginsRoot(home, cacheDir string) string {
	if cacheDir != "" {
		return cacheDir
	}
	return store.Join(home, ".claude/plugins")
}

// NamedTool is one command of Sources under the name its errors and the tests use.
type NamedTool struct {
	Name string
	Tool *run.Tool
}

// Tools returns every command of the sources by name, Homebrew's only when it is installed, each pointing into s.
func (s *Sources) Tools() []NamedTool {
	tools := []NamedTool{
		{"sw_vers", &s.SwVers},
		{"softwareupdate", &s.SoftwareUpdate},
		{"filevault", &s.FileVault},
		{"sip", &s.SIP},
		{"gatekeeper", &s.Gatekeeper},
		{"firewall", &s.Firewall},
		{"stealth", &s.Stealth},
		{"profiles", &s.Profiles},
		{"systemextensionsctl", &s.SystemExtensions},
		{"launchctl", &s.Launchctl},
		{"lsof", &s.Lsof},
	}
	if s.Brew != nil {
		tools = append(tools, NamedTool{"brew", s.Brew})
	}
	return tools
}

// postureTool is the command that reads one posture setting, by its key in snapshot.PostureKeys.
func (s *Sources) postureTool(key string) run.Tool {
	switch key {
	case "filevault":
		return s.FileVault
	case "sip":
		return s.SIP
	case "gatekeeper":
		return s.Gatekeeper
	case "firewall":
		return s.Firewall
	case "stealth":
		return s.Stealth
	}
	panic(fmt.Sprintf("no command reads the posture setting %q", key))
}
