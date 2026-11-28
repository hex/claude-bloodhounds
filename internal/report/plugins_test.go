// ABOUTME: Tests the report's Claude Code plugins section: its exact lines for a read inventory, an unknown one and an
// ABOUTME: empty one, its place after Machine state, and that a snapshot the Python wrote, with no plugins key, gets none.
package report

import (
	"encoding/json"
	"strings"
	"testing"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/snapshot"
)

const sectionsAfterPlugins = "## New since the last scan\n"

// sectionOf is the plugins section of report, from its heading to the next section, after it checks that the
// section follows the Machine state table of a snapshot with no Homebrew.
func sectionOf(t *testing.T, report string) string {
	t.Helper()
	machineStateEnd := "| Homebrew | not installed |\n\n"
	start := strings.Index(report, machineStateEnd+"## Claude Code plugins\n")
	if start < 0 {
		t.Fatalf("the report has no plugins section right after Machine state:\n%s", report)
	}
	section := report[start+len(machineStateEnd):]
	end := strings.Index(section, sectionsAfterPlugins)
	if end < 0 {
		t.Fatalf("the plugins section is not followed by the new findings:\n%s", section)
	}
	return section[:end]
}

func text(s string) *string {
	return &s
}

// officialRunningNothing is counted but not listed: the table leaves out an official plugin that runs nothing.
var officialRunningNothing = snapshot.Plugin{ID: "beta@claude-plugins-official", Source: snapshot.InstalledPlugin,
	Scopes: []string{"user"}, Runs: []string{}, Official: true, MarketplaceSource: "github anthropics/claude-plugins-official"}

// examplePlugins holds a plugin of each kind the section tells apart: blocklisted, official or not, running code, with
// runs unknown, from ~/.claude/skills, and with a marketplace missing or unreadable. They are out of id order, which the
// table must restore within each of its groups.
var examplePlugins = []snapshot.Plugin{
	{ID: "zeta@claude-plugins-official", Source: snapshot.InstalledPlugin, Scopes: []string{"user"},
		Runs: []string{"LSP servers"}, Official: true, MarketplaceSource: "github anthropics/claude-plugins-official"},
	officialRunningNothing,
	{ID: "mu@example-market", Source: snapshot.InstalledPlugin, Scopes: []string{"local"}, Runs: []string{"command source"},
		MarketplaceSource: "unreadable source", Blocklisted: text("unreadable reason")},
	{ID: "gamma@claude-plugins-official", Source: snapshot.InstalledPlugin, Scopes: []string{"user"}, Runs: []string{},
		Official: true, MarketplaceSource: "github anthropics/claude-plugins-official", Blocklisted: text("security")},
	// A hand-edited snapshot.json can hold a backtick and a pipe, which the collector's text check never lets through.
	{ID: "theta@example-market", Source: snapshot.InstalledPlugin, Scopes: []string{"user"}, Runs: []string{},
		UnknownBecause: text("hand-edited `value` | here"), MarketplaceSource: "git example.com/team/market.git"},
	{ID: "kappa@skills-dir", Source: snapshot.SkillsDirPlugin, Scopes: []string{"user x2"}, Runs: []string{"hooks"},
		MarketplaceSource: "skills-dir"},
	{ID: "alpha@example-market", Source: snapshot.InstalledPlugin, Scopes: []string{"user", "project x2"},
		Runs: []string{"hooks", "MCP servers"}, UnknownBecause: text(".mcp.json too large"),
		MarketplaceSource: "git example.com/team/market.git"},
	{ID: "omega@gone-market", Source: snapshot.InstalledPlugin, Scopes: []string{"user"}, Runs: []string{},
		MarketplaceSource: "missing"},
	{ID: "lambda@skills-dir", Source: snapshot.SkillsDirPlugin, Scopes: []string{"user"}, Runs: []string{},
		MarketplaceSource: "skills-dir"},
	{ID: "epsilon@example-market", Source: snapshot.InstalledPlugin, Scopes: []string{"project"}, Runs: []string{},
		UnknownBecause: text("no marketplace entry"), MarketplaceSource: "git example.com/team/market.git"},
}

const notCounted = "`bin/` executables, skill shell lines and workflows run only when invoked and are not counted."

const mayBeDisabled = "Plugins listed here may be disabled: the scan does not read settings."

func TestThePluginsSectionListsWhatTheScanRead(t *testing.T) {
	cases := []struct {
		name      string
		inventory snapshot.PluginInventory
		want      []string
	}{
		{"a plugin of each kind", snapshot.PluginInventory{Plugins: examplePlugins, Synced: 3, UnreadableNames: 1,
			Blocklist: snapshot.BlocklistRead}, []string{
			"## Claude Code plugins",
			"",
			"Installed plugins: 8; run code: 3; unknown: 3; not official: 5; blocklisted: 2. Plugins in `~/.claude/skills`: 2.",
			"",
			"3 plugins synced from claude.ai, not inspected (their layout is not documented).",
			"",
			"Not listed: 1 plugin with an unreadable name.",
			"",
			notCounted,
			"",
			mayBeDisabled,
			"",
			"The plugins that are blocklisted, come from a marketplace other than the official ones, or run code or may:",
			"",
			"| Plugin | Source | Scopes | Runs | Marketplace source | Flags |",
			"| --- | --- | --- | --- | --- | --- |",
			"| `gamma@claude-plugins-official` | `installed` | `user` | none | `github anthropics/claude-plugins-official` | blocklisted: `security` |",
			"| `mu@example-market` | `installed` | `local` | `command source` | `unreadable source` | blocklisted: `unreadable reason`, not official |",
			"| `alpha@example-market` | `installed` | `user`, `project x2` | `hooks`, `MCP servers`, unknown: `.mcp.json too large` | `git example.com/team/market.git` | not official |",
			"| `epsilon@example-market` | `installed` | `project` | unknown: `no marketplace entry` | `git example.com/team/market.git` | not official |",
			"| `kappa@skills-dir` | `skills-dir` | `user x2` | `hooks` | `skills-dir` | not official |",
			"| `theta@example-market` | `installed` | `user` | unknown: `` hand-edited `value` \\| here `` | `git example.com/team/market.git` | not official |",
			"| `lambda@skills-dir` | `skills-dir` | `user` | none | `skills-dir` | not official |",
			"| `omega@gone-market` | `installed` | `user` | none | `missing` | not official |",
			"| `zeta@claude-plugins-official` | `installed` | `user` | `LSP servers` | `github anthropics/claude-plugins-official` | none |",
			"",
		}},
		{"nothing installed and no blocklist", snapshot.PluginInventory{Blocklist: snapshot.BlocklistMissing}, []string{
			"## Claude Code plugins",
			"",
			"Installed plugins: 0; run code: 0; unknown: 0; not official: 0; blocklisted: none, there is no `blocklist.json`. " +
				"Plugins in `~/.claude/skills`: 0.",
			"",
			notCounted,
			"",
			mayBeDisabled,
			"",
			"No plugin is blocklisted, comes from a marketplace other than the official ones, or runs code or may.",
			"",
		}},
		{"one synced, two unreadable names, an unreadable blocklist", snapshot.PluginInventory{
			Plugins: []snapshot.Plugin{officialRunningNothing}, Synced: 1, UnreadableNames: 2, Blocklist: snapshot.BlocklistUnreadable}, []string{
			"## Claude Code plugins",
			"",
			"Installed plugins: 1; run code: 0; unknown: 0; not official: 0; blocklisted: unknown, `blocklist.json` is unreadable. " +
				"Plugins in `~/.claude/skills`: 0.",
			"",
			"1 plugin synced from claude.ai, not inspected (its layout is not documented).",
			"",
			"Not listed: 2 plugins with unreadable names.",
			"",
			notCounted,
			"",
			mayBeDisabled,
			"",
			"No plugin is blocklisted, comes from a marketplace other than the official ones, or runs code or may.",
			"",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			report := Render(analyze.Doc{}, snapshot.Snapshot{ClaudePlugins: snapshot.ReadPlugins(c.inventory)})

			if got, want := sectionOf(t, report), strings.Join(c.want, "\n")+"\n"; got != want {
				t.Errorf("the plugins section is\n%s\nwant\n%s", got, want)
			}
		})
	}
}

func TestUnknownPluginsRenderTheUnknownLine(t *testing.T) {
	report := Render(analyze.Doc{}, snapshot.Snapshot{ClaudePlugins: snapshot.UnknownPlugins()})

	want := "## Claude Code plugins\n\nUnknown: the scan could not read Claude Code's plugin files. Coverage names the error.\n\n"
	if got := sectionOf(t, report); got != want {
		t.Errorf("the plugins section is\n%s\nwant\n%s", got, want)
	}
}

// pythonSnapshot is a schema 3 snapshot.json of the shape the Python scan wrote, with no claude_plugins key.
const pythonSnapshot = `{
  "schema": 3,
  "taken_at": "2026-11-20T09:00:00Z",
  "os": {"product_version": "27.0", "build": "26A100", "arch": "arm64"},
  "pending_updates": [],
  "posture": {"filevault": "on", "sip": "on", "gatekeeper": "on", "firewall": "on", "stealth": "on"},
  "management": {"mdm_enrolled": false, "system_extensions": []},
  "sharing": {"remote_login": "off", "screen_sharing": "off", "file_sharing": "off", "remote_management": "off"},
  "listeners": [],
  "apps": [],
  "brew": {"present": false, "installed": null, "outdated": null, "vulns": null},
  "errors": []
}`

func TestASnapshotThePythonWroteGetsNoPluginsSection(t *testing.T) {
	var snap snapshot.Snapshot
	if err := json.Unmarshal([]byte(pythonSnapshot), &snap); err != nil {
		t.Fatalf("cannot read the Python's snapshot: %v", err)
	}

	report := Render(analyze.Doc{}, snap)

	if want := "| Homebrew | not installed |\n\n" + sectionsAfterPlugins; !strings.Contains(report, want) {
		t.Errorf("Machine state is not followed by the new findings, as the Python wrote it:\n%s", report)
	}
}
