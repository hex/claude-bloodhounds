// ABOUTME: Tests that a scan writes the claude_plugins key from the fake Mac's home folder, and that a plugins section it
// ABOUTME: cannot read is null in snapshot.json with one plugins error, which gives the "Could not check plugins" finding.

//go:build darwin

package scan

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// pluginFile writes text at path under the fake Mac's home folder.
func (c *scanCase) pluginFile(path, text string) {
	c.t.Helper()
	home := c.mac.Sources.Home
	if home == "" || !filepath.IsAbs(home) {
		c.t.Fatalf("the fake Mac's home folder is %q, not a folder of its own", home)
	}
	path = filepath.Join(home, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		c.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		c.t.Fatal(err)
	}
}

func TestAScanWritesThePluginsItFindsInTheHomeFolder(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.scan(now)
	if got, want := c.snapshot()["claude_plugins"], map[string]any{"plugins": []any{}, "synced": 0.0,
		"skills_dir": "missing", "unreadable_names": 0.0, "blocklist": "missing"}; !reflect.DeepEqual(got, want) {
		t.Errorf("a home with no plugins gives claude_plugins %v, want %v", got, want)
	}

	c.pluginFile(".claude/skills/example/.claude-plugin/plugin.json", `{"name": "example-skills", "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo example"}]}]}}`)
	c.pluginFile(".claude/skills/example/.mcp.json", `{"mcpServers": {"example": {"command": "example-server"}}}`)
	c.scan(now)

	want := map[string]any{"plugins": []any{map[string]any{"id": "example-skills@skills-dir", "source": "skills-dir",
		"scopes": []any{"user"}, "runs": []any{"hooks", "MCP servers"}, "unknown_because": nil, "official": false,
		"marketplace_source": "skills-dir", "blocklisted": nil}}, "synced": 0.0, "skills_dir": "read", "unreadable_names": 0.0,
		"blocklist": "missing"}
	if got := c.snapshot()["claude_plugins"]; !reflect.DeepEqual(got, want) {
		t.Errorf("claude_plugins = %v, want %v", got, want)
	}
	if got := c.snapshot()["errors"]; !reflect.DeepEqual(got, []any{}) {
		t.Errorf("errors = %v, want none", got)
	}
}

func TestAPluginsSectionThatCannotBeReadIsNullWithACoverageFinding(t *testing.T) {
	t.Parallel()
	rerun := "Rerun the scan. Until it succeeds, this part of the report is unknown, not clean."
	cases := []struct {
		file, text, message string
		errors              []any
		fix                 string
	}{
		{".claude/plugins/installed_plugins.json", `{"version": 2, "plugins": []}`,
			"~/.claude/plugins/installed_plugins.json is malformed: its plugins is array, not an object", nil, rerun},
		{".claude/plugins/known_marketplaces.json", `{"example-market": "github"}`,
			`~/.claude/plugins/known_marketplaces.json is malformed: the marketplace "example-market" is string, not an object`,
			nil, rerun},
		{".claude/plugins/installed_plugins.json", `{"version": 1, "plugins": {}}`,
			"~/.claude/plugins/installed_plugins.json is malformed: its version is 1, not 2", nil, rerun},
		{".claude/plugins/installed_plugins.json", `{"version": 3, "plugins": {}}`,
			"~/.claude/plugins/installed_plugins.json is malformed: its version is 3, not 2",
			[]any{map[string]any{"collector": "plugins", "unsupported_format": true,
				"message": "~/.claude/plugins/installed_plugins.json is malformed: its version is 3, not 2"}},
			"The file's format is a version this scan does not read yet, so a newer bloodhounds is needed. Until then " +
				"this part of the report is unknown, not clean."},
	}
	for _, test := range cases {
		c := newScanCase(t)
		c.pluginFile(test.file, test.text)

		doc := c.scan(now)

		snapshot := c.snapshot()
		if got, present := snapshot["claude_plugins"]; !present || got != nil {
			t.Errorf("%s: claude_plugins = %v (present %v), want null", test.file, got, present)
		}
		want := any(test.errors)
		if test.errors == nil {
			want = collectorErrors("plugins", test.message)
		}
		if got := snapshot["errors"]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: errors = %v, want %v", test.text, got, want)
		}
		finding := c.finding(doc, "coverage:collector:plugins")
		if finding.Title != "Could not check plugins" || finding.Evidence != test.message || finding.Severity != "info" ||
			finding.Fix != test.fix {
			t.Errorf("%s: coverage:collector:plugins is %q, %q, %s, %q; want Could not check plugins, %q, info, %q", test.text,
				finding.Title, finding.Evidence, finding.Severity, finding.Fix, test.message, test.fix)
		}
	}
}
