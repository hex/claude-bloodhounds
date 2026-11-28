// ABOUTME: Tests the plugin collector's synced count, which stays under ~/.claude/plugins when the plugins root moves, and
// ABOUTME: the failures that leave the whole section unknown with one plugins error naming the file.
package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"claude-bloodhounds/internal/snapshot"
)

func TestThePluginsRootIsTheCacheFolderWhenOneIsSet(t *testing.T) {
	cases := []struct{ cacheDir, want string }{
		{"", "/Users/alice/.claude/plugins"},
		{"/Volumes/Cache/plugins", "/Volumes/Cache/plugins"},
	}
	for _, c := range cases {
		if got := PluginsRoot("/Users/alice", c.cacheDir); got != c.want {
			t.Errorf("PluginsRoot(/Users/alice, %q) = %q, want %q", c.cacheDir, got, c.want)
		}
	}
}

func TestSyncedPluginsAreCountedUnderTheHomeFolderWhereverThePluginsRootIs(t *testing.T) {
	h := newPluginHome(t)
	writeInstalled(h, "home@example-market")
	h.root = filepath.Join(filepath.Dir(h.home), "cache-root")
	writeInstalled(&pluginHome{t: t, home: h.home, root: h.root}, "unused@example-market")
	h.file(filepath.Join(h.root, "known_marketplaces.json"), `{}`)
	h.file(filepath.Join(h.root, "installed_plugins.json"), fmt.Sprintf(`{"version": 2, "plugins": {
  "cached@example-market": [{"scope": "user", "installPath": %q}]}}`, filepath.Join(h.root, "cache", "cached")))
	for _, path := range []string{"org-a/one/.claude-plugin/plugin.json", "org-a/two/.claude-plugin/plugin.json",
		"org-b/three/.claude-plugin/plugin.json"} {
		h.file(".claude/plugins/synced/"+path, manifest("synced", `"hooks": `+hooksJSON))
	}
	h.file(".claude/plugins/synced/org-b/four/plugin.json", manifest("four", ""))
	h.file(".claude/plugins/synced/org-c/.claude-plugin/marketplace.json", `{"plugins": []}`)
	h.file(filepath.Join(h.root, "synced/org-d/five/.claude-plugin/plugin.json"), manifest("five", ""))

	inventory := h.inventory()

	var ids []string
	for _, plugin := range inventory.Plugins {
		ids = append(ids, plugin.ID)
	}
	if !slices.Equal(ids, []string{"cached@example-market"}) {
		t.Errorf("ids = %q, want [cached@example-market], the one installed_plugins.json in the plugins root lists", ids)
	}
	if inventory.Synced != 3 {
		t.Errorf("synced = %d, want 3", inventory.Synced)
	}
}

func TestAPluginsSectionThatCannotBeReadIsUnknownWithOneError(t *testing.T) {
	cases := []struct {
		name    string
		write   func(h *pluginHome)
		message string
	}{
		{"installed_plugins.json not JSON", func(h *pluginHome) {
			h.file(".claude/plugins/installed_plugins.json", `{"version": 2, "plugins": {`)
		}, "~/.claude/plugins/installed_plugins.json is malformed: it is not JSON: it ends before its JSON does"},
		{"installed_plugins.json of another version", func(h *pluginHome) {
			h.file(".claude/plugins/installed_plugins.json", `{"version": 3, "plugins": {}}`)
		}, "~/.claude/plugins/installed_plugins.json is malformed: its version is 3, not 2"},
		{"installed_plugins.json of a version that is text", func(h *pluginHome) {
			h.file(".claude/plugins/installed_plugins.json", `{"version": "2\u202e", "plugins": {}}`)
		}, "~/.claude/plugins/installed_plugins.json is malformed: its version is a string, not the number 2"},
		{"an install with no installPath", func(h *pluginHome) {
			h.file(".claude/plugins/installed_plugins.json", `{"version": 2, "plugins": {"a@b": [{"scope": "user"}]}}`)
		}, `~/.claude/plugins/installed_plugins.json is malformed: install 0 of the plugin "a@b" has no installPath`},
		{"installed_plugins.json too large", func(h *pluginHome) {
			text := `{"version": 2, "plugins": {}}`
			h.file(".claude/plugins/installed_plugins.json", text+strings.Repeat(" ", 1<<20+1-len(text)))
		}, "~/.claude/plugins/installed_plugins.json is too large: it is over the 1048576-byte cap"},
		{"known_marketplaces.json not JSON", func(h *pluginHome) {
			h.file(".claude/plugins/known_marketplaces.json", `{"example-market": [}`)
		}, "~/.claude/plugins/known_marketplaces.json is malformed: it is not JSON: a syntax error at byte 21"},
		{"a marketplace with no installLocation", func(h *pluginHome) {
			h.file(".claude/plugins/known_marketplaces.json", `{"bad\u0060name": {"source": {"source": "github", "repo": "a/b"}}}`)
		}, "~/.claude/plugins/known_marketplaces.json is malformed: the marketplace whose name fails the text check has no installLocation"},
		{"known_marketplaces_claudeai.json an array", func(h *pluginHome) {
			h.file(".claude/plugins/known_marketplaces_claudeai.json", `[]`)
		}, "~/.claude/plugins/known_marketplaces_claudeai.json is malformed: it holds array, not an object"},
		{"the plugins root a file", func(h *pluginHome) {
			h.file(".claude/plugins", "")
		}, "the plugins folder ~/.claude/plugins is not a folder"},
		{"installed_plugins.json unreadable", func(h *pluginHome) {
			h.file(".claude/plugins/installed_plugins.json", `{"version": 2, "plugins": {}}`)
			chmod(h, ".claude/plugins/installed_plugins.json", 0)
		}, "cannot read ~/.claude/plugins/installed_plugins.json: permission denied"},
		{"the skills folder unreadable", func(h *pluginHome) {
			h.file(".claude/skills/one/SKILL.md", "")
			chmod(h, ".claude/skills", 0)
		}, "cannot list ~/.claude/skills: permission denied"},
		{"the synced folder unreadable", func(h *pluginHome) {
			h.file(".claude/plugins/synced/org-a/.claude-plugin/plugin.json", "{}")
			chmod(h, ".claude/plugins/synced/org-a", 0)
		}, "cannot list ~/.claude/plugins/synced/org-a: permission denied"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newPluginHome(t)
			c.write(h)

			plugins, errs := h.collect()

			if _, read := plugins.Inventory(); read || plugins.Absent() {
				t.Errorf("the plugins are %+v, want unknown", plugins)
			}
			if want := []snapshot.CollectorError{{Collector: "plugins", Message: c.message}}; !reflect.DeepEqual(errs, want) {
				t.Errorf("errors = %q, want %q", errs, want)
			}
		})
	}
}

// chmod sets the mode of path, under the home folder, and puts it back at the end of the test so it can be removed.
func chmod(h *pluginHome, path string, mode os.FileMode) {
	h.t.Helper()
	path = h.path(path)
	if err := os.Chmod(path, mode); err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() {
		if err := os.Chmod(path, 0o755); err != nil {
			h.t.Errorf("cannot make %s readable again: %v", path, err)
		}
	})
}
