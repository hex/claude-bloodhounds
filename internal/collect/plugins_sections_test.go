// ABOUTME: Tests the plugin collector's synced count, which stays under ~/.claude/plugins when the plugins root moves, the
// ABOUTME: failures that leave the whole section unknown with one plugins error, and the folders that leave only a count unknown.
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
	if inventory.Synced == nil || *inventory.Synced != 3 {
		t.Errorf("synced = %v, want 3", inventory.Synced)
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
		{"the plugins root unreadable", func(h *pluginHome) {
			h.root = h.path("locked/plugins")
			h.dir("locked/plugins")
			chmod(h, "locked", 0)
		}, "cannot read the plugins folder ~/locked/plugins: permission denied"},
		{"the plugins root a file whose path fails the text check", func(h *pluginHome) {
			h.root = filepath.Join(filepath.Dir(h.home), "odd`root\u202e\nline")
			h.file(h.root, "")
		}, "the plugins folder (its path fails the text check) is not a folder"},
		{"installed_plugins.json unreadable in a plugins root whose path fails the text check", func(h *pluginHome) {
			h.root = filepath.Join(filepath.Dir(h.home), "odd`root\u202e\nline")
			h.file(filepath.Join(h.root, "installed_plugins.json"), `{"version": 2, "plugins": {}}`)
			chmod(h, filepath.Join(h.root, "installed_plugins.json"), 0)
		}, "cannot read installed_plugins.json in the plugins folder (its path fails the text check): permission denied"},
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

func TestAFolderThatCannotBeListedLeavesTheRestOfTheSectionRead(t *testing.T) {
	three := 3
	cases := []struct {
		name      string
		write     func(h *pluginHome)
		synced    *int
		skillsDir string
	}{
		{"nothing unlistable", func(h *pluginHome) {
			for _, path := range []string{"org-a/one", "org-a/two", "org-b/three"} {
				h.file(".claude/plugins/synced/"+path+"/.claude-plugin/plugin.json", "{}")
			}
			h.file(".claude/skills/example/SKILL.md", "")
		}, &three, "read"},
		{"no synced or skills folder", func(h *pluginHome) {}, new(int), "missing"},
		{"a synced folder whose name fails the text check", func(h *pluginHome) {
			locked := ".claude/plugins/synced/org`x\u202e\nline"
			h.file(locked+"/example/.claude-plugin/plugin.json", "{}")
			h.file(".claude/plugins/synced/org-b/example/.claude-plugin/plugin.json", "{}")
			chmod(h, locked, 0)
		}, nil, "missing"},
		{"the skills folder", func(h *pluginHome) {
			h.file(".claude/skills/example/.claude-plugin/plugin.json", manifest("example", ""))
			chmod(h, ".claude/skills", 0)
		}, new(int), "unreadable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newPluginHome(t)
			writeInstalled(h, "fine@example-market")
			c.write(h)

			inventory := h.inventory()

			var ids []string
			for _, plugin := range inventory.Plugins {
				ids = append(ids, plugin.ID)
			}
			if !slices.Equal(ids, []string{"fine@example-market"}) {
				t.Errorf("ids = %q, want [fine@example-market]", ids)
			}
			if !reflect.DeepEqual(inventory.Synced, c.synced) || inventory.SkillsDir != c.skillsDir {
				t.Errorf("synced %v, skills_dir %q; want synced %v, skills_dir %q", inventory.Synced, inventory.SkillsDir,
					c.synced, c.skillsDir)
			}
		})
	}
}

func TestASyncedFolderThatIsALinkIsCounted(t *testing.T) {
	h := newPluginHome(t)
	h.file("dev/synced/org-a/one/.claude-plugin/plugin.json", "{}")
	h.file("dev/synced/org-a/two/.claude-plugin/plugin.json", "{}")
	h.link(".claude/plugins/synced", "dev/synced")

	if got := h.inventory().Synced; got == nil || *got != 2 {
		t.Errorf("synced = %v, want 2", got)
	}
}
