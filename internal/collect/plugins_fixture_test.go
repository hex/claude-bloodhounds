// ABOUTME: A Claude Code home for the plugin collector's tests, built in a temporary folder: the plugins root, its JSON
// ABOUTME: files, marketplaces and plugin folders. No test reads the real ~/.claude.
package collect

import (
	"os"
	"path/filepath"
	"testing"

	"claude-bloodhounds/internal/snapshot"
)

// pluginHome is a home folder whose plugins root is root, ~/.claude/plugins unless a test moves it.
type pluginHome struct {
	t    *testing.T
	home string
	root string
}

func newPluginHome(t *testing.T) *pluginHome {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	return &pluginHome{t: t, home: home, root: filepath.Join(home, ".claude", "plugins")}
}

// file writes text at path, a path under the home folder unless it is absolute, creating its folders.
func (h *pluginHome) file(path, text string) {
	h.t.Helper()
	path = h.path(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// dir makes the folder at path, under the home folder unless it is absolute, with its parents.
func (h *pluginHome) dir(path string) {
	h.t.Helper()
	if err := os.MkdirAll(h.path(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

// link makes path a symbolic link to target, each under the home folder unless absolute.
func (h *pluginHome) link(path, target string) {
	h.t.Helper()
	path = h.path(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Symlink(h.path(target), path); err != nil {
		h.t.Fatal(err)
	}
}

func (h *pluginHome) path(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(h.home, path)
}

// collect runs the plugin collector on this home and returns what it found and the errors it recorded.
func (h *pluginHome) collect() (snapshot.ClaudePlugins, []snapshot.CollectorError) {
	h.t.Helper()
	errs := &errorList{items: []snapshot.CollectorError{}}
	plugins := collectPlugins(Sources{Home: h.home, PluginsRoot: h.root}, errs)
	return plugins, errs.items
}

// inventory is what the collector read, failing the test when it recorded an error or could not read the plugins.
func (h *pluginHome) inventory() snapshot.PluginInventory {
	h.t.Helper()
	plugins, errs := h.collect()
	if len(errs) > 0 {
		h.t.Fatalf("the plugin collector recorded errors: %v", errs)
	}
	inventory, read := plugins.Inventory()
	if !read {
		h.t.Fatalf("the plugin collector read nothing: %+v", plugins)
	}
	return inventory
}

// byID is the inventory's plugins by id, failing the test when an id occurs twice.
func byID(t *testing.T, inventory snapshot.PluginInventory) map[string]snapshot.Plugin {
	t.Helper()
	plugins := map[string]snapshot.Plugin{}
	for _, plugin := range inventory.Plugins {
		if _, seen := plugins[plugin.ID]; seen {
			t.Fatalf("the inventory lists %s twice: %+v", plugin.ID, inventory.Plugins)
		}
		plugins[plugin.ID] = plugin
	}
	return plugins
}

// orNone is the reason a plugin's runs are unknown, or "" when they are known.
func orNone(reason *string) string {
	if reason == nil {
		return ""
	}
	return *reason
}
