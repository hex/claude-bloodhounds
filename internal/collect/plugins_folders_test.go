// ABOUTME: Tests which folder an installed plugin is read from: its install folder, or the folder its source names in a
// ABOUTME: marketplace added from a local path, and that a folder that is missing, relative or not a folder reads unknown.
package collect

import (
	"fmt"
	"os"
	"slices"
	"testing"
)

// hookedFile is a hooks/hooks.json that runs a hook.
const hookedFile = `{"hooks": ` + hooksJSON + `}`

// localMarket writes known_marketplaces.json listing local-market, of the given source kind, added from path under the
// home folder, and the catalog text at catalogPath.
func localMarket(h *pluginHome, kind, path, catalogPath, catalog string) {
	h.t.Helper()
	h.file(".claude/plugins/known_marketplaces.json", fmt.Sprintf(`{"local-market": {"source": {"source": %q, "path": %q},
		"installLocation": %q}}`, kind, h.path(path), h.path(path)))
	h.file(catalogPath, catalog)
}

// installOne writes installed_plugins.json with one user install of example@local-market at installPath, as JSON.
func installOne(h *pluginHome, installPath string) {
	h.t.Helper()
	h.file(".claude/plugins/installed_plugins.json", fmt.Sprintf(`{"version": 2, "plugins": {
		"example@local-market": [{"scope": "user", "installPath": %s}]}}`, installPath))
}

func TestAPluginIsReadFromTheFolderItsSourceNames(t *testing.T) {
	cases := []struct {
		name    string
		write   func(h *pluginHome)
		runs    []string
		unknown string
	}{
		{"a dot source under a pluginRoot is the marketplace root", func(h *pluginHome) {
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json",
				`{"name": "local-market", "metadata": {"pluginRoot": "./plugins"}, "plugins": [{"name": "example", "source": "."}]}`)
			h.file("dev/market/hooks/hooks.json", hookedFile)
			h.file("dev/market/plugins/.lsp.json", lspJSON)
			installOne(h, fmt.Sprintf("%q", h.path("cache/example")))
			h.dir("cache/example")
		}, []string{"hooks"}, ""},
		{"a ./ source under a pluginRoot is under the marketplace root", func(h *pluginHome) {
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json",
				`{"name": "local-market", "metadata": {"pluginRoot": "./plugins"}, "plugins": [{"name": "example", "source": "./example"}]}`)
			h.file("dev/market/example/hooks/hooks.json", hookedFile)
			h.file("dev/market/plugins/example/.lsp.json", lspJSON)
			installOne(h, fmt.Sprintf("%q", h.path("cache/example")))
			h.dir("cache/example")
		}, []string{"hooks"}, ""},
		{"a bare name is under the pluginRoot", func(h *pluginHome) {
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json",
				`{"name": "local-market", "metadata": {"pluginRoot": "./plugins"}, "plugins": [{"name": "example", "source": "example"}]}`)
			h.file("dev/market/plugins/example/hooks/hooks.json", hookedFile)
			h.file("dev/market/example/.lsp.json", lspJSON)
			installOne(h, fmt.Sprintf("%q", h.path("cache/example")))
			h.dir("cache/example")
		}, []string{"hooks"}, ""},
		{"a path with a / under a pluginRoot is under the marketplace root", func(h *pluginHome) {
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json",
				`{"name": "local-market", "metadata": {"pluginRoot": "./plugins"}, "plugins": [{"name": "example", "source": "sub/example"}]}`)
			h.file("dev/market/sub/example/hooks/hooks.json", hookedFile)
			h.file("dev/market/plugins/sub/example/.lsp.json", lspJSON)
			installOne(h, fmt.Sprintf("%q", h.path("cache/example")))
			h.dir("cache/example")
		}, []string{"hooks"}, ""},
		{"a file marketplace's root is two levels above its file", func(h *pluginHome) {
			localMarket(h, "file", "dev/market/catalogs/marketplace.json", "dev/market/catalogs/marketplace.json",
				`{"name": "local-market", "plugins": [{"name": "example", "source": "./example"}]}`)
			h.file("dev/market/example/hooks/hooks.json", hookedFile)
			h.file("dev/market/catalogs/example/.lsp.json", lspJSON)
			installOne(h, fmt.Sprintf("%q", h.path("cache/example")))
			h.dir("cache/example")
		}, []string{"hooks"}, ""},
		{"an install folder that is missing", func(h *pluginHome) {
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json",
				`{"name": "local-market", "plugins": [{"name": "example", "source": "/example/elsewhere"}]}`)
			installOne(h, fmt.Sprintf("%q", h.path("cache/example")))
		}, []string{}, "plugin folder missing"},
		{"a folder in place that is missing", func(h *pluginHome) {
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json",
				`{"name": "local-market", "plugins": [{"name": "example", "source": "./example"}]}`)
			h.file("cache/example/hooks/hooks.json", hookedFile)
			installOne(h, fmt.Sprintf("%q", h.path("cache/example")))
		}, []string{}, "plugin folder missing"},
		{"an install folder that is a file", func(h *pluginHome) {
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json",
				`{"name": "local-market", "plugins": [{"name": "example", "source": "/example/elsewhere"}]}`)
			h.file("cache/example", "")
			installOne(h, fmt.Sprintf("%q", h.path("cache/example")))
		}, []string{}, "plugin folder unreadable"},
		{"a missing install folder of a plugin with a source command", func(h *pluginHome) {
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json",
				`{"name": "local-market", "plugins": [{"name": "example", "source": "/example/elsewhere"}]}`)
			h.file(".claude/plugins/installed_plugins.json", fmt.Sprintf(`{"version": 2, "plugins": {
				"example@local-market": [{"scope": "user", "installPath": %q, "sourceCommand": "npx example"}]}}`,
				h.path("cache/example")))
		}, []string{"command source"}, "plugin folder missing"},
		{"a relative installPath", func(h *pluginHome) {
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json",
				`{"name": "local-market", "plugins": [{"name": "example", "source": "/example/elsewhere"}]}`)
			installOne(h, `"cache/example"`)
		}, []string{}, "plugin folder not an absolute path"},
		{"an empty installPath", func(h *pluginHome) {
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json",
				`{"name": "local-market", "plugins": [{"name": "example", "source": "/example/elsewhere"}]}`)
			installOne(h, `""`)
		}, []string{}, "plugin folder not an absolute path"},
		{"a missing folder of a plugin with no marketplace entry", func(h *pluginHome) {
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json",
				`{"name": "local-market", "plugins": []}`)
			installOne(h, fmt.Sprintf("%q", h.path("cache/example")))
		}, []string{}, "no marketplace entry"},
		{"a marketplace at a relative path", func(h *pluginHome) {
			h.file(".claude/plugins/known_marketplaces.json", `{"local-market": {"source": {"source": "directory",
				"path": "dev/market"}, "installLocation": "dev/market"}}`)
			h.file("cache/example/hooks/hooks.json", hookedFile)
			installOne(h, fmt.Sprintf("%q", h.path("cache/example")))
		}, []string{"hooks"}, "marketplace.json not at an absolute path"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newPluginHome(t)
			c.write(h)

			plugin := byID(t, h.inventory())["example@local-market"]

			if !slices.Equal(plugin.Runs, c.runs) || orNone(plugin.UnknownBecause) != c.unknown {
				t.Errorf("example@local-market runs %q, unknown because %q; want %q, unknown because %q", plugin.Runs,
					orNone(plugin.UnknownBecause), c.runs, c.unknown)
			}
		})
	}
}

func TestAMarketplaceJSONOfAnOddShapeLeavesItsPluginsRunsUnknown(t *testing.T) {
	hooked := `{"name": "example", "source": "/example/elsewhere", "hooks": ` + hooksJSON + `}`
	plain := `{"name": "example", "source": "/example/elsewhere"}`
	cases := []struct {
		name    string
		catalog string // "" for none
		runs    []string
		unknown string
	}{
		{"the first entry of a name counts", `{"name": "local-market", "plugins": [` + hooked + `, ` + plain + `]}`,
			[]string{"hooks"}, ""},
		{"no marketplace.json", "", []string{}, "no marketplace entry"},
		{"an entry with no name", `{"name": "local-market", "plugins": [{"source": "./example"}, ` + hooked + `]}`,
			[]string{}, "marketplace.json malformed"},
		{"metadata not an object", `{"name": "local-market", "metadata": "./plugins", "plugins": [` + hooked + `]}`,
			[]string{}, "marketplace.json malformed"},
		{"a pluginRoot that is not text", `{"name": "local-market", "metadata": {"pluginRoot": 1}, "plugins": [` + hooked + `]}`,
			[]string{}, "marketplace.json malformed"},
		{"plugins not a list", `{"name": "local-market", "plugins": {"example": {}}}`, []string{}, "marketplace.json malformed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newPluginHome(t)
			localMarket(h, "directory", "dev/market", "dev/market/.claude-plugin/marketplace.json", c.catalog)
			if c.catalog == "" {
				h.dir("dev/market")
				if err := os.Remove(h.path("dev/market/.claude-plugin/marketplace.json")); err != nil {
					t.Fatal(err)
				}
			}
			installOne(h, fmt.Sprintf("%q", h.path("cache/example")))
			h.dir("cache/example")

			plugin := byID(t, h.inventory())["example@local-market"]

			if !slices.Equal(plugin.Runs, c.runs) || orNone(plugin.UnknownBecause) != c.unknown {
				t.Errorf("example@local-market runs %q, unknown because %q; want %q, unknown because %q", plugin.Runs,
					orNone(plugin.UnknownBecause), c.runs, c.unknown)
			}
		})
	}
}
