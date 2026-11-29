// ABOUTME: Tests which kinds of code each installed plugin runs: its component files, its plugin.json, its marketplace
// ABOUTME: entry combined with plugin.json as marketplace-reference says, link mode, in-place local plugins and odd cases.
package collect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	hooksJSON   = `{"SessionStart": [{"hooks": [{"type": "command", "command": "echo example"}]}]}`
	serversJSON = `{"example": {"command": "example-server"}}`
	lspJSON     = `{"go": {"command": "gopls", "extensionToLanguage": {".go": "go"}}}`
	monitorJSON = `[{"name": "log", "command": "tail -f example.log"}]`
)

// manifest is a plugin.json naming the plugin, with fields, a JSON object's members, after its name.
func manifest(name, fields string) string {
	if fields == "" {
		return fmt.Sprintf(`{"name": %q}`, name)
	}
	return fmt.Sprintf(`{"name": %q, %s}`, name, fields)
}

type kindsCase struct {
	name    string
	market  string            // its marketplace, example-market when empty
	source  string            // its entry's source as JSON, "./plugins/<name>" when empty
	entry   string            // its entry's fields after name and source; "-" when the marketplace has no entry for it
	install string            // its install record's fields after scope and installPath
	files   map[string]string // the files of its install folder
	links   map[string]string // symbolic links in its install folder, to paths under the home folder
	live    map[string]string // the files of its folder inside a local marketplace, which loads in place
	runs    []string
	unknown string
}

var kindsCases = append([]kindsCase{
	{name: "hooks-file", files: map[string]string{"hooks/hooks.json": `{"hooks": ` + hooksJSON + `}`},
		runs: []string{"hooks"}},
	{name: "manifest-hooks-path", files: map[string]string{".claude-plugin/plugin.json": manifest("manifest-hooks-path",
		`"hooks": "./extra/hooks.json"`)}, runs: []string{"hooks"}},
	{name: "entry-hooks-no-manifest", entry: `"hooks": ` + hooksJSON, runs: []string{"hooks"}},
	{name: "entry-hooks-beside-manifest", entry: `"hooks": ` + hooksJSON,
		files: map[string]string{".claude-plugin/plugin.json": manifest("entry-hooks-beside-manifest", "")},
		runs:  []string{"hooks"}},
	{name: "entry-hooks-path", entry: `"hooks": "./hooks/other.json"`, runs: []string{}},
	{name: "mods", files: map[string]string{"hooks/hooks.json": `{"modules": ["../mods/band/register.tsx"]}`},
		runs: []string{"mods"}},
	{name: "hooks-and-mods", files: map[string]string{"hooks/hooks.json": `{"modules": ["./register.tsx"], "hooks": ` +
		hooksJSON + `}`}, runs: []string{"hooks", "mods"}},
	{name: "mcp-file", files: map[string]string{".mcp.json": `{"mcpServers": ` + serversJSON + `}`},
		runs: []string{"MCP servers"}},
	{name: "manifest-mcp", files: map[string]string{".claude-plugin/plugin.json": manifest("manifest-mcp",
		`"mcpServers": `+serversJSON)}, runs: []string{"MCP servers"}},
	{name: "entry-mcp-no-manifest", entry: `"mcpServers": ` + serversJSON, runs: []string{"MCP servers"}},
	{name: "entry-mcp-beside-manifest", entry: `"mcpServers": ` + serversJSON,
		files: map[string]string{".claude-plugin/plugin.json": manifest("entry-mcp-beside-manifest", "")},
		runs:  []string{}},
	{name: "lsp-file", files: map[string]string{".lsp.json": lspJSON}, runs: []string{"LSP servers"}},
	{name: "manifest-lsp", files: map[string]string{".claude-plugin/plugin.json": manifest("manifest-lsp",
		`"lspServers": `+lspJSON)}, runs: []string{"LSP servers"}},
	{name: "entry-lsp-no-manifest", entry: `"lspServers": ` + lspJSON, runs: []string{"LSP servers"}},
	{name: "entry-lsp-beside-manifest", entry: `"lspServers": ` + lspJSON,
		files: map[string]string{".claude-plugin/plugin.json": manifest("entry-lsp-beside-manifest", "")},
		runs:  []string{}},
	{name: "monitors-file", files: map[string]string{"monitors/monitors.json": monitorJSON}, runs: []string{"monitors"}},
	{name: "manifest-monitors-experimental", files: map[string]string{".claude-plugin/plugin.json": manifest(
		"manifest-monitors-experimental", `"experimental": {"monitors": `+monitorJSON+`}`)}, runs: []string{"monitors"}},
	{name: "manifest-monitors", files: map[string]string{".claude-plugin/plugin.json": manifest("manifest-monitors",
		`"monitors": `+monitorJSON)}, runs: []string{"monitors"}},
	{name: "entry-monitors-beside-manifest", entry: `"monitors": ` + monitorJSON,
		files: map[string]string{".claude-plugin/plugin.json": manifest("entry-monitors-beside-manifest", "")},
		runs:  []string{"monitors"}},
	{name: "command-source", install: `"sourceCommand": "npx example-plugin"`, runs: []string{"command source"}},
	{name: "strict-false-components-beside-manifest", entry: `"strict": false, "skills": ["./skills/example"]`,
		files: map[string]string{".claude-plugin/plugin.json": manifest("strict-false-components-beside-manifest", "")},
		runs:  []string{}, unknown: "does not load"},
	{name: "strict-false-servers-beside-manifest", entry: `"strict": false, "mcpServers": ` + serversJSON,
		files: map[string]string{".claude-plugin/plugin.json": manifest("strict-false-servers-beside-manifest", "")},
		runs:  []string{}},
	{name: "strict-false-no-manifest", entry: `"strict": false, "skills": ["./skills/example"], "hooks": ` + hooksJSON,
		runs: []string{"hooks"}},
	{name: "link-mode", install: `"sourceCommand": "npm run link"`,
		links: map[string]string{".claude-plugin": "dev/linked/.claude-plugin", ".mcp.json": "dev/linked/.mcp.json"},
		runs:  []string{"hooks", "MCP servers", "command source"}},
	{name: "in-place", market: "local-market", files: map[string]string{"hooks/hooks.json": `{"hooks": ` + hooksJSON + `}`},
		live: map[string]string{".mcp.json": `{"mcpServers": ` + serversJSON + `}`}, runs: []string{"MCP servers"}},
	{name: "in-place-under-plugin-root", market: "rooted-market", source: `"in-place-under-plugin-root"`,
		files: map[string]string{"hooks/hooks.json": `{"hooks": ` + hooksJSON + `}`},
		live:  map[string]string{".lsp.json": lspJSON}, runs: []string{"LSP servers"}},
	{name: "in-place-from-a-file-market", market: "file-market",
		files: map[string]string{"hooks/hooks.json": `{"hooks": ` + hooksJSON + `}`},
		live:  map[string]string{".lsp.json": lspJSON}, runs: []string{"LSP servers"}},
	{name: "absolute-source", market: "local-market", source: `"/example/elsewhere"`,
		files: map[string]string{"hooks/hooks.json": `{"hooks": ` + hooksJSON + `}`}, runs: []string{"hooks"}},
	{name: "mcp-file-of-no-servers", files: map[string]string{".mcp.json": `{"mcpServers": {}}`}, runs: []string{}},
	{name: "bin-only", files: map[string]string{"bin/example-tool": "#!/bin/sh\necho example\n"}, runs: []string{}},
	{name: "no-entry", entry: "-", files: map[string]string{".claude-plugin/plugin.json": manifest("no-entry",
		`"mcpServers": `+serversJSON)}, runs: []string{"MCP servers"}, unknown: "no marketplace entry"},
	{name: "marketplace-gone", market: "gone-market", files: map[string]string{".claude-plugin/plugin.json": manifest(
		"marketplace-gone", `"hooks": `+hooksJSON)}, runs: []string{"hooks"}, unknown: "no marketplace entry"},
	{name: "keys-of-another-case", files: map[string]string{".claude-plugin/plugin.json": manifest("keys-of-another-case",
		`"McpServers": `+serversJSON+`, "Hooks": `+hooksJSON)}, runs: []string{}},
	{name: "strict-not-a-boolean", entry: `"strict": "false"`, runs: []string{}, unknown: "marketplace.json malformed"},
	{name: "declares-nothing", files: map[string]string{".claude-plugin/plugin.json": manifest("declares-nothing",
		`"hooks": false, "mcpServers": ""`)}, runs: []string{}},
	{name: "declares-a-number", files: map[string]string{".claude-plugin/plugin.json": manifest("declares-a-number",
		`"lspServers": 1`)}, runs: []string{"LSP servers"}},
	{name: "entry-experimental-monitors-beside-manifest", entry: `"experimental": {"monitors": ` + monitorJSON + `}`,
		files: map[string]string{".claude-plugin/plugin.json": manifest("entry-experimental-monitors-beside-manifest", "")},
		runs:  []string{"monitors"}},
	{name: "entry-hooks-empty", entry: `"hooks": {}`, runs: []string{}},
	{name: "mcp-file-of-bare-servers", files: map[string]string{".mcp.json": serversJSON}, runs: []string{"MCP servers"}},
	{name: "lsp-file-of-a-server-named-mcpServers", files: map[string]string{".lsp.json": `{"mcpServers": {}}`},
		runs: []string{"LSP servers"}},
	{name: "empty-declarations", files: map[string]string{
		".claude-plugin/plugin.json": manifest("empty-declarations", `"mcpServers": {}, "hooks": null, "lspServers": []`),
		".mcp.json":                  `{}`,
		"hooks/hooks.json":           `{"hooks": {}, "modules": []}`,
	}, runs: []string{}},
}, conflictCases()...)

// conflictCases are a strict:false entry declaring each component of loadConflicts beside a plugin.json, which keeps the
// plugin from loading, so even its entry's inline hooks are not counted.
func conflictCases() []kindsCase {
	declarations := map[string]string{"commands": `["./commands/example.md"]`, "agents": `["./agents/example.md"]`,
		"skills": `["./skills/example"]`, "hooks": hooksJSON, "outputStyles": `"./styles"`, "themes": `["./themes/dark.json"]`}
	var cases []kindsCase
	for _, key := range []string{"commands", "agents", "skills", "hooks", "outputStyles", "themes"} {
		name := "strict-false-" + strings.ToLower(key) + "-beside-manifest"
		cases = append(cases, kindsCase{name: name, entry: fmt.Sprintf(`"strict": false, %q: %s`, key, declarations[key]),
			files: map[string]string{".claude-plugin/plugin.json": manifest(name, "")}, runs: []string{},
			unknown: "does not load"})
	}
	return cases
}

// writeKindsHome writes the plugins root for kindsCases: example-market from GitHub, local-market and rooted-market
// added from local folders, rooted-market with plugins under its pluginRoot, file-market added from its marketplace.json,
// and gone-market absent from the list.
func writeKindsHome(h *pluginHome) {
	h.t.Helper()
	h.file(".claude/plugins/known_marketplaces.json", fmt.Sprintf(`{
  "example-market": {"source": {"source": "github", "repo": "example/market"}, "installLocation": %q},
  "local-market": {"source": {"source": "directory", "path": %q}, "installLocation": %q},
  "rooted-market": {"source": {"source": "directory", "path": %q}, "installLocation": %q},
  "file-market": {"source": {"source": "file", "path": %q}, "installLocation": %q}
}`, h.path(".claude/plugins/marketplaces/example-market"), h.path("dev/local-market"), h.path("dev/local-market"),
		h.path("dev/rooted-market"), h.path("dev/rooted-market"), h.path("dev/file-market/.claude-plugin/marketplace.json"),
		h.path(".claude/plugins/marketplaces/file-market")))
	h.file("dev/linked/.claude-plugin/plugin.json", manifest("link-mode", `"hooks": `+hooksJSON))
	h.file("dev/linked/.mcp.json", `{"mcpServers": `+serversJSON+`}`)

	marketFolders := map[string]string{
		"example-market": ".claude/plugins/marketplaces/example-market",
		"local-market":   "dev/local-market",
		"rooted-market":  "dev/rooted-market",
		"file-market":    "dev/file-market",
	}
	entries := map[string][]string{}
	var installs []string
	for _, c := range kindsCases {
		market := c.market
		if market == "" {
			market = "example-market"
		}
		source := c.source
		if source == "" {
			source = fmt.Sprintf(`"./plugins/%s"`, c.name)
		}
		if c.entry != "-" {
			entry := fmt.Sprintf(`{"name": %q, "source": %s}`, c.name, source)
			if c.entry != "" {
				entry = fmt.Sprintf(`{"name": %q, "source": %s, %s}`, c.name, source, c.entry)
			}
			entries[market] = append(entries[market], entry)
		}
		folder := fmt.Sprintf(".claude/plugins/cache/%s/%s/1.0.0", market, c.name)
		install := fmt.Sprintf(`{"scope": "user", "installPath": %q, "version": "1.0.0"}`, h.path(folder))
		if c.install != "" {
			install = fmt.Sprintf(`{"scope": "user", "installPath": %q, "version": "1.0.0", %s}`, h.path(folder), c.install)
		}
		installs = append(installs, fmt.Sprintf(`"%s@%s": [%s]`, c.name, market, install))
		h.dir(folder)
		for path, text := range c.files {
			h.file(folder+"/"+path, text)
		}
		for path, target := range c.links {
			h.link(folder+"/"+path, target)
		}
		for path, text := range c.live {
			h.file(fmt.Sprintf("%s/plugins/%s/%s", marketFolders[market], c.name, path), text)
		}
	}
	for market, folder := range marketFolders {
		metadata := ""
		if market == "rooted-market" {
			metadata = `"metadata": {"pluginRoot": "./plugins"}, `
		}
		h.file(folder+"/.claude-plugin/marketplace.json", fmt.Sprintf(`{"name": %q, %s"plugins": [%s]}`, market, metadata,
			strings.Join(entries[market], ", ")))
	}
	h.file(".claude/plugins/installed_plugins.json", fmt.Sprintf(`{"version": 2, "plugins": {%s}}`,
		strings.Join(installs, ", ")))
}

func TestEachPluginRunsTheKindsItsFilesAndItsEntryDeclare(t *testing.T) {
	h := newPluginHome(t)
	writeKindsHome(h)

	plugins := byID(t, h.inventory())

	if len(plugins) != len(kindsCases) {
		t.Errorf("the inventory lists %d plugins, want %d", len(plugins), len(kindsCases))
	}
	for _, c := range kindsCases {
		market := c.market
		if market == "" {
			market = "example-market"
		}
		id := c.name + "@" + market
		plugin, listed := plugins[id]
		if !listed {
			t.Errorf("%s is not listed", id)
			continue
		}
		if !slices.Equal(plugin.Runs, c.runs) || orNone(plugin.UnknownBecause) != c.unknown {
			t.Errorf("%s runs %q, unknown because %q; want %q, unknown because %q", id, plugin.Runs,
				orNone(plugin.UnknownBecause), c.runs, c.unknown)
		}
	}
}
