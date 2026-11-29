// ABOUTME: Tests the plugin collector's blocklist, file and text checks, skills-dir plugins, plugins installed more
// ABOUTME: than once, malformed install records and an installed id that is also a skills-dir plugin.
package collect

import (
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"claude-bloodhounds/internal/snapshot"
)

// writeInstalled writes a known_marketplaces.json listing example-market, from GitHub, with an entry for each id's
// name, and an installed_plugins.json with one user install of each id, in a folder of its own that holds nothing.
func writeInstalled(h *pluginHome, ids ...string) {
	h.t.Helper()
	h.file(".claude/plugins/known_marketplaces.json", fmt.Sprintf(`{"example-market": {"source": {"source": "github",
		"repo": "example/market"}, "installLocation": %q}}`, h.path(".claude/plugins/marketplaces/example-market")))
	var installs, entries []string
	for _, id := range ids {
		installs = append(installs, fmt.Sprintf(`%q: [{"scope": "user", "installPath": %q}]`, id,
			h.path(".claude/plugins/cache/"+id)))
		h.dir(".claude/plugins/cache/" + id)
		name, _ := splitID(id)
		entries = append(entries, fmt.Sprintf(`{"name": %q, "source": %q}`, name, "./plugins/"+name))
	}
	h.file(".claude/plugins/marketplaces/example-market/.claude-plugin/marketplace.json",
		`{"name": "example-market", "plugins": [`+strings.Join(entries, ", ")+`]}`)
	h.file(".claude/plugins/installed_plugins.json", `{"version": 2, "plugins": {`+strings.Join(installs, ", ")+`}}`)
}

// blocklisted is each plugin's blocklist reason by id, "-" for none.
func blocklisted(t *testing.T, inventory snapshot.PluginInventory) map[string]string {
	t.Helper()
	reasons := map[string]string{}
	for id, plugin := range byID(t, inventory) {
		reasons[id] = "-"
		if plugin.Blocklisted != nil {
			reasons[id] = *plugin.Blocklisted
		}
	}
	return reasons
}

func TestABlocklistedPluginShowsTheBlocklistsReasonWhenItPassesTheTextCheck(t *testing.T) {
	ids := []string{"alpha@example-market", "beta@example-market", "gamma@example-market", "delta@example-market"}
	cases := []struct {
		name, blocklist, state string
		reasons                map[string]string
	}{
		{"read", `{"fetchedAt": "2026-11-28T09:00:00.000Z", "plugins": [
			{"plugin": "alpha@example-market", "added_at": "2026-11-01", "reason": "security", "text": "Reads ~/.ssh."},
			{"plugin": "beta@example-market", "added_at": "2026-11-01", "reason": "bad\u0060reason", "text": "Example."},
			{"plugin": "delta@example-market", "added_at": "2026-11-01", "reason": 7, "text": "Example."},
			{"plugin": "elsewhere@other-market", "added_at": "2026-11-01", "reason": "just-a-test", "text": "Example."},
			{"plugin": "alpha@example-market", "added_at": "2026-11-02", "reason": "later", "text": "Example."}]}`,
			snapshot.BlocklistRead, map[string]string{"alpha@example-market": "security",
				"beta@example-market": "unreadable reason", "gamma@example-market": "-",
				"delta@example-market": "unreadable reason"}},
		{"missing", "", snapshot.BlocklistMissing, map[string]string{"alpha@example-market": "-",
			"beta@example-market": "-", "gamma@example-market": "-", "delta@example-market": "-"}},
		{"malformed", `{"fetchedAt": "2026-11-28T09:00:00.000Z", "plugins": {"alpha@example-market": "security"}}`,
			snapshot.BlocklistUnreadable, map[string]string{"alpha@example-market": "-", "beta@example-market": "-",
				"gamma@example-market": "-", "delta@example-market": "-"}},
		{"an entry not an object", `{"plugins": [{"plugin": "alpha@example-market", "reason": "security"}, "beta@example-market"]}`,
			snapshot.BlocklistUnreadable, map[string]string{"alpha@example-market": "-", "beta@example-market": "-",
				"gamma@example-market": "-", "delta@example-market": "-"}},
		{"not JSON", `{"plugins": [`, snapshot.BlocklistUnreadable, map[string]string{"alpha@example-market": "-",
			"beta@example-market": "-", "gamma@example-market": "-", "delta@example-market": "-"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newPluginHome(t)
			writeInstalled(h, ids...)
			if c.blocklist != "" {
				h.file(".claude/plugins/blocklist.json", c.blocklist)
			}

			inventory := h.inventory()

			if inventory.Blocklist != c.state {
				t.Errorf("blocklist = %q, want %q", inventory.Blocklist, c.state)
			}
			if got := blocklisted(t, inventory); !reflect.DeepEqual(got, c.reasons) {
				t.Errorf("blocklisted = %v, want %v", got, c.reasons)
			}
		})
	}
}

func TestAFileThatCannotBeReadLeavesItsPluginsRunsUnknownWithTheReason(t *testing.T) {
	h := newPluginHome(t)
	mcp := `{"mcpServers": ` + serversJSON + `}`
	pad := func(text string, size int) string { return text + strings.Repeat(" ", size-len(text)) }
	cases := []struct {
		name    string
		market  string
		files   map[string]string
		runs    []string
		unknown string
	}{
		{name: "over-the-cap", files: map[string]string{".mcp.json": pad(mcp, 1<<20+1),
			"hooks/hooks.json": `{"hooks": ` + hooksJSON + `}`}, runs: []string{"hooks"}, unknown: ".mcp.json too large"},
		{name: "at-the-cap", files: map[string]string{".mcp.json": pad(mcp, 1<<20)}, runs: []string{"MCP servers"}},
		{name: "hooks-not-json", files: map[string]string{"hooks/hooks.json": `{"hooks": `, ".lsp.json": lspJSON},
			runs: []string{"LSP servers"}, unknown: "hooks/hooks.json malformed"},
		{name: "hooks-an-array", files: map[string]string{"hooks/hooks.json": `[]`}, runs: []string{},
			unknown: "hooks/hooks.json malformed"},
		{name: "manifest-not-json", files: map[string]string{".claude-plugin/plugin.json": `{"name": "manifest-not-json"`,
			".mcp.json": pad(mcp, 1<<20+1)}, runs: []string{}, unknown: ".claude-plugin/plugin.json malformed"},
		{name: "mcp-a-folder", files: map[string]string{".mcp.json/servers.json": mcp}, runs: []string{},
			unknown: ".mcp.json unreadable"},
		{name: "mcp-a-dangling-link", runs: []string{}, unknown: ".mcp.json unreadable"},
		{name: "mcp-unreadable", files: map[string]string{".mcp.json": mcp}, runs: []string{}, unknown: ".mcp.json unreadable"},
		{name: "large-catalog", market: "large-market", runs: []string{"hooks"}},
		{name: "huge-catalog", market: "huge-market", runs: []string{}, unknown: "marketplace.json too large"},
		{name: "catalog-not-json", market: "broken-market", runs: []string{}, unknown: "marketplace.json malformed"},
	}
	var known, installs []string
	for _, market := range []string{"example-market", "large-market", "huge-market", "broken-market"} {
		known = append(known, fmt.Sprintf(`%q: {"source": {"source": "github", "repo": "example/%s"}, "installLocation": %q}`,
			market, market, h.path(".claude/plugins/marketplaces/"+market)))
	}
	h.file(".claude/plugins/known_marketplaces.json", "{"+strings.Join(known, ", ")+"}")
	var entries []string
	for _, c := range cases {
		if c.market == "" {
			c.market = "example-market"
			entries = append(entries, fmt.Sprintf(`{"name": %q, "source": "./plugins/%s"}`, c.name, c.name))
		}
		folder := ".claude/plugins/cache/" + c.market + "/" + c.name
		installs = append(installs, fmt.Sprintf(`"%s@%s": [{"scope": "user", "installPath": %q}]`, c.name, c.market,
			h.path(folder)))
		h.dir(folder)
		for path, text := range c.files {
			h.file(folder+"/"+path, text)
		}
	}
	catalog := func(entries ...string) string {
		return fmt.Sprintf(`{"name": "example", "plugins": [%s]}`, strings.Join(entries, ", "))
	}
	h.file(".claude/plugins/marketplaces/example-market/.claude-plugin/marketplace.json", catalog(entries...))
	hooked := fmt.Sprintf(`{"name": "%%s", "source": "./plugins/%%s", "hooks": %s}`, hooksJSON)
	h.file(".claude/plugins/marketplaces/large-market/.claude-plugin/marketplace.json",
		pad(catalog(fmt.Sprintf(hooked, "large-catalog", "large-catalog")), 3<<19))
	h.file(".claude/plugins/marketplaces/huge-market/.claude-plugin/marketplace.json",
		pad(catalog(fmt.Sprintf(hooked, "huge-catalog", "huge-catalog")), 8<<20+1))
	h.file(".claude/plugins/marketplaces/broken-market/.claude-plugin/marketplace.json", `{"plugins": [`)
	h.file(".claude/plugins/installed_plugins.json", `{"version": 2, "plugins": {`+strings.Join(installs, ", ")+`}}`)
	h.link(".claude/plugins/cache/example-market/mcp-a-dangling-link/.mcp.json", "dev/nowhere/.mcp.json")
	unreadable := h.path(".claude/plugins/cache/example-market/mcp-unreadable/.mcp.json")
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(unreadable, 0o644) })

	plugins := byID(t, h.inventory())

	for _, c := range cases {
		if c.market == "" {
			c.market = "example-market"
		}
		plugin := plugins[c.name+"@"+c.market]
		if !slices.Equal(plugin.Runs, c.runs) || orNone(plugin.UnknownBecause) != c.unknown {
			t.Errorf("%s@%s runs %q, unknown because %q; want %q, unknown because %q", c.name, c.market, plugin.Runs,
				orNone(plugin.UnknownBecause), c.runs, c.unknown)
		}
	}
}

func TestAnIDThatFailsTheTextCheckIsCountedAndASourceOrScopeThatFailsIsShownUnreadable(t *testing.T) {
	h := newPluginHome(t)
	longest := strings.Repeat("a", 113) + "@example-market"
	tooLong := strings.Repeat("a", 114) + "@example-market"
	writeInstalled(h, "good@example-market", "bad`id@example-market", "hidden\u202eid@example-market", longest, tooLong,
		"spaced name@example-market", "back\\slash@example-market", "at@sign@example-market")
	h.file(".claude/plugins/known_marketplaces.json", fmt.Sprintf(`{
  "example-market": {"source": {"source": "github", "repo": "example/market"}, "installLocation": %q},
  "odd-market": {"source": {"source": "directory", "path": %q}, "installLocation": %q}
}`, h.path(".claude/plugins/marketplaces/example-market"), h.path("dev/odd`market"), h.path("dev/odd`market")))
	installed := strings.Replace(readText(t, h.path(".claude/plugins/installed_plugins.json")), `"plugins": {`,
		fmt.Sprintf(`"plugins": {"local@odd-market": [{"scope": "user", "installPath": %q}],
			"scoped@example-market": [{"scope": "user\u0060", "installPath": %q}],`,
			h.path("dev/odd`market/plugins/local"), h.path(".claude/plugins/cache/scoped")), 1)
	h.file(".claude/plugins/installed_plugins.json", installed)

	inventory := h.inventory()

	var ids []string
	for _, plugin := range inventory.Plugins {
		ids = append(ids, plugin.ID)
	}
	if want := []string{longest, "at@sign@example-market", "good@example-market", "local@odd-market", "scoped@example-market",
		"spaced name@example-market"}; !slices.Equal(ids, want) {
		t.Errorf("ids = %q, want %q", ids, want)
	}
	if inventory.UnreadableNames != 4 {
		t.Errorf("unreadable_names = %d, want 4", inventory.UnreadableNames)
	}
	plugins := byID(t, inventory)
	// An id splits at its last @, so at@sign is the plugin's name in example-market.
	if got := plugins["at@sign@example-market"]; got.MarketplaceSource != "github example/market" || got.UnknownBecause != nil {
		t.Errorf("at@sign@example-market's marketplace source = %q, unknown because %q; want github example/market, known",
			got.MarketplaceSource, orNone(got.UnknownBecause))
	}
	if got := plugins["local@odd-market"].MarketplaceSource; got != "unreadable source" {
		t.Errorf("local@odd-market's marketplace source = %q, want unreadable source", got)
	}
	if got := plugins["scoped@example-market"].Scopes; !slices.Equal(got, []string{"unreadable scope"}) {
		t.Errorf("scoped@example-market's scopes = %q, want [unreadable scope]", got)
	}
}

func readText(t *testing.T, path string) string {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func TestASkillsDirPluginIsListedByItsManifestName(t *testing.T) {
	h := newPluginHome(t)
	writeInstalled(h, "alpha@example-market", "zulu@example-market")
	h.file(".claude/skills/folder-name/.claude-plugin/plugin.json", manifest("manifest-name", `"hooks": `+hooksJSON))
	h.file(".claude/skills/folder-name/.mcp.json", `{"mcpServers": `+serversJSON+`}`)
	h.file("dev/skill-plugin/.claude-plugin/plugin.json", manifest("linked-plugin", ""))
	h.file("dev/skill-plugin/hooks/hooks.json", `{"hooks": `+hooksJSON+`}`)
	h.link(".claude/skills/linked", "dev/skill-plugin")
	h.file(".claude/skills/plain-skill/SKILL.md", "---\nname: plain-skill\n---\n")
	h.file(".claude/skills/README.md", "Skills.\n")
	h.file(".claude/skills/bad-name/.claude-plugin/plugin.json", manifest("bad`name", `"hooks": `+hooksJSON))
	h.file(".claude/skills/no-name/.claude-plugin/plugin.json", `{"hooks": `+hooksJSON+`}`)
	h.file(".claude/plugins/blocklist.json", `{"plugins": [{"plugin": "linked-plugin@skills-dir", "reason": "security"}]}`)

	inventory := h.inventory()

	security := "security"
	want := []snapshot.Plugin{
		{ID: "alpha@example-market", Source: "installed", Scopes: []string{"user"}, Runs: []string{},
			MarketplaceSource: "github example/market"},
		{ID: "linked-plugin@skills-dir", Source: "skills-dir", Scopes: []string{"user"}, Runs: []string{"hooks"},
			MarketplaceSource: "skills-dir", Blocklisted: &security},
		{ID: "manifest-name@skills-dir", Source: "skills-dir", Scopes: []string{"user"}, Runs: []string{"hooks", "MCP servers"},
			MarketplaceSource: "skills-dir"},
		{ID: "zulu@example-market", Source: "installed", Scopes: []string{"user"}, Runs: []string{},
			MarketplaceSource: "github example/market"},
	}
	if !reflect.DeepEqual(inventory.Plugins, want) {
		t.Errorf("plugins =\n%+v\nwant\n%+v", inventory.Plugins, want)
	}
	if inventory.UnreadableNames != 2 {
		t.Errorf("unreadable_names = %d, want 2", inventory.UnreadableNames)
	}
}

func TestAnIDInstalledMoreThanOnceRunsWhatAnyInstallRuns(t *testing.T) {
	h := newPluginHome(t)
	writeInstalled(h, "multi@example-market", "partly@example-market")
	install := func(scope, folder string) string {
		return fmt.Sprintf(`{"scope": %q, "installPath": %q, "projectPath": "/example/project"}`, scope, h.path(folder))
	}
	h.file(".claude/plugins/installed_plugins.json", fmt.Sprintf(`{"version": 2, "plugins": {
  "multi@example-market": [%s, %s, %s],
  "partly@example-market": [%s, %s]
}}`, install("project", "projects/one/multi"), install("user", "cache/multi"), install("project", "projects/two/multi"),
		install("local", "projects/three/partly"), install("project", "projects/four/partly")))
	h.file("cache/multi/hooks/hooks.json", `{"hooks": `+hooksJSON+`}`)
	h.file("projects/one/multi/.mcp.json", `{"mcpServers": `+serversJSON+`}`)
	h.dir("projects/two/multi")
	h.file("projects/three/partly/hooks/hooks.json", `{"hooks": `+hooksJSON+`}`)
	h.file("projects/four/partly/.lsp.json", `{"go": `)
	h.file(".claude/skills/one/.claude-plugin/plugin.json", manifest("twin", `"lspServers": `+lspJSON))
	h.file(".claude/skills/two/.claude-plugin/plugin.json", manifest("twin", ""))
	h.file(".claude/skills/two/monitors/monitors.json", monitorJSON)

	plugins := byID(t, h.inventory())

	cases := []struct {
		id      string
		scopes  []string
		runs    []string
		unknown string
	}{
		{"multi@example-market", []string{"user", "project x2"}, []string{"hooks", "MCP servers"}, ""},
		{"partly@example-market", []string{"project", "local"}, []string{"hooks"}, ".lsp.json malformed"},
		{"twin@skills-dir", []string{"user x2"}, []string{"LSP servers", "monitors"}, ""},
	}
	for _, c := range cases {
		plugin := plugins[c.id]
		if !slices.Equal(plugin.Scopes, c.scopes) || !slices.Equal(plugin.Runs, c.runs) ||
			orNone(plugin.UnknownBecause) != c.unknown {
			t.Errorf("%s: scopes %q, runs %q, unknown because %q; want scopes %q, runs %q, unknown because %q", c.id,
				plugin.Scopes, plugin.Runs, orNone(plugin.UnknownBecause), c.scopes, c.runs, c.unknown)
		}
	}
}

func TestABadInstallRecordLeavesOnlyItsPluginUnknown(t *testing.T) {
	h := newPluginHome(t)
	ids := []string{"good@example-market", "no-path@example-market", "no-scope@example-market",
		"listed-command@example-market", "not-a-list@example-market", "not-an-object@example-market", "mixed@example-market",
		"commanded@example-market"}
	writeInstalled(h, ids...)
	folder := func(id string) string { return h.path(".claude/plugins/cache/" + id) }
	h.file(".claude/plugins/cache/good@example-market/hooks/hooks.json", hookedFile)
	h.file(".claude/plugins/cache/mixed@example-market/hooks/hooks.json", hookedFile)
	h.file(".claude/plugins/installed_plugins.json", fmt.Sprintf(`{"version": 2, "plugins": {
  "good@example-market": [{"scope": "user", "installPath": %q}],
  "no-path@example-market": [{"scope": "user"}],
  "no-scope@example-market": [{"installPath": %q}],
  "listed-command@example-market": [{"scope": "project", "installPath": %q, "sourceCommand": ["npx", "example"]}],
  "not-a-list@example-market": {"scope": "user", "installPath": %q},
  "not-an-object@example-market": ["user"],
  "mixed@example-market": [{"scope": "user", "installPath": %q}, {"scope": "user", "installPath": 7}],
  "commanded@example-market": [{"scope": "user", "sourceCommand": "npx example"}]
}}`, folder("good@example-market"), folder("no-scope@example-market"), folder("listed-command@example-market"),
		folder("not-a-list@example-market"), folder("mixed@example-market")))

	plugins := byID(t, h.inventory())

	cases := []struct {
		id      string
		scopes  []string
		runs    []string
		unknown string
	}{
		{"good@example-market", []string{"user"}, []string{"hooks"}, ""},
		{"no-path@example-market", []string{"user"}, []string{}, "install record malformed"},
		{"no-scope@example-market", []string{"unreadable scope"}, []string{}, "install record malformed"},
		{"listed-command@example-market", []string{"project"}, []string{}, "install record malformed"},
		{"not-a-list@example-market", []string{"unreadable scope"}, []string{}, "install record malformed"},
		{"not-an-object@example-market", []string{"unreadable scope"}, []string{}, "install record malformed"},
		{"mixed@example-market", []string{"user x2"}, []string{"hooks"}, "install record malformed"},
		{"commanded@example-market", []string{"user"}, []string{"command source"}, "install record malformed"},
	}
	if len(plugins) != len(cases) {
		t.Errorf("the inventory lists %d plugins, want %d", len(plugins), len(cases))
	}
	for _, c := range cases {
		plugin := plugins[c.id]
		if !slices.Equal(plugin.Scopes, c.scopes) || !slices.Equal(plugin.Runs, c.runs) ||
			orNone(plugin.UnknownBecause) != c.unknown {
			t.Errorf("%s: scopes %q, runs %q, unknown because %q; want scopes %q, runs %q, unknown because %q", c.id,
				plugin.Scopes, plugin.Runs, orNone(plugin.UnknownBecause), c.scopes, c.runs, c.unknown)
		}
	}
}

func TestAnInstalledIDThatIsAlsoASkillsDirPluginIsOneRowOfBoth(t *testing.T) {
	h := newPluginHome(t)
	h.file(".claude/plugins/installed_plugins.json", fmt.Sprintf(`{"version": 2, "plugins": {
  "twin@skills-dir": [{"scope": "project", "installPath": %q}]}}`, h.path("cache/twin")))
	h.file("cache/twin/.mcp.json", `{"mcpServers": `+serversJSON+`}`)
	h.file(".claude/skills/twin/.claude-plugin/plugin.json", manifest("twin", `"hooks": `+hooksJSON))
	h.file(".claude/plugins/blocklist.json", `{"plugins": [{"plugin": "twin@skills-dir", "reason": "security"}]}`)

	inventory := h.inventory()

	because, security := "no marketplace entry", "security"
	want := []snapshot.Plugin{{ID: "twin@skills-dir", Source: "installed", Scopes: []string{"user", "project"},
		Runs: []string{"hooks", "MCP servers"}, UnknownBecause: &because, MarketplaceSource: "missing", Blocklisted: &security}}
	if !reflect.DeepEqual(inventory.Plugins, want) {
		t.Errorf("plugins =\n%+v\nwant\n%+v", inventory.Plugins, want)
	}
}

func TestASkillsFolderEntryThatCannotBeSearchedIsARowByItsFolderName(t *testing.T) {
	h := newPluginHome(t)
	h.file(".claude/skills/locked-plugin/.claude-plugin/plugin.json", manifest("locked", `"hooks": `+hooksJSON))
	h.file(".claude/skills/locked-skill/SKILL.md", "---\nname: locked-skill\n---\n")
	h.file(".claude/skills/odd`name/.claude-plugin/plugin.json", manifest("odd", ""))
	h.file(".claude/skills/locked-manifest/.claude-plugin/plugin.json", manifest("locked-manifest", ""))
	h.file(".claude/skills/locked-dot-folder/.claude-plugin/plugin.json", manifest("locked-dot-folder", ""))
	h.file(".claude/skills/odd`manifest/.claude-plugin/plugin.json", manifest("odd-manifest", ""))
	for _, path := range []string{".claude/skills/locked-plugin", ".claude/skills/locked-skill", ".claude/skills/odd`name",
		".claude/skills/locked-manifest/.claude-plugin/plugin.json", ".claude/skills/locked-dot-folder/.claude-plugin",
		".claude/skills/odd`manifest/.claude-plugin/plugin.json"} {
		chmod(h, path, 0)
	}

	inventory := h.inventory()

	because, manifestUnreadable := "plugin folder unreadable", "plugin.json unreadable"
	want := []snapshot.Plugin{
		{ID: "locked-dot-folder@skills-dir", Source: "skills-dir", Scopes: []string{"user"}, Runs: []string{},
			UnknownBecause: &because, MarketplaceSource: "skills-dir"},
		{ID: "locked-manifest@skills-dir", Source: "skills-dir", Scopes: []string{"user"}, Runs: []string{},
			UnknownBecause: &manifestUnreadable, MarketplaceSource: "skills-dir"},
		{ID: "locked-plugin@skills-dir", Source: "skills-dir", Scopes: []string{"user"}, Runs: []string{},
			UnknownBecause: &because, MarketplaceSource: "skills-dir"},
		{ID: "locked-skill@skills-dir", Source: "skills-dir", Scopes: []string{"user"}, Runs: []string{},
			UnknownBecause: &because, MarketplaceSource: "skills-dir"},
	}
	if !reflect.DeepEqual(inventory.Plugins, want) {
		t.Errorf("plugins =\n%+v\nwant\n%+v", inventory.Plugins, want)
	}
	if inventory.UnreadableNames != 2 {
		t.Errorf("unreadable_names = %d, want 2: the two folders whose names fail the text check", inventory.UnreadableNames)
	}
}
