// ABOUTME: Tests the three states of snapshot.json's claude_plugins key through the Snapshot it sits in: a snapshot the
// ABOUTME: Python wrote has no key and writes none, null reads as unknown and writes null, and what was read writes back.
package snapshot

import (
	"encoding/json"
	"reflect"
	"testing"
)

// pythonSnapshot is a schema 3 snapshot.json of the shape the Python scan wrote: every key it wrote, and no claude_plugins.
const pythonSnapshot = `{
  "schema": 3,
  "taken_at": "2026-11-20T09:00:00Z",
  "os": {"product_version": "27.0", "build": "26A100", "arch": "arm64"},
  "pending_updates": [],
  "posture": {"filevault": "on", "sip": "on", "gatekeeper": "on", "firewall": "on", "stealth": "on"},
  "management": {"mdm_enrolled": false, "system_extensions": []},
  "sharing": {"remote_login": "off", "screen_sharing": "off", "file_sharing": "off", "remote_management": "off"},
  "listeners": [{"port": 8080, "address": "127.0.0.1", "scope": "loopback", "process": "exampled", "apple": false}],
  "apps": [{"bundle_id": "com.example.editor", "name": "Example Editor", "version": "3.1.0", "path": "/Applications/Example Editor.app"}],
  "brew": {"present": true, "installed": [{"name": "examplelib", "version": "1.0.0", "cask": false}], "outdated": [],
    "vulns": {"complete": true, "checked": 3, "findings": [], "skipped": [], "unscanned": {}, "outdated_without_sbom": []}},
  "errors": []
}`

// written is the claude_plugins value snap writes to snapshot.json, and whether it writes the key at all.
func written(t *testing.T, snap Snapshot) (string, bool) {
	t.Helper()
	text, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("cannot write the snapshot: %v", err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(text, &keys); err != nil {
		t.Fatalf("the snapshot written is not a JSON object: %v", err)
	}
	value, present := keys["claude_plugins"]
	return string(value), present
}

func TestASnapshotThePythonWroteHasNoPluginsAndWritesNone(t *testing.T) {
	var snap Snapshot
	if err := json.Unmarshal([]byte(pythonSnapshot), &snap); err != nil {
		t.Fatalf("cannot read the Python's snapshot: %v", err)
	}
	if !snap.ClaudePlugins.Absent() {
		t.Errorf("a snapshot with no claude_plugins reads as %+v, want absent", snap.ClaudePlugins)
	}
	if value, present := written(t, snap); present {
		t.Errorf("a snapshot whose claude_plugins is absent writes claude_plugins: %s", value)
	}
	if value, present := written(t, Snapshot{}); present {
		t.Errorf("an empty Snapshot writes claude_plugins: %s", value)
	}
}

func TestNullPluginsReadAsUnknownAndWriteNull(t *testing.T) {
	var snap Snapshot
	if err := json.Unmarshal([]byte(`{"schema": 3, "claude_plugins": null}`), &snap); err != nil {
		t.Fatalf("cannot read a snapshot whose claude_plugins is null: %v", err)
	}
	if _, read := snap.ClaudePlugins.Inventory(); snap.ClaudePlugins.Absent() || read {
		t.Errorf("claude_plugins null reads as %+v, want unknown", snap.ClaudePlugins)
	}
	if value, present := written(t, snap); !present || value != "null" {
		t.Errorf("unknown plugins write claude_plugins %q (present %v), want null", value, present)
	}
	if value, _ := written(t, Snapshot{ClaudePlugins: UnknownPlugins()}); value != "null" {
		t.Errorf("UnknownPlugins writes claude_plugins %q, want null", value)
	}
}

func TestPluginsReadWriteBackWhatWasRead(t *testing.T) {
	because, reason, three := ".mcp.json malformed", "security", 3
	inventory := PluginInventory{
		Plugins: []Plugin{
			{ID: "alpha@example-market", Source: InstalledPlugin, Scopes: []string{"user", "project x2"},
				Runs: []string{"hooks", "MCP servers"}, UnknownBecause: &because, Official: false,
				MarketplaceSource: "git example.com/team/market.git", Blocklisted: &reason},
			{ID: "beta@skills-dir", Source: SkillsDirPlugin, Scopes: []string{"user"}, Runs: []string{},
				MarketplaceSource: "skills-dir"},
		},
		Synced: &three, SkillsDir: SkillsDirRead, UnreadableNames: 1, Blocklist: BlocklistRead,
	}
	value, present := written(t, Snapshot{ClaudePlugins: ReadPlugins(inventory)})
	want := `{"plugins":[{"id":"alpha@example-market","source":"installed","scopes":["user","project x2"],` +
		`"runs":["hooks","MCP servers"],"unknown_because":".mcp.json malformed","official":false,` +
		`"marketplace_source":"git example.com/team/market.git","blocklisted":"security"},` +
		`{"id":"beta@skills-dir","source":"skills-dir","scopes":["user"],"runs":[],"unknown_because":null,` +
		`"official":false,"marketplace_source":"skills-dir","blocklisted":null}],` +
		`"synced":3,"skills_dir":"read","unreadable_names":1,"blocklist":"read"}`
	if !present || value != want {
		t.Fatalf("read plugins write claude_plugins\n%s\nwant\n%s", value, want)
	}
	var back Snapshot
	if err := json.Unmarshal([]byte(`{"claude_plugins": `+want+`}`), &back); err != nil {
		t.Fatalf("cannot read back the plugins written: %v", err)
	}
	got, read := back.ClaudePlugins.Inventory()
	if !read || !reflect.DeepEqual(got, inventory) {
		t.Errorf("claude_plugins reads back as %+v (read %v), want %+v", got, read, inventory)
	}
}

func TestListsLeftNilWriteAsEmptyListsAndAnUncountedSyncedAsNull(t *testing.T) {
	cases := []struct {
		inventory PluginInventory
		want      string
	}{
		{PluginInventory{Synced: new(int), SkillsDir: SkillsDirMissing, Blocklist: BlocklistMissing},
			`{"plugins":[],"synced":0,"skills_dir":"missing","unreadable_names":0,"blocklist":"missing"}`},
		{PluginInventory{Plugins: []Plugin{{ID: "a@b", Source: InstalledPlugin, MarketplaceSource: "missing"}},
			SkillsDir: SkillsDirUnreadable, Blocklist: BlocklistMissing},
			`{"plugins":[{"id":"a@b","source":"installed","scopes":[],"runs":[],"unknown_because":null,"official":false,` +
				`"marketplace_source":"missing","blocklisted":null}],"synced":null,"skills_dir":"unreadable",` +
				`"unreadable_names":0,"blocklist":"missing"}`},
	}
	for _, c := range cases {
		if value, _ := written(t, Snapshot{ClaudePlugins: ReadPlugins(c.inventory)}); value != c.want {
			t.Errorf("%+v writes claude_plugins\n%s\nwant\n%s", c.inventory, value, c.want)
		}
	}
}

func TestPluginsOfAnotherShapeAreRefused(t *testing.T) {
	cases := []struct{ text, want string }{
		{`[]`, "claude_plugins is neither null nor the plugins a scan read: " +
			"json: cannot unmarshal array into Go value of type snapshot.PluginInventory"},
		{`"none"`, "claude_plugins is neither null nor the plugins a scan read: " +
			"json: cannot unmarshal string into Go value of type snapshot.PluginInventory"},
		{`{"plugins": [], "synced": 0, "skills_dir": "read", "unreadable_names": 0, "blocklist": "fetched"}`,
			`claude_plugins.blocklist is "fetched", not "read", "missing" or "unreadable"`},
		{`{"plugins": [{"id": "a@b", "source": "synced", "scopes": [], "runs": [], "unknown_because": null,
			"official": false, "marketplace_source": "missing", "blocklisted": null}], "synced": 0, "skills_dir": "read",
			"unreadable_names": 0, "blocklist": "read"}`, `claude_plugins.plugins[0].source is "synced", not "installed" or "skills-dir"`},
		{`{"plugins": [], "synced": 0, "skills_dir": "listed", "unreadable_names": 0, "blocklist": "read"}`,
			`claude_plugins.skills_dir is "listed", not "read", "missing" or "unreadable"`},
		{`{"plugins": [], "synced": 0, "unreadable_names": 0, "blocklist": "read"}`,
			`claude_plugins.skills_dir is "", not "read", "missing" or "unreadable"`},
		{`{"plugins": [], "skills_dir": "read", "unreadable_names": 0, "blocklist": "read"}`,
			"claude_plugins has no synced key: it is a count, or null when it could not be counted"},
		{`{"synced": 0, "skills_dir": "read", "unreadable_names": 0, "blocklist": "read"}`,
			"claude_plugins has no plugins key: it is the list of plugins the scan read"},
		{`{"plugins": [], "synced": 0, "skills_dir": "read", "blocklist": "read"}`,
			"claude_plugins has no unreadable_names key: it is a count"},
		{`{"plugins": [], "synced": -1, "skills_dir": "read", "unreadable_names": 0, "blocklist": "read"}`,
			"claude_plugins.synced is -1, not a count"},
		{`{"plugins": [], "synced": null, "skills_dir": "read", "unreadable_names": -2, "blocklist": "read"}`,
			"claude_plugins.unreadable_names is -2, not a count"},
	}
	for _, c := range cases {
		var snap Snapshot
		err := json.Unmarshal([]byte(`{"claude_plugins": `+c.text+`}`), &snap)
		if err == nil || err.Error() != c.want {
			t.Errorf("claude_plugins %s reads with error %v, want %q", c.text, err, c.want)
		}
	}
}
