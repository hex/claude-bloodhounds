// ABOUTME: The claude_plugins key of snapshot.json: the Claude Code plugins the scan listed, in one of three states.
// ABOUTME: Absent (a snapshot the Python wrote) writes no key, unknown (the section could not be read) writes null.
package snapshot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

// Where a plugin comes from: an install record in installed_plugins.json, or a folder under ~/.claude/skills.
const (
	InstalledPlugin = "installed"
	SkillsDirPlugin = "skills-dir"
)

// What the scan made of blocklist.json.
const (
	BlocklistRead       = "read"
	BlocklistMissing    = "missing"
	BlocklistUnreadable = "unreadable"
)

// What the scan made of the ~/.claude/skills folder: listed, absent, or not listable, which leaves its plugins unknown.
const (
	SkillsDirRead       = "read"
	SkillsDirMissing    = "missing"
	SkillsDirUnreadable = "unreadable"
)

// Plugin is one plugin id with every install of it. Scopes name each scope once, with " x<n>" when it has n installs
// there; Runs are the kinds of code it runs, and UnknownBecause, when set, why more may run than Runs lists.
// MarketplaceSource is "<kind> <where>", "missing", "unreadable source" or "skills-dir"; Blocklisted is the blocklist's
// reason, when blocklist.json names the id.
type Plugin struct {
	ID                string   `json:"id"`
	Source            string   `json:"source"`
	Scopes            []string `json:"scopes"`
	Runs              []string `json:"runs"`
	UnknownBecause    *string  `json:"unknown_because"`
	Official          bool     `json:"official"`
	MarketplaceSource string   `json:"marketplace_source"`
	Blocklisted       *string  `json:"blocklisted"`
}

// PluginInventory is what the scan read of Claude Code's plugins: one Plugin per id, by id, the count of plugins synced
// from claude.ai, which it does not inspect, or nil when a folder there could not be listed, the state of the
// ~/.claude/skills folder, the count it left out because their names fail the text check, and the state of
// blocklist.json.
type PluginInventory struct {
	Plugins         []Plugin `json:"plugins"`
	Synced          *int     `json:"synced"`
	SkillsDir       string   `json:"skills_dir"`
	UnreadableNames int      `json:"unreadable_names"`
	Blocklist       string   `json:"blocklist"`
}

type pluginsState int

const (
	pluginsAbsent pluginsState = iota
	pluginsUnknown
	pluginsRead
)

// ClaudePlugins is the claude_plugins key. Its zero value is absent: a snapshot without the key, which the Python wrote.
type ClaudePlugins struct {
	state     pluginsState
	inventory PluginInventory
}

// UnknownPlugins is the key when the scan could not read the plugins at all.
func UnknownPlugins() ClaudePlugins {
	return ClaudePlugins{state: pluginsUnknown}
}

// ReadPlugins is the key holding what the scan read.
func ReadPlugins(inventory PluginInventory) ClaudePlugins {
	return ClaudePlugins{state: pluginsRead, inventory: inventory}
}

// Absent reports whether the snapshot has no claude_plugins key.
func (c ClaudePlugins) Absent() bool {
	return c.state == pluginsAbsent
}

// Inventory is what the scan read, and true; or false when the key is absent or unknown.
func (c ClaudePlugins) Inventory() (PluginInventory, bool) {
	return c.inventory, c.state == pluginsRead
}

// IsZero makes omitzero leave an absent key out of snapshot.json.
func (c ClaudePlugins) IsZero() bool {
	return c.Absent()
}

func (c ClaudePlugins) MarshalJSON() ([]byte, error) {
	switch c.state {
	case pluginsUnknown:
		return []byte("null"), nil
	case pluginsRead:
		inventory := c.inventory
		inventory.Plugins = slices.Clone(inventory.Plugins)
		if inventory.Plugins == nil {
			inventory.Plugins = []Plugin{}
		}
		for i := range inventory.Plugins {
			plugin := &inventory.Plugins[i]
			if plugin.Scopes == nil {
				plugin.Scopes = []string{}
			}
			if plugin.Runs == nil {
				plugin.Runs = []string{}
			}
		}
		return json.Marshal(inventory)
	}
	return nil, fmt.Errorf("an absent claude_plugins has no JSON value: the snapshot leaves the key out")
}

func (c *ClaudePlugins) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		*c = UnknownPlugins()
		return nil
	}
	var inventory PluginInventory
	if err := json.Unmarshal(data, &inventory); err != nil {
		return fmt.Errorf("claude_plugins is neither null nor the plugins a scan read: %w", err)
	}
	if !slices.Contains([]string{BlocklistRead, BlocklistMissing, BlocklistUnreadable}, inventory.Blocklist) {
		return fmt.Errorf("claude_plugins.blocklist is %q, not %q, %q or %q", inventory.Blocklist, BlocklistRead,
			BlocklistMissing, BlocklistUnreadable)
	}
	if !slices.Contains([]string{SkillsDirRead, SkillsDirMissing, SkillsDirUnreadable}, inventory.SkillsDir) {
		return fmt.Errorf("claude_plugins.skills_dir is %q, not %q, %q or %q", inventory.SkillsDir, SkillsDirRead,
			SkillsDirMissing, SkillsDirUnreadable)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return fmt.Errorf("claude_plugins is not an object: %w", err)
	}
	if _, present := keys["plugins"]; !present {
		return fmt.Errorf("claude_plugins has no plugins key: it is the list of plugins the scan read")
	}
	if _, present := keys["synced"]; !present {
		return fmt.Errorf("claude_plugins has no synced key: it is a count, or null when it could not be counted")
	}
	if _, present := keys["unreadable_names"]; !present {
		return fmt.Errorf("claude_plugins has no unreadable_names key: it is a count")
	}
	if inventory.Synced != nil && *inventory.Synced < 0 {
		return fmt.Errorf("claude_plugins.synced is %d, not a count", *inventory.Synced)
	}
	if inventory.UnreadableNames < 0 {
		return fmt.Errorf("claude_plugins.unreadable_names is %d, not a count", inventory.UnreadableNames)
	}
	for i, plugin := range inventory.Plugins {
		if plugin.Source != InstalledPlugin && plugin.Source != SkillsDirPlugin {
			return fmt.Errorf("claude_plugins.plugins[%d].source is %q, not %q or %q", i, plugin.Source, InstalledPlugin,
				SkillsDirPlugin)
		}
	}
	*c = ReadPlugins(inventory)
	return nil
}
