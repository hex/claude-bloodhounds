// ABOUTME: The report's Claude Code plugins section: counts of the plugins the scan listed, and a table of each one that
// ABOUTME: is blocklisted, comes from a marketplace other than the official ones, or runs code or may.
package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/snapshot"
)

// codeSpans puts each value in a code span of its own.
func codeSpans(values []string) []string {
	var spans []string
	for _, value := range values {
		spans = append(spans, codeSpan(value))
	}
	return spans
}

// plural is n followed by the words for one or for many.
func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// mayRunCode reports whether a plugin runs code, or may because what it runs is unknown.
func mayRunCode(plugin snapshot.Plugin) bool {
	return len(plugin.Runs) > 0 || plugin.UnknownBecause != nil
}

// listed reports whether a plugin gets a row in the table.
func listed(plugin snapshot.Plugin) bool {
	return plugin.Blocklisted != nil || !plugin.Official || mayRunCode(plugin)
}

// rank orders the table: blocklisted plugins first, then those not official that run code or may, then the rest.
func rank(plugin snapshot.Plugin) int {
	switch {
	case plugin.Blocklisted != nil:
		return 0
	case !plugin.Official && mayRunCode(plugin):
		return 1
	}
	return 2
}

// pluginCounts counts the plugins by where they come from, and every plugin alike by what the table flags, so the counts
// agree with the rows.
func pluginCounts(inventory snapshot.PluginInventory) string {
	installed, skillsDir, runCode, unknown, notOfficial, blocklisted := 0, 0, 0, 0, 0, 0
	for _, plugin := range inventory.Plugins {
		if plugin.Source == snapshot.SkillsDirPlugin {
			skillsDir++
		} else {
			installed++
		}
		if len(plugin.Runs) > 0 {
			runCode++
		}
		if plugin.UnknownBecause != nil {
			unknown++
		}
		if !plugin.Official {
			notOfficial++
		}
		if plugin.Blocklisted != nil {
			blocklisted++
		}
	}
	var skills string
	switch inventory.SkillsDir {
	case snapshot.SkillsDirRead, snapshot.SkillsDirMissing:
		skills = fmt.Sprintf("%d in `~/.claude/skills`", skillsDir)
	case snapshot.SkillsDirUnreadable:
		skills = "unknown in `~/.claude/skills` (the folder cannot be listed)"
	default:
		panic(fmt.Sprintf("claude_plugins.skills_dir is %q, which reading the snapshot refuses", inventory.SkillsDir))
	}
	var blocklist string
	switch inventory.Blocklist {
	case snapshot.BlocklistRead:
		blocklist = fmt.Sprint(blocklisted)
	case snapshot.BlocklistMissing:
		blocklist = "none, there is no `blocklist.json`"
	case snapshot.BlocklistUnreadable:
		blocklist = "unknown, `blocklist.json` is unreadable"
	default:
		panic(fmt.Sprintf("claude_plugins.blocklist is %q, which reading the snapshot refuses", inventory.Blocklist))
	}
	return fmt.Sprintf("Plugins: %d installed, %s. Of these, run code: %d; unknown: %d; not official: %d; blocklisted: %s.",
		installed, skills, runCode, unknown, notOfficial, blocklist)
}

// tableCell is text fit for a cell of the plugins table: Cell, with each character the hidden-character check names
// written first as a \u escape, or \U above U+FFFF, so a carriage return, a newline or a direction change in a
// hand-edited snapshot.json can neither end the row nor hide what it holds.
func tableCell(text string) string {
	var escaped strings.Builder
	for _, r := range text {
		switch {
		case !feeds.HiddenCharacter(r):
			escaped.WriteRune(r)
		case r > 0xffff:
			fmt.Fprintf(&escaped, "\\U%08x", r)
		default:
			fmt.Fprintf(&escaped, "\\u%04x", r)
		}
	}
	return Cell(escaped.String())
}

// incomplete is the sentence that says the plugins listed may not be all of them, when a folder they live in cannot be
// listed, or "" when none.
func incomplete(inventory snapshot.PluginInventory) string {
	var folders []string
	if inventory.SkillsDir == snapshot.SkillsDirUnreadable {
		folders = append(folders, "`~/.claude/skills`")
	}
	if inventory.Synced == nil {
		folders = append(folders, "a folder in `~/.claude/plugins/synced`")
	}
	if len(folders) == 0 {
		return ""
	}
	return "The list may be incomplete: " + strings.Join(folders, " and ") + " cannot be listed."
}

func pluginRow(plugin snapshot.Plugin) string {
	runs := codeSpans(plugin.Runs)
	if plugin.UnknownBecause != nil {
		runs = append(runs, "unknown: "+codeSpan(*plugin.UnknownBecause))
	}
	var flags []string
	if plugin.Blocklisted != nil {
		flags = append(flags, "blocklisted: "+codeSpan(*plugin.Blocklisted))
	}
	if !plugin.Official {
		flags = append(flags, "not official")
	}
	cells := []string{codeSpan(plugin.ID), codeSpan(plugin.Source), strings.Join(codeSpans(plugin.Scopes), ", "),
		orNone(runs), codeSpan(plugin.MarketplaceSource), orNone(flags)}
	for i, cell := range cells {
		cells[i] = tableCell(cell)
	}
	return "| " + strings.Join(cells, " | ") + " |"
}

// pluginsSection is the Claude Code plugins section, or nothing for a snapshot the Python wrote, which has no plugins.
func pluginsSection(plugins snapshot.ClaudePlugins) []string {
	if plugins.Absent() {
		return nil
	}
	lines := []string{"## Claude Code plugins", ""}
	inventory, read := plugins.Inventory()
	if !read {
		return append(lines, "Unknown: the scan could not read Claude Code's plugin files. Coverage names the error.", "")
	}
	lines = append(lines, pluginCounts(inventory), "")
	switch {
	case inventory.Synced == nil:
		lines = append(lines, "Plugins synced from claude.ai: not counted, a folder in `~/.claude/plugins/synced` "+
			"cannot be listed.", "")
	case *inventory.Synced > 0:
		lines = append(lines, plural(*inventory.Synced,
			"plugin synced from claude.ai, not inspected (its layout is not documented).",
			"plugins synced from claude.ai, not inspected (their layout is not documented)."), "")
	}
	if inventory.UnreadableNames > 0 {
		lines = append(lines, "Not listed: "+plural(inventory.UnreadableNames, "plugin with an unreadable name",
			"plugins with unreadable names")+".", "")
	}
	lines = append(lines,
		"`bin/` executables, skill shell lines and workflows run only when invoked and are not counted.", "",
		"Plugins listed here may be disabled: the scan does not read settings.", "")
	var rows []snapshot.Plugin
	for _, plugin := range inventory.Plugins {
		if listed(plugin) {
			rows = append(rows, plugin)
		}
	}
	if len(rows) == 0 {
		closing := "No plugin is blocklisted, comes from a marketplace other than the official ones, or runs code or may."
		if why := incomplete(inventory); why != "" {
			closing += " " + why
		}
		return append(lines, closing, "")
	}
	slices.SortStableFunc(rows, func(a, b snapshot.Plugin) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), strings.Compare(a.ID, b.ID))
	})
	lines = append(lines, "The plugins that are blocklisted, come from a marketplace other than the official ones, or "+
		"run code or may:", "", "| Plugin | Source | Scopes | Runs | Marketplace source | Flags |",
		"| --- | --- | --- | --- | --- | --- |")
	for _, plugin := range rows {
		lines = append(lines, pluginRow(plugin))
	}
	lines = append(lines, "")
	if why := incomplete(inventory); why != "" {
		lines = append(lines, why, "")
	}
	return lines
}
