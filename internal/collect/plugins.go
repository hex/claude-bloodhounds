// ABOUTME: Lists Claude Code's plugins for the snapshot: each installed and each ~/.claude/skills plugin by id, what code
// ABOUTME: it runs, where its marketplace came from and whether blocklist.json names it. Only a whole-section failure is an error.
package collect

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/store"
)

// noEntry is why a plugin's runs are unknown when its marketplace has no entry for it, since an entry can add hooks.
const noEntry = "no marketplace entry"

// textPattern is what an id, a marketplace name, a scope, a source or a blocklist reason must be to reach the snapshot.
var textPattern = regexp.MustCompile(`^[A-Za-z0-9._@/:~ -]{1,128}$`)

// pluginText reports whether text passes the plugin section's text check. Its characters hold no backtick, so a value
// that passes sits safely in a code span.
func pluginText(text string) bool {
	return textPattern.MatchString(text)
}

// unreadableScope shows in place of a scope that fails the text check.
const unreadableScope = "unreadable scope"

// unreadableReason shows in place of a blocklist reason that fails the text check.
const unreadableReason = "unreadable reason"

// readBlocklist reads blocklist.json: its state, and each id it names with the reason shown for it. Its text is never
// kept. A file that cannot be read or is not of the shape Claude Code writes is unreadable and names no plugin.
func readBlocklist(path string) (state string, reasons map[string]string) {
	read := readJSON(path, fileCap)
	if !read.found {
		return snapshot.BlocklistMissing, nil
	}
	top, isObject := read.value.(map[string]any)
	entries, isList := top["plugins"].([]any)
	if read.problem != "" || !isObject || !isList {
		return snapshot.BlocklistUnreadable, nil
	}
	reasons = map[string]string{}
	for _, item := range entries {
		entry, isObject := item.(map[string]any)
		id, isText := entry["plugin"].(string)
		if !isObject || !isText {
			return snapshot.BlocklistUnreadable, nil
		}
		if _, seen := reasons[id]; seen {
			continue
		}
		reason, isText := entry["reason"].(string)
		if !isText || !pluginText(reason) {
			reason = unreadableReason
		}
		reasons[id] = reason
	}
	return snapshot.BlocklistRead, reasons
}

// install is one install record of installed_plugins.json.
type install struct {
	scope         string
	installPath   string
	sourceCommand string
}

// collectPlugins reads the plugins under the sources' plugins root and home folder. When the section cannot be read at
// all it records why and the plugins are unknown.
func collectPlugins(sources Sources, errs *errorList) snapshot.ClaudePlugins {
	inventory, err := readPlugins(sources.Home, sources.PluginsRoot)
	if err != nil {
		errs.add("plugins", err.Error())
		return snapshot.UnknownPlugins()
	}
	return snapshot.ReadPlugins(inventory)
}

func readPlugins(home, root string) (snapshot.PluginInventory, error) {
	inventory := snapshot.PluginInventory{Plugins: []snapshot.Plugin{}, Blocklist: snapshot.BlocklistMissing}
	// With no plugins root nothing is installed, but skills-dir and synced plugins live elsewhere and are still read.
	info, err := os.Stat(root)
	switch {
	case absent(err):
	case err != nil:
		return inventory, fmt.Errorf("cannot read the plugins folder %s: %s", store.HomeRelative(root, home), osText(err))
	case !info.IsDir():
		return inventory, fmt.Errorf("the plugins folder %s is not a folder", store.HomeRelative(root, home))
	}
	installs, err := readInstalls(store.Join(root, "installed_plugins.json"), home)
	if err != nil {
		return inventory, err
	}
	markets := map[string]*marketplace{}
	for _, name := range []string{"known_marketplaces.json", "known_marketplaces_claudeai.json"} {
		if err := readMarketplaces(store.Join(root, name), home, markets); err != nil {
			return inventory, err
		}
	}
	var reasons map[string]string
	inventory.Blocklist, reasons = readBlocklist(store.Join(root, "blocklist.json"))
	for _, id := range slices.Sorted(maps.Keys(installs)) {
		if !pluginText(id) {
			inventory.UnreadableNames++
			continue
		}
		name, marketName := splitID(id)
		market := markets[marketName]
		var finds []found
		for _, record := range installs[id] {
			finds = append(finds, found{record.scope, assessInstall(record, name, market)})
		}
		plugin := row(id, snapshot.InstalledPlugin, finds)
		plugin.MarketplaceSource = missingSource
		if market != nil {
			plugin.MarketplaceSource, plugin.Official = market.shown(home), market.official(marketName)
		}
		plugin.Blocklisted = blocklistReason(reasons, id)
		inventory.Plugins = append(inventory.Plugins, plugin)
	}
	if inventory.Synced, err = countSynced(home); err != nil {
		return inventory, err
	}
	skills, unreadable, err := readSkillsDir(home)
	if err != nil {
		return inventory, err
	}
	inventory.UnreadableNames += unreadable
	for _, id := range slices.Sorted(maps.Keys(skills)) {
		plugin := row(id, snapshot.SkillsDirPlugin, skills[id])
		plugin.MarketplaceSource = snapshot.SkillsDirPlugin
		plugin.Blocklisted = blocklistReason(reasons, id)
		inventory.Plugins = append(inventory.Plugins, plugin)
	}
	slices.SortStableFunc(inventory.Plugins, func(a, b snapshot.Plugin) int { return strings.Compare(a.ID, b.ID) })
	return inventory, nil
}

// countSynced counts the plugins synced from claude.ai: the .claude-plugin/plugin.json files at any depth below
// ~/.claude/plugins/synced, which stays there wherever the plugins root is. A folder there that cannot be listed is a
// whole-section error.
func countSynced(home string) (int, error) {
	folder := store.Join(home, ".claude/plugins/synced")
	count := 0
	err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if path == folder && absent(err) {
				return fs.SkipAll
			}
			return fmt.Errorf("cannot list %s: %s", store.HomeRelative(path, home), osText(err))
		}
		if !entry.IsDir() && entry.Name() == "plugin.json" && filepath.Base(filepath.Dir(path)) == ".claude-plugin" {
			count++
		}
		return nil
	})
	return count, err
}

// found is one install, or one skills-dir folder, of a plugin: its scope and what it runs.
type found struct {
	scope string
	runs  runs
}

// row is one plugin id from everything found of it: the kinds any of them runs, unknown when any one's is, and each
// scope once with how many were found there.
func row(id, source string, finds []found) snapshot.Plugin {
	var all runs
	counts := map[string]int{}
	for _, find := range finds {
		all.union(find.runs)
		counts[shownScope(find.scope)]++
	}
	return snapshot.Plugin{ID: id, Source: source, Scopes: scopesOf(counts), Runs: all.list(), UnknownBecause: reasonOf(all)}
}

// scopeOrder is the order a plugin's scopes are listed in; any other scope follows them, by name.
var scopeOrder = []string{"user", "project", "local"}

// scopesOf lists each scope as its name, with " x<n>" when n were found there.
func scopesOf(counts map[string]int) []string {
	rank := func(scope string) int {
		if at := slices.Index(scopeOrder, scope); at >= 0 {
			return at
		}
		return len(scopeOrder)
	}
	names := slices.SortedFunc(maps.Keys(counts), func(a, b string) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), strings.Compare(a, b))
	})
	scopes := []string{}
	for _, name := range names {
		if counts[name] == 1 {
			scopes = append(scopes, name)
		} else {
			scopes = append(scopes, fmt.Sprintf("%s x%d", name, counts[name]))
		}
	}
	return scopes
}

// readSkillsDir reads the plugins in ~/.claude/skills: each folder, or symlink to one, holding .claude-plugin/plugin.json,
// by its manifest's name and @skills-dir, with what it runs. A plugin.json that cannot be read, or whose name gives an id
// that fails the text check, counts as an unreadable name. A skills folder that cannot be listed is a whole-section
// error.
func readSkillsDir(home string) (plugins map[string][]found, unreadable int, err error) {
	folder := store.Join(home, ".claude/skills")
	entries, err := os.ReadDir(folder)
	if absent(err) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("cannot list %s: %s", store.HomeRelative(folder, home), osText(err))
	}
	plugins = map[string][]found{}
	for _, entry := range entries {
		pluginFolder := store.Join(folder, entry.Name())
		read := readJSON(store.Join(pluginFolder, ".claude-plugin/plugin.json"), fileCap)
		if !read.found {
			continue
		}
		manifest, isObject := read.value.(map[string]any)
		name, isText := manifest["name"].(string)
		id := name + "@" + snapshot.SkillsDirPlugin
		if read.problem != "" || !isObject || !isText || !pluginText(id) {
			unreadable++
			continue
		}
		var r runs
		manifestKinds(manifest, &r)
		folderKinds(pluginFolder, &r)
		plugins[id] = append(plugins[id], found{"user", r})
	}
	return plugins, unreadable, nil
}

// blocklistReason is the reason the blocklist gives for id, or nil when it does not name it.
func blocklistReason(reasons map[string]string, id string) *string {
	reason, named := reasons[id]
	if !named {
		return nil
	}
	return &reason
}

func shownScope(scope string) string {
	if !pluginText(scope) {
		return unreadableScope
	}
	return scope
}

func reasonOf(r runs) *string {
	if r.unknown == "" {
		return nil
	}
	reason := r.unknown
	return &reason
}

// splitID splits an installed plugin's id, <name>@<marketplace>, at its last @. An id with no @ names no marketplace.
func splitID(id string) (name, market string) {
	at := strings.LastIndex(id, "@")
	if at < 0 {
		return id, ""
	}
	return id[:at], id[at+1:]
}

// readInstalls reads installed_plugins.json: each id's install records, ids with none left out. A missing file holds no
// installs; one that cannot be read or is not of the version 2 shape Claude Code writes is a whole-section error.
func readInstalls(path, home string) (map[string][]install, error) {
	installs := map[string][]install{}
	read := readJSON(path, fileCap)
	if !read.found {
		return installs, nil
	}
	if read.problem != "" {
		return nil, fileFailure(path, home, read)
	}
	top, isObject := read.value.(map[string]any)
	if !isObject {
		return nil, malformedFile(path, home, "it holds "+jsonKind(read.value)+", not an object")
	}
	switch version, isNumber := top["version"].(json.Number); {
	case !isNumber:
		return nil, malformedFile(path, home, "its version is a "+jsonKind(top["version"])+", not the number 2")
	case version.String() != "2" && pluginText(version.String()):
		return nil, malformedFile(path, home, "its version is "+version.String()+", not 2")
	case version.String() != "2":
		return nil, malformedFile(path, home, "its version is a number other than 2")
	}
	plugins, isObject := top["plugins"].(map[string]any)
	if !isObject {
		return nil, malformedFile(path, home, "its plugins is "+jsonKind(top["plugins"])+", not an object")
	}
	for _, id := range slices.Sorted(maps.Keys(plugins)) {
		records, isList := plugins[id].([]any)
		if !isList {
			return nil, malformedFile(path, home, fmt.Sprintf("the plugin %s is %s, not an array", shownName(id),
				jsonKind(plugins[id])))
		}
		for i, item := range records {
			record, err := installOf(item)
			if err != nil {
				return nil, malformedFile(path, home, fmt.Sprintf("install %d of the plugin %s %v", i, shownName(id), err))
			}
			installs[id] = append(installs[id], record)
		}
	}
	return installs, nil
}

func installOf(item any) (install, error) {
	record, isObject := item.(map[string]any)
	if !isObject {
		return install{}, fmt.Errorf("is %s, not an object", jsonKind(item))
	}
	scope, isText := record["scope"].(string)
	if !isText {
		return install{}, errors.New("has no scope")
	}
	path, isText := record["installPath"].(string)
	if !isText {
		return install{}, errors.New("has no installPath")
	}
	command, isText := record["sourceCommand"].(string)
	if value := record["sourceCommand"]; value != nil && !isText {
		return install{}, fmt.Errorf("has a sourceCommand that is %s, not text", jsonKind(value))
	}
	return install{scope: scope, installPath: path, sourceCommand: command}, nil
}

// assessInstall is what one install runs: its plugin.json, its marketplace entry and its component files, read from
// its install folder, or from its marketplace's folder when it loads in place there, and its source command.
func assessInstall(record install, name string, market *marketplace) runs {
	var r runs
	folder := record.installPath
	var entry map[string]any
	strict := true
	if market == nil {
		r.fail(noEntry)
	} else {
		listing := market.catalog()
		var ok bool
		switch {
		case listing.problem != "":
			r.fail(listing.problem)
		case listing.entries[name] == nil:
			r.fail(noEntry)
		default:
			if strict, ok = strictOf(listing.entries[name]); !ok {
				r.fail("marketplace.json " + fileMalformed)
				break
			}
			entry = listing.entries[name]
			if live, inPlace := market.inPlace(entry, listing); inPlace {
				folder = live
			}
		}
	}
	manifest, withManifest := readObject(store.Join(folder, ".claude-plugin/plugin.json"), ".claude-plugin/plugin.json", &r)
	if manifest != nil {
		manifestKinds(manifest, &r)
	}
	if entry != nil {
		entryKinds(entry, strict, withManifest, &r)
	}
	folderKinds(folder, &r)
	if record.sourceCommand != "" {
		r.add(runsCommand)
	}
	return r
}
