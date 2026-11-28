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

// Why a plugin's runs are unknown when its install record or its folder cannot be read.
const (
	installMalformed  = "install record malformed"
	folderMissing     = "plugin folder missing"
	folderUnreadable  = "plugin folder unreadable"
	folderNotAbsolute = "plugin folder not an absolute path"
	// A skills-dir plugin's .claude-plugin/plugin.json that cannot be read, in a .claude-plugin folder that can.
	manifestUnreadable = "plugin.json unreadable"
)

// install is one install record of installed_plugins.json; malformed when it is not of the shape Claude Code writes,
// keeping its scope when that is text.
type install struct {
	scope         string
	installPath   string
	sourceCommand string
	malformed     bool
}

// collectPlugins reads the plugins under the sources' plugins root and home folder. When the section cannot be read at
// all it records why and the plugins are unknown.
func collectPlugins(sources Sources, errs *errorList) snapshot.ClaudePlugins {
	inventory, err := readPlugins(sources.Home, sources.PluginsRoot)
	var failed *fileError
	switch {
	case errors.As(err, &failed) && failed.unsupported:
		errs.addUnsupportedFormat("plugins", err.Error())
	case err != nil:
		errs.add("plugins", err.Error())
	default:
		return snapshot.ReadPlugins(inventory)
	}
	return snapshot.UnknownPlugins()
}

func readPlugins(home, root string) (snapshot.PluginInventory, error) {
	inventory := snapshot.PluginInventory{Plugins: []snapshot.Plugin{}, Blocklist: snapshot.BlocklistMissing}
	// With no plugins root nothing is installed, but skills-dir and synced plugins live elsewhere and are still read.
	info, err := os.Stat(root)
	switch {
	case absent(err):
	case err != nil:
		return inventory, fmt.Errorf("cannot read %s: %s", shownRoot(root, home), osText(err))
	case !info.IsDir():
		return inventory, fmt.Errorf("%s is not a folder", shownRoot(root, home))
	}
	installs, failed := readInstalls(store.Join(root, "installed_plugins.json"), home)
	if failed != nil {
		return inventory, failed
	}
	markets, failed := readMarketplaces(store.Join(root, "known_marketplaces.json"), home)
	if failed != nil {
		return inventory, failed
	}
	// A plugin whose marketplace neither list names has no entry, unless known_marketplaces_claudeai.json cannot be
	// read: then its marketplace and what its entry adds are unknown. The rest of the section does without that file.
	unlisted, unlistedSource := noEntry, missingSource
	claudeai, failed := readMarketplaces(store.Join(root, "known_marketplaces_claudeai.json"), home)
	if failed != nil {
		unlisted, unlistedSource = "known_marketplaces_claudeai.json "+failed.problem, unreadableSource
	}
	for name, market := range claudeai {
		if _, known := markets[name]; !known {
			markets[name] = market
		}
	}
	var reasons map[string]string
	inventory.Blocklist, reasons = readBlocklist(store.Join(root, "blocklist.json"))
	skills, unreadable, skillsDir := readSkillsDir(home)
	inventory.SkillsDir = skillsDir
	inventory.UnreadableNames += unreadable
	for _, id := range slices.Sorted(maps.Keys(installs)) {
		if !pluginText(id) {
			inventory.UnreadableNames++
			continue
		}
		name, marketName := splitID(id)
		market := markets[marketName]
		// An id that names no marketplace has no entry in any list, whichever list cannot be read.
		reason, source := unlisted, unlistedSource
		if !strings.Contains(id, "@") {
			reason, source = noEntry, missingSource
		}
		var finds []found
		for _, record := range installs[id] {
			finds = append(finds, found{record.scope, assessInstall(record, name, market, reason)})
		}
		// An install record can name a skills-dir id: its one row is the install's, running what either runs.
		finds = append(finds, skills[id]...)
		delete(skills, id)
		plugin := row(id, snapshot.InstalledPlugin, finds)
		plugin.MarketplaceSource = source
		if market != nil {
			plugin.MarketplaceSource, plugin.Official = market.shown(home), market.official(marketName)
		}
		plugin.Blocklisted = blocklistReason(reasons, id)
		inventory.Plugins = append(inventory.Plugins, plugin)
	}
	inventory.Synced = countSynced(home)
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
// ~/.claude/plugins/synced, which stays there wherever the plugins root is. It is nil when a folder there cannot be
// listed, since the count would then be short.
func countSynced(home string) *int {
	// The trailing separator makes the walk follow synced itself when it is a symbolic link to a folder.
	folder := store.Join(home, ".claude/plugins/synced") + "/"
	count := 0
	err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if path == folder && absent(err) {
				return fs.SkipAll
			}
			return err
		}
		if !entry.IsDir() && entry.Name() == "plugin.json" && filepath.Base(filepath.Dir(path)) == ".claude-plugin" {
			count++
		}
		return nil
	})
	if err != nil {
		return nil
	}
	return &count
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
// by its manifest's name and @skills-dir, with what it runs, and the folder's state. A folder, .claude-plugin folder or
// plugin.json that cannot be read may be a plugin whose manifest name is out of reach, so it is one by its folder's
// name, with runs unknown. A plugin.json too large or malformed, a folder name that fails the text check, or a name
// that gives an id that fails it, counts as an unreadable name. A skills folder that cannot be listed lists no plugin
// and is unreadable.
func readSkillsDir(home string) (plugins map[string][]found, unreadable int, state string) {
	entries, err := os.ReadDir(store.Join(home, ".claude/skills"))
	if absent(err) {
		return nil, 0, snapshot.SkillsDirMissing
	}
	if err != nil {
		return nil, 0, snapshot.SkillsDirUnreadable
	}
	folder := store.Join(home, ".claude/skills")
	plugins = map[string][]found{}
	for _, entry := range entries {
		pluginFolder := store.Join(folder, entry.Name())
		byFolderName := func(reason string) {
			id := entry.Name() + "@" + snapshot.SkillsDirPlugin
			if !pluginText(id) {
				unreadable++
				return
			}
			var r runs
			r.fail(reason)
			plugins[id] = append(plugins[id], found{"user", r})
		}
		if _, err := os.Stat(store.Join(pluginFolder, ".claude-plugin")); err != nil && !absent(err) {
			byFolderName(folderUnreadable)
			continue
		}
		manifestPath := store.Join(pluginFolder, ".claude-plugin/plugin.json")
		read := readJSON(manifestPath, fileCap)
		if !read.found {
			continue
		}
		if read.problem == fileUnreadable {
			// plugin.json itself cannot be looked at when its .claude-plugin folder cannot be searched.
			if _, err := os.Lstat(manifestPath); err != nil {
				byFolderName(folderUnreadable)
			} else {
				byFolderName(manifestUnreadable)
			}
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
	return plugins, unreadable, snapshot.SkillsDirRead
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

// newerVersion matches a JSON integer above 2: the version of a format this scan does not read yet.
var newerVersion = regexp.MustCompile(`^([3-9]|[1-9][0-9]+)$`)

// unsupportedVersion is the error for an installed_plugins.json of an integer version above 2, a format this scan does
// not read yet.
func unsupportedVersion(path, home, why string) *fileError {
	failed := malformedFile(path, home, why)
	failed.unsupported = true
	return failed
}

// readInstalls reads installed_plugins.json: each id's install records, ids with none left out, and one malformed
// record for an id whose records are not a list. A missing file holds no installs; one that cannot be read or is not of
// the version 2 shape Claude Code writes is a whole-section error, marked unsupported for an integer version above 2.
func readInstalls(path, home string) (map[string][]install, *fileError) {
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
	case version.String() != "2":
		why := "its version is a number other than 2"
		if pluginText(version.String()) {
			why = "its version is " + version.String() + ", not 2"
		}
		if newerVersion.MatchString(version.String()) {
			return nil, unsupportedVersion(path, home, why)
		}
		return nil, malformedFile(path, home, why)
	}
	plugins, isObject := top["plugins"].(map[string]any)
	if !isObject {
		return nil, malformedFile(path, home, "its plugins is "+jsonKind(top["plugins"])+", not an object")
	}
	for _, id := range slices.Sorted(maps.Keys(plugins)) {
		records, isList := plugins[id].([]any)
		if !isList {
			installs[id] = []install{{malformed: true}}
			continue
		}
		for _, item := range records {
			installs[id] = append(installs[id], installOf(item))
		}
	}
	return installs, nil
}

// installOf is one install record: an object with a scope and an installPath that are text, and a sourceCommand that is
// text or null when it has one.
func installOf(item any) install {
	record, isObject := item.(map[string]any)
	scope, hasScope := record["scope"].(string)
	path, hasPath := record["installPath"].(string)
	command, isText := record["sourceCommand"].(string)
	commandShaped := isText || record["sourceCommand"] == nil
	return install{scope: scope, installPath: path, sourceCommand: command,
		malformed: !isObject || !hasScope || !hasPath || !commandShaped}
}

// assessInstall is what one install runs: its plugin.json, its marketplace entry and its component files, read from
// its install folder, or from its marketplace's folder when it loads in place there, and its source command. With no
// marketplace its runs are unknown because unlisted.
func assessInstall(record install, name string, market *marketplace, unlisted string) runs {
	var r runs
	if record.sourceCommand != "" {
		r.add(runsCommand)
	}
	if record.malformed {
		r.fail(installMalformed)
		return r
	}
	folder := record.installPath
	var entry map[string]any
	strict := true
	if market == nil {
		r.fail(unlisted)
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
	if problem := folderProblem(folder); problem != "" {
		r.fail(problem)
		return r
	}
	manifest, withManifest := readObject(store.Join(folder, ".claude-plugin/plugin.json"), ".claude-plugin/plugin.json", &r)
	if manifest != nil {
		manifestKinds(manifest, &r)
	}
	if entry != nil {
		entryKinds(entry, strict, withManifest, &r)
	}
	folderKinds(folder, &r)
	return r
}

// folderProblem is why a plugin's folder cannot be read, or "" when it is a folder. A missing folder would otherwise
// read as one that runs nothing, and a relative path would be read from wherever the scan runs.
func folderProblem(folder string) string {
	if !filepath.IsAbs(folder) {
		return folderNotAbsolute
	}
	info, err := os.Stat(folder)
	switch {
	case absent(err):
		return folderMissing
	case err != nil || !info.IsDir():
		return folderUnreadable
	}
	return ""
}
