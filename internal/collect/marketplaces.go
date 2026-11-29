// ABOUTME: Claude Code's marketplaces: where each came from, as the report shows it, whether it is an official Anthropic
// ABOUTME: marketplace, and the entries of its marketplace.json, which can add code a plugin runs and say where it loads.
package collect

import (
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"claude-bloodhounds/internal/store"
)

// marketplace is one entry of known_marketplaces.json or known_marketplaces_claudeai.json: its source's kind (github,
// git, url, directory, file, or one Claude Code adds later), the source's repo, url or path, and its installLocation.
type marketplace struct {
	kind     string
	where    string
	location string
	listing  *catalog
}

// catalog is what a marketplace.json holds: its entries by plugin name, the first of each name, and its pluginRoot; or
// the reason it could not be read, as "marketplace.json <problem>".
type catalog struct {
	entries    map[string]map[string]any
	pluginRoot string
	problem    string
}

// reservedNames are the marketplace names marketplace-reference reserves for Anthropic ("Reserved names"), accepted
// only from a github or git source under github.com/anthropics/.
var reservedNames = map[string]bool{
	"claude-code-marketplace": true, "claude-code-plugins": true, "claude-plugins-official": true,
	"anthropic-marketplace": true, "anthropic-plugins": true, "agent-skills": true, "anthropic-agent-skills": true,
	"life-sciences": true, "knowledge-work-plugins": true, "claude-for-legal": true, "claude-for-financial-services": true,
	"financial-services-plugins": true, "first-party-plugins": true, "claude-tag-plugins": true,
}

// How a plugin's marketplace source shows when its marketplace is in neither list, or when its source fails the text
// check or its marketplace is in neither list and known_marketplaces_claudeai.json cannot be read.
const (
	missingSource    = "missing"
	unreadableSource = "unreadable source"
)

// scpAddress is a git address of the form user@host:path, which has no scheme.
var scpAddress = regexp.MustCompile(`^[^@/:]+@([^@/:]+):(.+)$`)

// githubRepo is a github source's repo as Claude Code takes it: owner/repo.
var githubRepo = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)

// sourceField is the field of a source object that says where each kind of marketplace comes from.
var sourceField = map[string]string{"github": "repo", "git": "url", "url": "url", "directory": "path", "file": "path"}

// rootFailsCheck stands in an error for the plugins folder's path when it fails the text check, since that path comes
// from the environment.
const rootFailsCheck = "the plugins folder (its path fails the text check)"

// shownRoot is the plugins folder as an error names it.
func shownRoot(root, home string) string {
	if shown := store.HomeRelative(root, home); pluginText(shown) {
		return "the plugins folder " + shown
	}
	return rootFailsCheck
}

// shownFile is a file of the plugins folder as an error names it: its path, or its name, which is one the collector
// chose, in the plugins folder when the path fails the text check.
func shownFile(path, home string) string {
	if shown := store.HomeRelative(path, home); pluginText(shown) {
		return shown
	}
	return filepath.Base(path) + " in " + rootFailsCheck
}

// fileError is a file the plugin section could not read: what kept it from being read (fileUnreadable, fileTooLarge or
// fileMalformed), the message naming the file, and whether its format is a version this scan does not read yet.
type fileError struct {
	problem     string
	message     string
	unsupported bool
}

func (e *fileError) Error() string {
	return e.message
}

// fileFailure is the error for a file the plugin section cannot read.
func fileFailure(path, home string, read jsonRead) *fileError {
	shown := shownFile(path, home)
	switch read.problem {
	case fileUnreadable:
		return &fileError{problem: read.problem, message: fmt.Sprintf("cannot read %s: %s", shown, read.detail)}
	case fileTooLarge:
		return &fileError{problem: read.problem, message: fmt.Sprintf("%s is too large: %s", shown, read.detail)}
	}
	return &fileError{problem: fileMalformed, message: fmt.Sprintf("%s is malformed: %s", shown, read.detail)}
}

// malformedFile is the error for a file whose JSON is not of the shape Claude Code writes.
func malformedFile(path, home, why string) *fileError {
	return fileFailure(path, home, jsonRead{problem: fileMalformed, detail: why})
}

// shownName is a name from a file as an error may quote it: in quotes when it passes the text check, else described.
func shownName(name string) string {
	if pluginText(name) {
		return `"` + name + `"`
	}
	return "whose name fails the text check"
}

// readMarketplaces reads the marketplaces the file at path lists, by name. A missing file lists none; one that cannot be
// read or is not of the shape Claude Code writes lists none and gives the error.
func readMarketplaces(path, home string) (map[string]*marketplace, *fileError) {
	markets := map[string]*marketplace{}
	read := readJSON(path, fileCap)
	if !read.found {
		return markets, nil
	}
	if read.problem != "" {
		return nil, fileFailure(path, home, read)
	}
	listed, isObject := read.value.(map[string]any)
	if !isObject {
		return nil, malformedFile(path, home, "it holds "+jsonKind(read.value)+", not an object")
	}
	for _, name := range slices.Sorted(maps.Keys(listed)) {
		entry, isObject := listed[name].(map[string]any)
		if !isObject {
			return nil, malformedFile(path, home, fmt.Sprintf("the marketplace %s is %s, not an object", shownName(name),
				jsonKind(listed[name])))
		}
		source, isObject := entry["source"].(map[string]any)
		kind, isText := source["source"].(string)
		if !isObject || !isText {
			return nil, malformedFile(path, home, fmt.Sprintf("the marketplace %s has no source object with a source kind",
				shownName(name)))
		}
		location, isText := entry["installLocation"].(string)
		if !isText {
			return nil, malformedFile(path, home, fmt.Sprintf("the marketplace %s has no installLocation", shownName(name)))
		}
		market := &marketplace{kind: kind, location: location}
		if field, knownKind := sourceField[kind]; knownKind {
			if market.where, isText = source[field].(string); !isText {
				return nil, malformedFile(path, home, fmt.Sprintf("the %s marketplace %s has no source.%s", kind, shownName(name),
					field))
			}
		}
		markets[name] = market
	}
	return markets, nil
}

// addressWhere is a git or url source's host and path, leaving out any user, password, query and fragment, so no
// credential reaches the snapshot; for a user@host:path git address, host:path. ok is false for an address of neither form.
func addressWhere(address string) (where string, ok bool) {
	if match := scpAddress.FindStringSubmatch(address); match != nil {
		return match[1] + ":" + match[2], true
	}
	parsed, err := url.Parse(address)
	if err != nil || parsed.Host == "" {
		return "", false
	}
	return parsed.Host + parsed.Path, true
}

// shown is the marketplace's source as the snapshot shows it: "<kind> <where>", where being a GitHub repo, a URL's host
// and path or a path with the home folder as ~; or unreadableSource for a kind this scan does not know or a source that
// fails the text check.
func (m *marketplace) shown(home string) string {
	where := m.where
	switch m.kind {
	case "github":
		if !githubRepo.MatchString(m.where) {
			return unreadableSource
		}
	case "git", "url":
		var ok bool
		if where, ok = addressWhere(m.where); !ok {
			return unreadableSource
		}
	case "directory", "file":
		where = store.HomeRelative(m.where, home)
	default:
		return unreadableSource
	}
	if !pluginText(where) {
		return unreadableSource
	}
	return m.kind + " " + where
}

// official reports whether the marketplace, listed under name, is Anthropic's: a reserved name from a github source
// whose repo is anthropics/<repo> in owner/repo form, or from a git source at https://github.com/anthropics/<repo> with no user in its URL,
// owner and host compared without case. A user in the URL, even one GitHub accepts, and a path of other than two parts,
// or with a . or .. part that could lead out of the organization, read as not official.
func (m *marketplace) official(name string) bool {
	if !reservedNames[name] {
		return false
	}
	anthropics := func(path string) bool {
		parts := strings.Split(path, "/")
		return len(parts) == 2 && strings.EqualFold(parts[0], "anthropics") && !slices.Contains([]string{"", ".", ".."}, parts[1])
	}
	switch m.kind {
	case "github":
		return githubRepo.MatchString(m.where) && anthropics(m.where)
	case "git":
		parsed, err := url.Parse(m.where)
		return err == nil && parsed.Scheme == "https" && parsed.User == nil && strings.EqualFold(parsed.Host, "github.com") &&
			anthropics(strings.TrimPrefix(parsed.Path, "/"))
	}
	return false
}

// local reports whether the marketplace was added from a local path, so a plugin it names by a path loads in place.
func (m *marketplace) local() bool {
	return m.kind == "directory" || m.kind == "file"
}

// catalogPath is where the marketplace's marketplace.json is, and the folder its relative plugin paths start from. A
// file marketplace is its marketplace.json, and its folder is the one two levels above that file, as marketplace-reference
// says ("Fields by type"), wherever the file is.
func (m *marketplace) catalogPath() (path, root string) {
	if m.kind == "file" {
		return m.where, filepath.Dir(filepath.Dir(m.where))
	}
	return store.Join(m.location, ".claude-plugin/marketplace.json"), m.location
}

// catalogNotAbsolute is why a marketplace's plugins are unknown when its marketplace.json is at a relative path, which
// would be read from wherever the scan runs.
const catalogNotAbsolute = "marketplace.json not at an absolute path"

// catalog reads the marketplace's marketplace.json once. A missing one has no entries.
func (m *marketplace) catalog() *catalog {
	if m.listing != nil {
		return m.listing
	}
	path, _ := m.catalogPath()
	if !filepath.IsAbs(path) {
		m.listing = &catalog{problem: catalogNotAbsolute}
		return m.listing
	}
	m.listing = readCatalog(path)
	return m.listing
}

func readCatalog(path string) *catalog {
	read := readJSON(path, catalogCap)
	switch {
	case !read.found:
		return &catalog{}
	case read.problem != "":
		return &catalog{problem: "marketplace.json " + read.problem}
	}
	malformed := &catalog{problem: "marketplace.json " + fileMalformed}
	top, isObject := read.value.(map[string]any)
	if !isObject {
		return malformed
	}
	listing := &catalog{entries: map[string]map[string]any{}}
	if metadata, present := top["metadata"]; present {
		fields, isObject := metadata.(map[string]any)
		root, isText := fields["pluginRoot"].(string)
		_, hasRoot := fields["pluginRoot"]
		if !isObject || (hasRoot && !isText) {
			return malformed
		}
		listing.pluginRoot = root
	}
	plugins, isList := top["plugins"].([]any)
	if _, present := top["plugins"]; present && !isList {
		return malformed
	}
	for _, item := range plugins {
		entry, isObject := item.(map[string]any)
		name, isText := entry["name"].(string)
		if !isObject || !isText {
			return malformed
		}
		if _, seen := listing.entries[name]; !seen {
			listing.entries[name] = entry
		}
	}
	return listing
}

// inPlace is the folder a plugin of a local marketplace loads from when its entry names it by a relative path: the path
// from the marketplace's folder, "." being that folder itself, or, for a bare name (one with no /) when the catalog has a
// pluginRoot, the name under the pluginRoot (marketplace-reference, "Bare names under pluginRoot"). ok is false for any
// other plugin, an absolute path among them, which loads from its install folder.
func (m *marketplace) inPlace(entry map[string]any, listing *catalog) (folder string, ok bool) {
	source, isPath := entry["source"].(string)
	if !m.local() || !isPath || filepath.IsAbs(source) {
		return "", false
	}
	_, root := m.catalogPath()
	if listing.pluginRoot != "" && source != "." && !strings.Contains(source, "/") {
		return filepath.Join(root, listing.pluginRoot, source), true
	}
	return filepath.Join(root, source), true
}

// strictOf is an entry's strict, true when it has none; ok is false when it is not a boolean.
func strictOf(entry map[string]any) (strict, ok bool) {
	value, present := entry["strict"]
	if !present {
		return true, true
	}
	strict, ok = value.(bool)
	return strict, ok
}
