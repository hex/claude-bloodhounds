// ABOUTME: Reads the JSON files a Claude Code plugin is made of, through symlinks, and the kinds of code a plugin runs from
// ABOUTME: its plugin.json, its marketplace entry and its component files. Only JSON keys are read, never file text.
package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"syscall"

	"claude-bloodhounds/internal/store"
)

// The most bytes the collector reads of a marketplace.json, which can list a large catalog, and of any other file.
const (
	catalogCap = 8 << 20
	fileCap    = 1 << 20
)

// The kinds of code a plugin runs, in the order a plugin's row lists them.
const (
	runsHooks    = "hooks"
	runsMods     = "mods"
	runsMCP      = "MCP servers"
	runsLSP      = "LSP servers"
	runsMonitors = "monitors"
	runsCommand  = "command source"
)

var runsOrder = []string{runsHooks, runsMods, runsMCP, runsLSP, runsMonitors, runsCommand}

// Why a file the collector reads gave no JSON.
const (
	fileUnreadable = "unreadable"
	fileTooLarge   = "too large"
	fileMalformed  = "malformed"
)

// jsonRead is one file read: absent when found is false, else its JSON, or the problem that kept it from being read and
// the OS's or the decoder's text for it.
type jsonRead struct {
	found   bool
	value   any
	problem string
	detail  string
}

// absent reports whether err says nothing is at a path: no file, or a part of the path that is not a folder.
func absent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// osText is an OS error's own text, without the operation and path a *fs.PathError adds.
func osText(err error) string {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err.Error()
	}
	return err.Error()
}

// readJSON reads the JSON file at path, following symlinks, as Claude Code's link mode needs. Nothing at path is absent.
// Anything else that is not a regular file of at most limit bytes holding one JSON value has a problem: a symlink that
// leads nowhere, a folder or a pipe is unreadable, and is refused before it is opened. The file is opened without
// blocking and checked again once open, since it can be replaced between the two, so a pipe cannot stall the scan.
func readJSON(path string, limit int64) jsonRead {
	unreadable := func(detail string) jsonRead {
		return jsonRead{found: true, problem: fileUnreadable, detail: detail}
	}
	link, err := os.Lstat(path)
	if absent(err) {
		return jsonRead{}
	}
	if err != nil {
		return unreadable(osText(err))
	}
	target, err := os.Stat(path)
	if err != nil {
		if absent(err) && link.Mode()&fs.ModeSymlink != 0 {
			return unreadable("it is a symbolic link to nothing")
		}
		return unreadable(osText(err))
	}
	if !target.Mode().IsRegular() {
		return unreadable("it is not a regular file")
	}
	handle, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return unreadable(osText(err))
	}
	defer handle.Close()
	info, err := handle.Stat()
	if err != nil {
		return unreadable(osText(err))
	}
	if !info.Mode().IsRegular() {
		return unreadable("it is not a regular file")
	}
	tooLarge := jsonRead{found: true, problem: fileTooLarge, detail: fmt.Sprintf("it is over the %d-byte cap", limit)}
	if info.Size() > limit {
		return tooLarge
	}
	data, err := io.ReadAll(io.LimitReader(handle, limit+1))
	if err != nil {
		return unreadable(osText(err))
	}
	if int64(len(data)) > limit {
		return tooLarge
	}
	value, err := decodeJSON(string(data))
	if err != nil {
		return jsonRead{found: true, problem: fileMalformed, detail: syntaxText(err)}
	}
	return jsonRead{found: true, value: value}
}

// syntaxText says where a file is not JSON without quoting it, since the decoder's text can quote the file's characters.
func syntaxText(err error) string {
	var syntax *json.SyntaxError
	switch {
	case errors.As(err, &syntax):
		return fmt.Sprintf("it is not JSON: a syntax error at byte %d", syntax.Offset)
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return "it is not JSON: it ends before its JSON does"
	}
	return "it is not JSON: " + err.Error()
}

// declared reports whether an object has key with a value that declares something. Keys match by exact case, as JSON
// keys do.
func declared(object map[string]any, key string) bool {
	return declares(object[key])
}

// declares reports whether a JSON value is other than null, false, empty text, an empty list or an empty object.
func declares(value any) bool {
	switch value := value.(type) {
	case nil:
		return false
	case bool:
		return value
	case string:
		return value != ""
	case []any:
		return len(value) > 0
	case map[string]any:
		return len(value) > 0
	}
	return true
}

// runs is what one plugin folder, or one id with all its installs, runs: the kinds found, and the first reason more may
// run than they say, or "" when there is none.
type runs struct {
	kinds   map[string]bool
	unknown string
}

func (r *runs) add(kind string) {
	if r.kinds == nil {
		r.kinds = map[string]bool{}
	}
	r.kinds[kind] = true
}

// fail keeps the first reason the plugin's runs are unknown.
func (r *runs) fail(reason string) {
	if r.unknown == "" {
		r.unknown = reason
	}
}

// union adds what other runs; the reason kept is r's own when it has one.
func (r *runs) union(other runs) {
	for kind := range other.kinds {
		r.add(kind)
	}
	if other.unknown != "" {
		r.fail(other.unknown)
	}
}

// list is the kinds found, in runsOrder.
func (r runs) list() []string {
	found := []string{}
	for _, kind := range runsOrder {
		if r.kinds[kind] {
			found = append(found, kind)
		}
	}
	return found
}

// readObject reads the JSON object at path; a file that holds other JSON is malformed. A problem makes r unknown with
// the reason "<name> <problem>", name being how the file is shown.
func readObject(path, name string, r *runs) (map[string]any, bool) {
	read := readJSON(path, fileCap)
	if !read.found {
		return nil, false
	}
	if read.problem != "" {
		r.fail(name + " " + read.problem)
		return nil, true
	}
	object, isObject := read.value.(map[string]any)
	if !isObject {
		r.fail(name + " " + fileMalformed)
		return nil, true
	}
	return object, true
}

// manifestKinds adds what a plugin.json, or a marketplace entry that stands as the plugin's manifest, declares.
func manifestKinds(manifest map[string]any, r *runs) {
	if declared(manifest, "hooks") {
		r.add(runsHooks)
	}
	if declared(manifest, "mcpServers") {
		r.add(runsMCP)
	}
	if declared(manifest, "lspServers") {
		r.add(runsLSP)
	}
	experimental, _ := manifest["experimental"].(map[string]any)
	if declared(manifest, "monitors") || declared(experimental, "monitors") {
		r.add(runsMonitors)
	}
}

// loadConflicts are the components a strict:false entry may not declare beside a plugin.json: the plugin does not load.
var loadConflicts = []string{"commands", "agents", "skills", "hooks", "outputStyles", "themes"}

// entryKinds adds what a marketplace entry contributes, combined with the plugin's plugin.json as marketplace-reference
// says ("How an entry combines with plugin.json"). Its hooks run only as an inline object. Without a plugin.json the
// entry is the manifest. With one, the entry adds its inline hooks and monitors and never its MCP or LSP servers,
// whatever its strict, and a strict:false entry that declares a component of loadConflicts keeps the plugin from
// loading.
func entryKinds(entry map[string]any, strict, withManifest bool, r *runs) {
	if withManifest && !strict && slices.ContainsFunc(loadConflicts, func(key string) bool { return declared(entry, key) }) {
		r.fail("does not load")
		return
	}
	if hooks, inline := entry["hooks"].(map[string]any); inline && len(hooks) > 0 {
		r.add(runsHooks)
	}
	experimental, _ := entry["experimental"].(map[string]any)
	if declared(entry, "monitors") || declared(experimental, "monitors") {
		r.add(runsMonitors)
	}
	if withManifest {
		return
	}
	if declared(entry, "mcpServers") {
		r.add(runsMCP)
	}
	if declared(entry, "lspServers") {
		r.add(runsLSP)
	}
}

// folderKinds adds what a plugin folder's component files declare: hooks and mods in hooks/hooks.json, MCP servers in
// .mcp.json, LSP servers in .lsp.json and monitors in monitors/monitors.json.
func folderKinds(folder string, r *runs) {
	if hooks, found := readObject(store.Join(folder, "hooks/hooks.json"), "hooks/hooks.json", r); found {
		if declared(hooks, "hooks") {
			r.add(runsHooks)
		}
		if declared(hooks, "modules") {
			r.add(runsMods)
		}
	}
	for _, file := range []struct{ name, kind string }{
		{".mcp.json", runsMCP}, {".lsp.json", runsLSP}, {"monitors/monitors.json", runsMonitors},
	} {
		read := readJSON(store.Join(folder, file.name), fileCap)
		// A .mcp.json may hold its servers under mcpServers, as a project's does, or be the servers themselves.
		servers := read.value
		if wrapper, isObject := servers.(map[string]any); isObject && file.kind == runsMCP {
			if inner, wrapped := wrapper["mcpServers"]; wrapped {
				servers = inner
			}
		}
		switch {
		case !read.found:
		case read.problem != "":
			r.fail(file.name + " " + read.problem)
		case declares(servers):
			r.add(file.kind)
		}
	}
}
