// ABOUTME: A fake Mac for tests: every command the collectors run is a bash script that answers from files, its apps are
// ABOUTME: bundles in a temporary folder, and each listener lsof names is a real process, so its executable can be read.

//go:build darwin

package fakemac

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/collect"
	"claude-bloodhounds/internal/run"
)

// dispatch answers from <responses>/<key>.out, .err and .code, where the key is the arguments with every character
// outside A-Z a-z 0-9 made "_", after sleeping the seconds in <key>.sleep if that file exists and waiting for as long as
// <key>.hold exists. Asked something it has no answer for, it exits 99. Each call appends its tool and arguments to the call log and saves its HOMEBREW_*
// environment variables in <key>.env; it saves no other variable, since the environment can hold credentials.
const dispatch = `#!/bin/bash
dir='%s'
key="$*"
key="k_${key//[^A-Za-z0-9]/_}"
printf '%%s\n' "%s $*" >> '%s'
env | grep '^HOMEBREW_' > "$dir/$key.env" || true
emit() { while IFS= read -r line || [ -n "$line" ]; do printf '%%s\n' "$line"; done < "$1"; }
if [ -f "$dir/$key.sleep" ]; then read -r pause < "$dir/$key.sleep"; sleep "$pause"; fi
while [ -f "$dir/$key.hold" ]; do sleep 0.05; done
if [ ! -f "$dir/$key.code" ]; then echo "fake %s: no response for: $*" >&2; exit 99; fi
[ -f "$dir/$key.out" ] && emit "$dir/$key.out"
[ -f "$dir/$key.err" ] && emit "$dir/$key.err" >&2
read -r code < "$dir/$key.code"
exit "$code"
`

// NotLoaded is what launchctl print says for a service that is not loaded, with the label in place of %s.
const NotLoaded = "Bad request.\nCould not find service \"%s\" in domain for system\n"

var unsafeKey = regexp.MustCompile(`[^A-Za-z0-9]`)

// listenerVariable is set to 1 in the environment of the test binary started again as a listener process.
const listenerVariable = "BLOODHOUNDS_FAKE_LISTENER"

// mainRan is whether Main runs this test binary, so the binary started again as a listener process waits instead of
// running the tests.
var mainRan bool

// Main runs a test package's tests; every package that builds a fake Mac calls it from TestMain. In the test binary
// started again as a listener process it runs no test: it waits until its stdin closes, which happens when the test
// stops it or the test binary that started it exits, then exits.
func Main(m *testing.M) {
	if os.Getenv(listenerVariable) == "1" {
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			fmt.Fprintf(os.Stderr, "fake listener: cannot read stdin: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	mainRan = true
	os.Exit(m.Run())
}

// Mac is a fake Mac rooted in a test's temporary folder. Sources are collect.DefaultSources with each command's path
// replaced by its script, Homebrew's always present, one Applications folder inside the root, and the Remote Management
// flag inside the root, where it is absent. Its home folder, which holds the Claude Code plugins it has, is inside the
// root too, with no plugins until a test writes them. Processes are the listener processes it started, in order; each
// runs until Stop or the end of the test.
type Mac struct {
	Root      string
	Sources   collect.Sources
	Processes []*exec.Cmd
	t         testing.TB
}

// Response is what a fake command prints and exits with; Sleep, when set, is how many seconds it waits first.
type Response struct {
	Out   string
	Err   string
	Code  int
	Sleep string
}

// New builds a fake Mac that answers as a clean one: see Clean.
func New(t testing.TB) *Mac {
	t.Helper()
	root := t.TempDir()
	if strings.Contains(root, "'") {
		t.Fatalf("the fake Mac's root %s holds a single quote, which its scripts cannot quote", root)
	}
	mac := &Mac{Root: root, Sources: collect.DefaultSources(filepath.Join(root, "home"), ""), t: t}
	mac.Sources.Brew = &run.Tool{Argv: []string{"/opt/homebrew/bin/brew"}, Timeout: 600 * time.Second}
	for _, named := range mac.Sources.Tools() {
		named.Tool.Argv = append([]string{mac.script(named.Name)}, named.Tool.Argv[1:]...)
	}
	mac.Sources.AppDirs = []string{filepath.Join(root, "Applications")}
	if err := os.Mkdir(mac.Sources.AppDirs[0], 0o755); err != nil {
		t.Fatal(err)
	}
	mac.Sources.ARDFlag = filepath.Join(root, "RemoteManagement.launchd")
	t.Cleanup(mac.stopAll)
	mac.AddApp("Example Editor", "com.example.editor", "3.1.0")
	mac.Clean()
	return mac
}

func (m *Mac) script(name string) string {
	m.t.Helper()
	responses := filepath.Join(m.Root, "responses", name)
	if err := os.MkdirAll(responses, 0o755); err != nil {
		m.t.Fatal(err)
	}
	path := filepath.Join(m.Root, "bin", name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		m.t.Fatal(err)
	}
	text := fmt.Sprintf(dispatch, responses, name, m.callLog(), name)
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		m.t.Fatal(err)
	}
	return path
}

func (m *Mac) callLog() string {
	return filepath.Join(m.Root, "calls.log")
}

func (m *Mac) tool(name string) collect.NamedTool {
	m.t.Helper()
	for _, named := range m.Sources.Tools() {
		if named.Name == name {
			return named
		}
	}
	m.t.Fatalf("the fake Mac has no command %q", name)
	return collect.NamedTool{}
}

// ArgsOf is the fixed arguments the source passes, as its fake sees them.
func (m *Mac) ArgsOf(name string) string {
	return strings.Join(m.tool(name).Tool.Argv[1:], " ")
}

func key(args string) string {
	return "k_" + unsafeKey.ReplaceAllString(args, "_")
}

// Respond sets what the named command answers when its arguments are args.
func (m *Mac) Respond(name, args string, response Response) {
	m.t.Helper()
	base := filepath.Join(m.Root, "responses", name, key(args))
	files := map[string]string{".out": response.Out, ".err": response.Err, ".code": fmt.Sprint(response.Code)}
	if response.Sleep != "" {
		files[".sleep"] = response.Sleep
	}
	for suffix, value := range files {
		if err := os.WriteFile(base+suffix, []byte(value), 0o644); err != nil {
			m.t.Fatal(err)
		}
	}
}

// RespondFixed sets what the named command answers when called with its fixed arguments alone.
func (m *Mac) RespondFixed(name string, response Response) {
	m.Respond(name, m.ArgsOf(name), response)
}

// HoldFixed makes the named command, called with its fixed arguments alone, wait before it answers until release is
// called, so a test decides when it ends instead of racing a sleep. The end of the test releases it too.
func (m *Mac) HoldFixed(name string) (release func()) {
	m.t.Helper()
	hold := filepath.Join(m.Root, "responses", name, key(m.ArgsOf(name))+".hold")
	if err := os.WriteFile(hold, nil, 0o644); err != nil {
		m.t.Fatal(err)
	}
	release = func() {
		if err := os.Remove(hold); err != nil && !errors.Is(err, os.ErrNotExist) {
			m.t.Errorf("cannot release %s: %v", hold, err)
		}
	}
	m.t.Cleanup(release)
	return release
}

// Called reports whether the named command has run with its fixed arguments alone: it may still be running.
func (m *Mac) Called(name string) bool {
	m.t.Helper()
	return slices.Contains(m.Calls(), strings.TrimSpace(name+" "+m.ArgsOf(name)))
}

// Clean answers as a patched Mac: every setting on, nothing shared, no updates, one process outside Apple's folders
// listening on 127.0.0.1 only, and Homebrew with two formulae, one cask, nothing outdated, no advisories and a list
// of versions refreshed at versionsRefreshed.
func (m *Mac) Clean() {
	m.RespondFixed("sw_vers", Response{Out: "ProductName:\t\tmacOS\nProductVersion:\t\t27.0\nBuildVersion:\t\t26A100\n"})
	m.RespondFixed("softwareupdate", Response{Err: "Software Update Tool\n\nFinding available software\nNo new software available.\n"})
	m.RespondFixed("filevault", Response{Out: "FileVault is On.\n"})
	m.RespondFixed("sip", Response{Out: "System Integrity Protection status: enabled.\n"})
	m.RespondFixed("gatekeeper", Response{Out: "assessments enabled\n"})
	m.RespondFixed("firewall", Response{Out: "Firewall is enabled. (State = 1)\n"})
	m.RespondFixed("stealth", Response{Out: "Firewall stealth mode is on\n"})
	m.RespondFixed("profiles", Response{Out: "Enrolled via DEP: No\nMDM enrollment: No\n"})
	m.RespondFixed("systemextensionsctl", Response{Out: "0 extension(s)\n"})
	for _, label := range []string{"com.openssh.sshd", "com.apple.screensharing", "com.apple.smbd"} {
		m.Respond("launchctl", "print system/"+label, Response{Err: fmt.Sprintf(NotLoaded, label), Code: 113})
	}
	m.Listeners(Listener{Name: "exampled", Address: "127.0.0.1:8080", Kind: OtherProcess})
	m.Respond("brew", "list --formula --versions", Response{Out: "examplelib 1.0.0\notherlib 2.0.0\n"})
	m.Respond("brew", "list --cask --versions", Response{Out: "example-cask 4.0\n"})
	m.Respond("brew", "outdated --json=v2 --greedy", Response{Out: `{"formulae": [], "casks": []}`})
	m.BrewVulns(VulnsReport{})
	m.BrewRefreshedVersions(versionsRefreshed)
}

// versionsRefreshed is when a clean fake Mac's Homebrew last refreshed its list of versions: later than any moment a
// test scans at, so no scan finds the list too old.
var versionsRefreshed = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)

// BrewVersionsFolder is the folder Homebrew keeps its downloaded list of versions in, inside the folder the fake brew
// --cache names.
func (m *Mac) BrewVersionsFolder() string {
	return filepath.Join(m.Root, "brew-cache", "api", "internal")
}

// BrewVersionsFile writes a file of the name given in BrewVersionsFolder, last modified at the moment given.
func (m *Mac) BrewVersionsFile(name string, at time.Time) {
	m.t.Helper()
	path := filepath.Join(m.BrewVersionsFolder(), name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		m.t.Fatal(err)
	}
	if err := os.Chtimes(path, at, at); err != nil {
		m.t.Fatal(err)
	}
}

// BrewRefreshedVersions makes brew --cache name a folder inside the root whose packages file was last modified at the
// moment given, as Homebrew leaves it after downloading or revalidating its list of versions then.
func (m *Mac) BrewRefreshedVersions(at time.Time) {
	m.t.Helper()
	m.BrewVersionsFile("packages.arm64_tahoe.jws.json", at)
	m.Respond("brew", "--cache", Response{Out: filepath.Join(m.Root, "brew-cache") + "\n"})
}

// Formula is a formula as brew vulns lists it in findings, with the fields support.py's formula gives it.
func Formula(name, version string, vulns ...map[string]any) map[string]any {
	if vulns == nil {
		vulns = []map[string]any{}
	}
	return map[string]any{"formula": name, "version": version, "tag": version, "repo_url": "https://example.com/" + name,
		"vulnerabilities": vulns, "patched": []any{}}
}

// Vuln is an advisory as brew vulns lists it, with support.py's summary and no aliases; a test sets another summary or
// aliases on the map.
func Vuln(id, severity string, fixed ...string) map[string]any {
	if fixed == nil {
		fixed = []string{}
	}
	return map[string]any{"id": id, "severity": severity, "summary": "Synthetic advisory.", "aliases": []any{},
		"fixed_versions": fixed}
}

// VulnsReport is what brew vulns --json prints and exits with. A zero report is a complete check that found nothing.
type VulnsReport struct {
	Findings            []map[string]any
	Incomplete          bool
	Skipped             []string
	Unscanned           map[string]string
	OutdatedWithoutSBOM []string
	Code                int
}

// BrewVulns sets what brew vulns --json answers.
func (m *Mac) BrewVulns(report VulnsReport) {
	m.t.Helper()
	orEmpty := func(names []string) []string {
		if names == nil {
			return []string{}
		}
		return names
	}
	findings, unscanned := report.Findings, report.Unscanned
	if findings == nil {
		findings = []map[string]any{}
	}
	if unscanned == nil {
		unscanned = map[string]string{}
	}
	text, err := json.Marshal(map[string]any{
		"findings":              findings,
		"skipped_formulae":      orEmpty(report.Skipped),
		"checked":               3,
		"complete":              !report.Incomplete,
		"outdated_without_sbom": orEmpty(report.OutdatedWithoutSBOM),
		"unscanned_formulae":    unscanned,
	})
	if err != nil {
		m.t.Fatal(err)
	}
	m.Respond("brew", "vulns --json", Response{Out: string(text), Code: report.Code})
}

// Calls returns each command the fake Mac ran, as its name and arguments, in the order they ran.
func (m *Mac) Calls() []string {
	m.t.Helper()
	text, err := os.ReadFile(m.callLog())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		m.t.Fatal(err)
	}
	var calls []string
	for _, line := range strings.Split(strings.TrimSuffix(string(text), "\n"), "\n") {
		calls = append(calls, strings.TrimSuffix(line, " "))
	}
	return calls
}

// Environment returns the HOMEBREW_* variables the named command last ran with for args, one NAME=value each.
func (m *Mac) Environment(name, args string) []string {
	m.t.Helper()
	text, err := os.ReadFile(filepath.Join(m.Root, "responses", name, key(args)+".env"))
	if err != nil {
		m.t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
}

// AddApp puts an app bundle in the Applications folder whose Info.plist names its bundle id and short version, as
// Python's plistlib.dumps writes them.
func (m *Mac) AddApp(name, bundleID, version string) {
	escape := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	m.AddBundle(name, []byte(XMLPlist("<dict>\n"+
		"\t<key>CFBundleIdentifier</key>\n\t<string>"+escape.Replace(bundleID)+"</string>\n"+
		"\t<key>CFBundleShortVersionString</key>\n\t<string>"+escape.Replace(version)+"</string>\n"+
		"</dict>")))
}

// XMLPlist is an XML property list holding body, with the header and footer Python's plistlib.dumps writes.
func XMLPlist(body string) string {
	return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\">\n" + body + "\n</plist>\n"
}

// AddBundle puts <name>.app in the Applications folder with infoPlist as its Contents/Info.plist.
func (m *Mac) AddBundle(name string, infoPlist []byte) {
	m.t.Helper()
	contents := filepath.Join(m.Sources.AppDirs[0], name+".app", "Contents")
	if err := os.MkdirAll(contents, 0o755); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(contents, "Info.plist"), infoPlist, 0o644); err != nil {
		m.t.Fatal(err)
	}
}

// ProcessKind is the kind of process behind a fake listener: Apple's /bin/sleep, or this test binary started again,
// which lives in Go's build folder, outside Apple's folders.
type ProcessKind int

const (
	AppleProcess ProcessKind = iota
	OtherProcess
)

// Listener is one listener the fake lsof names: a process of Kind, started with Argv0 as its argv[0] when that is set,
// which lsof calls Name and which listens on Address.
type Listener struct {
	Name    string
	Address string
	Kind    ProcessKind
	Argv0   string
}

// Listeners starts a real process for each row and makes the fake lsof name it under the row's pid, so the scan reads a
// real executable path for every pid; no process opens a socket.
func (m *Mac) Listeners(rows ...Listener) {
	m.t.Helper()
	if !mainRan {
		m.t.Fatal("this test package's TestMain does not call fakemac.Main, so its listener processes would run its tests")
	}
	var lines []string
	for _, row := range rows {
		process := m.start(row)
		m.Processes = append(m.Processes, process)
		lines = append(lines, fmt.Sprintf("p%d", process.Process.Pid), "c"+row.Name, "f5", "n"+row.Address)
	}
	m.RespondFixed("lsof", Response{Out: strings.Join(lines, "\n") + "\n"})
}

func (m *Mac) start(row Listener) *exec.Cmd {
	m.t.Helper()
	var process *exec.Cmd
	switch row.Kind {
	case AppleProcess:
		process = &exec.Cmd{Path: "/bin/sleep", Args: []string{"/bin/sleep", "600"}, Env: []string{}}
	case OtherProcess:
		binary, err := os.Executable()
		if err != nil {
			m.t.Fatalf("cannot find this test binary to start it as a listener process: %v", err)
		}
		process = &exec.Cmd{Path: binary, Args: []string{binary}, Env: []string{listenerVariable + "=1"}}
		// The process waits on this pipe; Wait closes it, and so does the end of this test binary.
		if _, err := process.StdinPipe(); err != nil {
			m.t.Fatal(err)
		}
	default:
		m.t.Fatalf("unknown listener process kind %d", row.Kind)
	}
	if row.Argv0 != "" {
		process.Args[0] = row.Argv0
	}
	if err := process.Start(); err != nil {
		m.t.Fatalf("cannot start the listener process %s: %v", process.Path, err)
	}
	return process
}

// Stop kills a listener process and waits for it, so its pid names no process.
func (m *Mac) Stop(process *exec.Cmd) {
	m.t.Helper()
	if err := process.Process.Kill(); err != nil {
		m.t.Fatalf("cannot kill the listener process %d: %v", process.Process.Pid, err)
	}
	// A killed process ends with an *exec.ExitError; Wait reaps it.
	var killed *exec.ExitError
	if err := process.Wait(); err != nil && !errors.As(err, &killed) {
		m.t.Fatalf("cannot wait for the listener process %d: %v", process.Process.Pid, err)
	}
}

func (m *Mac) stopAll() {
	for _, process := range m.Processes {
		if process.ProcessState == nil {
			m.Stop(process)
		}
	}
}
