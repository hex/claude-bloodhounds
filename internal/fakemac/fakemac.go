// ABOUTME: A fake Mac for tests: every command the collectors run is a bash script that answers from files.
// ABOUTME: Only each command's path changes; its arguments and timeout stay those of collect.DefaultSources.

//go:build darwin

package fakemac

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/collect"
	"claude-bloodhounds/internal/run"
)

// dispatch answers from <responses>/<key>.out, .err and .code, where the key is the arguments with every character
// outside A-Z a-z 0-9 made "_", after sleeping the seconds in <key>.sleep if that file exists. Asked something it has
// no answer for, it exits 99. Each call appends its tool and arguments to the call log and saves its HOMEBREW_*
// environment variables in <key>.env; it saves no other variable, since the environment can hold credentials.
const dispatch = `#!/bin/bash
dir='%s'
key="$*"
key="k_${key//[^A-Za-z0-9]/_}"
printf '%%s\n' "%s $*" >> '%s'
env | grep '^HOMEBREW_' > "$dir/$key.env" || true
emit() { while IFS= read -r line || [ -n "$line" ]; do printf '%%s\n' "$line"; done < "$1"; }
if [ -f "$dir/$key.sleep" ]; then read -r pause < "$dir/$key.sleep"; sleep "$pause"; fi
if [ ! -f "$dir/$key.code" ]; then echo "fake %s: no response for: $*" >&2; exit 99; fi
[ -f "$dir/$key.out" ] && emit "$dir/$key.out"
[ -f "$dir/$key.err" ] && emit "$dir/$key.err" >&2
read -r code < "$dir/$key.code"
exit "$code"
`

// NotLoaded is what launchctl print says for a service that is not loaded, with the label in place of %s.
const NotLoaded = "Bad request.\nCould not find service \"%s\" in domain for system\n"

var unsafeKey = regexp.MustCompile(`[^A-Za-z0-9]`)

// Mac is a fake Mac rooted in a test's temporary folder. Sources are collect.DefaultSources with each command's path
// replaced by its script, Homebrew's always present, and the Remote Management flag inside the root, where it is absent.
type Mac struct {
	Root    string
	Sources collect.Sources
	t       testing.TB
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
	mac := &Mac{Root: root, Sources: collect.DefaultSources(), t: t}
	mac.Sources.Brew = &run.Tool{Argv: []string{"/opt/homebrew/bin/brew"}, Timeout: 600 * time.Second}
	for _, named := range mac.Sources.Tools() {
		named.Tool.Argv = append([]string{mac.script(named.Name)}, named.Tool.Argv[1:]...)
	}
	mac.Sources.ARDFlag = filepath.Join(root, "RemoteManagement.launchd")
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

// Clean answers as a patched Mac: every setting on, nothing shared, no updates, and Homebrew with two formulae, one cask,
// nothing outdated and no advisories.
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
	m.Respond("brew", "list --formula --versions", Response{Out: "examplelib 1.0.0\notherlib 2.0.0\n"})
	m.Respond("brew", "list --cask --versions", Response{Out: "example-cask 4.0\n"})
	m.Respond("brew", "outdated --json=v2 --greedy", Response{Out: `{"formulae": [], "casks": []}`})
	m.Respond("brew", "vulns --json", Response{Out: `{"findings": [], "skipped_formulae": [], "checked": 3, "complete": true, ` +
		`"outdated_without_sbom": [], "unscanned_formulae": {}}`})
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
