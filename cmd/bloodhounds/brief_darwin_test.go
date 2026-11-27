// ABOUTME: Tests the brief command through run (tests/test_brief.py): its usage, no report yet, both forms after a scan on a
// ABOUTME: fake Mac with fixture feeds, a findings file of another schema, and a findings file the brief cannot read.

//go:build darwin

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"claude-bloodhounds/internal/fakefeeds"
	"claude-bloodhounds/internal/fakemac"
	"claude-bloodhounds/internal/scan"
)

const pendingMacOS = "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated " +
	"software:\n* Label: macOS 27.0.1-26A200\n\tTitle: macOS 27.0.1, Version: 27.0.1, Size: 1000KiB, Recommended: YES, " +
	"Action: restart, \n"

// scanBriefMachine scans test_brief.py's machine into data: Remote Login on, the firewall off, a pending macOS update,
// a listener on any network, two formulae with advisories, an incomplete brew vulns, a KEV entry and EPSS scores.
func scanBriefMachine(t *testing.T, data string) {
	t.Helper()
	mac := fakemac.New(t)
	mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
	mac.RespondFixed("firewall", fakemac.Response{Out: "Firewall is disabled. (State = 0)\n"})
	mac.RespondFixed("softwareupdate", fakemac.Response{Out: pendingMacOS})
	mac.Listeners(fakemac.Listener{Name: "exampled", Address: "*:5000", Kind: fakemac.OtherProcess})
	mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
		fakemac.Formula("examplelib", "1.0.0", fakemac.Vuln("CVE-2099-0502", "HIGH", "1.0.1"), fakemac.Vuln("CVE-2099-0504", "LOW")),
		fakemac.Formula("otherlib", "2.0.0", fakemac.Vuln("CVE-2099-0502", "HIGH"), fakemac.Vuln("GHSA-abcd-efgh-ijkl", "MEDIUM", "2.1")),
	}, Incomplete: true, Skipped: []string{"example/tap/thirdlib"}})
	mac.Respond("brew", "outdated --json=v2 --greedy", fakemac.Response{Out: `{"casks": [], "formulae": [{"name": "examplelib", ` +
		`"installed_versions": ["1.0.0"], "current_version": "1.0.3", "pinned": false}]}`})
	feeds := fakefeeds.New(t)
	feeds.KEV(fakefeeds.KEVEntry("CVE-2099-0501", "Examplesoft", "examplelib", "2026-11-19"))
	feeds.EPSS(map[string]float64{"CVE-2099-0502": 0.0123, "CVE-2099-0504": 0.04})
	feeds.ZeroWire(fakefeeds.Briefing("synthetic-briefing", "Synthetic briefing", []string{"CVE-2099-9998"},
		[]string{"Nothing Here"}, ""))
	if _, err := scan.Run(data, mac.Sources, scanTime, feeds.Endpoints()); err != nil {
		t.Fatalf("scan: %v", err)
	}
}

func TestTheCLIPrintsBothFormsAndExits1WithoutAReadableReport(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"PATH": "/usr/bin:/bin", "BLOODHOUNDS_DATA_DIR": data, "HOME": filepath.Join(root, "home")}

	code, stdout, stderr := commandLine(env, "brief")
	if want := "bloodhounds: no scan report yet. Run bloodhounds scan first.\n"; code != 1 || stdout != "" || stderr != want {
		t.Errorf("brief with no scan = %d, %q, %q; want 1, \"\", %q", code, stdout, stderr, want)
	}

	scanBriefMachine(t, data)
	code, stdout, stderr = commandLine(env, "brief", "--json")
	var printed struct{ Version any }
	if err := json.Unmarshal([]byte(stdout), &printed); err != nil || code != 0 || stderr != "" || printed.Version != 2.0 {
		t.Errorf("brief --json = %d, stderr %q, version %v (%v); want 0, \"\", 2", code, stderr, printed.Version, err)
	}
	code, stdout, _ = commandLine(env, "brief")
	if want := "## Security brief\n\n**3 high · 3 medium · 2 low · 2 info open**"; code != 0 || !strings.HasPrefix(stdout, want) {
		t.Errorf("brief = %d, %q; want 0 and a brief that starts %q", code, stdout, want)
	}
	if code, _, _ = commandLine(env, "brief", "--yaml"); code != 2 {
		t.Errorf("brief --yaml exits %d, want 2", code)
	}

	path := filepath.Join(data, "findings.json")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(text, &doc); err != nil {
		t.Fatal(err)
	}
	doc["schema"] = 1
	if text, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = commandLine(env, "brief")
	if code != 1 || !strings.Contains(stderr, "is not a schema 3 file") {
		t.Errorf("brief of a schema 1 file = %d, %q; want 1 and a refusal that says it is not a schema 3 file", code, stderr)
	}
}
