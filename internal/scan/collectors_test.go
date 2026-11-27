// ABOUTME: Ported from tests/test_collectors.py: a collector that fails, times out or prints something unexpected never
// ABOUTME: reads as clean, and what an earlier scan found in a section that failed is carried, not resolved.

//go:build darwin

package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/fakemac"
)

func TestAFailedFirewallCheckReadsUnknownAndRatesLikeOff(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.RespondFixed("firewall", fakemac.Response{Err: "socketfilterfw: permission denied", Code: 1})
	c.mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: "system/com.openssh.sshd = {\n}\n"})

	doc := c.scan(now)

	snapshot := c.snapshot()
	if got := snapshot["posture"].(map[string]any)["firewall"]; got != "unknown" {
		t.Errorf("posture.firewall = %v, want unknown", got)
	}
	want := collectorErrors("posture.firewall", "firewall exited 1: socketfilterfw: permission denied")
	if !reflect.DeepEqual(snapshot["errors"], want) {
		t.Errorf("errors = %v, want %v", snapshot["errors"], want)
	}
	if !strings.Contains(c.read("report.md"), "| Firewall | unknown |") {
		t.Errorf("report.md has no row \"| Firewall | unknown |\":\n%s", c.read("report.md"))
	}
	if got := c.finding(doc, "coverage:collector:posture.firewall").Severity; got != "info" {
		t.Errorf("coverage:collector:posture.firewall severity = %s, want info", got)
	}
	if got := c.finding(doc, "sharing:remote_login").Severity; got != "high" {
		t.Errorf("sharing:remote_login severity = %s, want high", got)
	}
	for _, fingerprint := range fingerprints(doc) {
		if fingerprint == "posture:firewall:off" {
			t.Errorf("findings hold posture:firewall:off: %v", fingerprints(doc))
		}
	}
}

func TestATimedOutUpdateCheckReadsUnknown(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.Sources.SoftwareUpdate.Timeout = time.Second
	c.mac.RespondFixed("softwareupdate", fakemac.Response{Err: "No new software available.\n", Sleep: "30"})

	started := time.Now()
	c.scan(now)
	elapsed := time.Since(started)

	snapshot := c.snapshot()
	if snapshot["pending_updates"] != nil {
		t.Errorf("pending_updates = %v, want null", snapshot["pending_updates"])
	}
	errs := snapshot["errors"].([]any)
	if len(errs) != 1 || errs[0].(map[string]any)["collector"] != "pending_updates" {
		t.Fatalf("errors = %v, want one from pending_updates", errs)
	}
	if message := errs[0].(map[string]any)["message"].(string); !strings.HasSuffix(message, "--list timed out after 1 s") {
		t.Errorf("message = %q, want it to end in \"--list timed out after 1 s\"", message)
	}
	if !strings.Contains(c.read("report.md"), "| Pending Apple updates | unknown |") {
		t.Errorf("report.md has no row \"| Pending Apple updates | unknown |\":\n%s", c.read("report.md"))
	}
	if elapsed >= 15*time.Second {
		t.Errorf("the scan took %v", elapsed)
	}
}

func TestAnLsofErrorReadsUnknownAndNoListenersReadsEmpty(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.RespondFixed("lsof", fakemac.Response{Err: "lsof: illegal option character: -\nlsof 4.91\n", Code: 1})

	c.scan(now)

	if got := c.snapshot()["listeners"]; got != nil {
		t.Errorf("listeners = %v, want null", got)
	}
	want := collectorErrors("listeners", "lsof exited 1: lsof: illegal option character: -\nlsof 4.91")
	if got := c.snapshot()["errors"]; !reflect.DeepEqual(got, want) {
		t.Errorf("errors = %q, want %q", got, want)
	}
	if !strings.Contains(c.read("report.md"), "| Listening on any network | unknown |") {
		t.Errorf("report.md has no row \"| Listening on any network | unknown |\":\n%s", c.read("report.md"))
	}

	c.mac.RespondFixed("lsof", fakemac.Response{Code: 1})
	c.scan(now.Add(time.Hour))

	if got := c.snapshot()["listeners"]; !reflect.DeepEqual(got, []any{}) {
		t.Errorf("listeners = %v, want none", got)
	}
	if got := c.snapshot()["errors"]; !reflect.DeepEqual(got, []any{}) {
		t.Errorf("errors = %q, want none", got)
	}
}

// appRows are the snapshot's apps as name, bundle id and version.
func appRows(snapshot map[string]any) [][3]any {
	rows := [][3]any{}
	for _, item := range snapshot["apps"].([]any) {
		app := item.(map[string]any)
		rows = append(rows, [3]any{app["name"], app["bundle_id"], app["version"]})
	}
	return rows
}

func TestAnUnreadableAppBundleIsAnErrorAndTheOtherAppsAreRead(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.AddBundle("Broken Markup", []byte("<?xml version='1.0'?><plist><dict><key>CFBundleIdentifier</key>"))
	c.mac.AddBundle("Listed", []byte(fakemac.XMLPlist("<array>\n\t<string>com.example.listed</string>\n</array>")))
	c.mac.AddApp("Zeta Tool", "com.example.zeta", "1.2")

	c.scan(now)

	want := [][3]any{{"Example Editor", "com.example.editor", "3.1.0"}, {"Zeta Tool", "com.example.zeta", "1.2"}}
	if got := appRows(c.snapshot()); !reflect.DeepEqual(got, want) {
		t.Errorf("apps = %q, want %q", got, want)
	}
	if got, want := c.snapshot()["errors"], collectorErrors("apps", "unreadable Info.plist in: Broken Markup.app, Listed.app"); !reflect.DeepEqual(got, want) {
		t.Errorf("errors = %q, want %q", got, want)
	}
}

// nulBundleID is a binary property list, as plutil -convert binary1 writes it, whose bundle id is "com.example.\x00nul"
// and short version "1.0". Python's plistlib reads the NUL into the id, which the hidden-character check then rejects.
var nulBundleID = []byte("bplist00\xd2\x01\x02\x03\x04_\x10\x1aCFBundleShortVersionString_\x10\x12CFBundleIdentifier" +
	"S1.0_\x10\x10com.example.\x00nul\x08\x0d\x2a\x3f\x43\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00" +
	"\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x56")

// Python's plistlib reads only XML and binary property lists, told apart by their first bytes: an OpenStep one and an XML
// one after a blank line, which CoreFoundation reads, and an empty file are unreadable. A string holding NUL is read whole, so the bundle id is skipped rather than read cut short.
func TestOpenStepEmptyAndNULInfoPlistsReadAsPlistlibReadsThem(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, message string
		infoPlist     []byte
	}{
		{"Old Style", "unreadable Info.plist in: Old Style.app",
			[]byte("{\n    CFBundleIdentifier = \"com.example.old\";\n    CFBundleShortVersionString = \"1.0\";\n}\n")},
		{"Empty", "unreadable Info.plist in: Empty.app", []byte{}},
		{"Leading Space", "unreadable Info.plist in: Leading Space.app",
			[]byte("\n" + fakemac.XMLPlist("<dict>\n\t<key>CFBundleIdentifier</key>\n\t<string>com.example.space</string>\n</dict>"))},
		{"Nul", "skipped 1 app whose folder name, bundle id or version holds a control or invisible character", nulBundleID},
	}
	for _, test := range cases {
		c := newScanCase(t)
		c.mac.AddBundle(test.name, test.infoPlist)

		c.scan(now)

		want := [][3]any{{"Example Editor", "com.example.editor", "3.1.0"}}
		if got := appRows(c.snapshot()); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: apps = %q, want %q", test.name, got, want)
		}
		if got, want := c.snapshot()["errors"], collectorErrors("apps", test.message); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: errors = %q, want %q", test.name, got, want)
		}
	}
}

// collect.py reads str(info.get("CFBundleIdentifier") or "") and, as the version, str() of
// info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") unless that is None: a false value falls through
// to the next, numbers and booleans read as Python writes them.
func TestBundleIDsAndVersionsReadAsPythonsTruthTestAndStrReadThem(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	dict := func(entries ...string) []byte {
		return []byte(fakemac.XMLPlist("<dict>\n" + strings.Join(entries, "\n") + "\n</dict>"))
	}
	id := func(value string) string { return "\t<key>CFBundleIdentifier</key>\n\t" + value }
	short := func(value string) string { return "\t<key>CFBundleShortVersionString</key>\n\t" + value }
	c.mac.AddBundle("A Empty Short", dict(id("<string>com.example.a</string>"), short("<string></string>"),
		"\t<key>CFBundleVersion</key>\n\t<integer>0</integer>"))
	c.mac.AddBundle("B False Short", dict(id("<string>com.example.b</string>"), short("<false/>")))
	c.mac.AddBundle("C True Short", dict(id("<string>com.example.c</string>"), short("<true/>")))
	c.mac.AddBundle("D Real Short", dict(id("<string>com.example.d</string>"), short("<real>2</real>")))
	c.mac.AddBundle("E Integer Id", dict(id("<integer>7</integer>"), short("<string>1.0</string>")))
	c.mac.AddBundle("F No Id", dict(short("<string>1.0</string>")))

	c.scan(now)

	want := [][3]any{{"A Empty Short", "com.example.a", "0"}, {"B False Short", "com.example.b", nil},
		{"C True Short", "com.example.c", "True"}, {"D Real Short", "com.example.d", "2.0"}, {"E Integer Id", "7", "1.0"},
		{"Example Editor", "com.example.editor", "3.1.0"}, {"F No Id", "", "1.0"}}
	if got := appRows(c.snapshot()); !reflect.DeepEqual(got, want) {
		t.Errorf("apps = %q, want %q", got, want)
	}
	if got := c.snapshot()["errors"]; !reflect.DeepEqual(got, []any{}) {
		t.Errorf("errors = %q, want none", got)
	}
}

const pending = "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n" +
	"* Label: macOS 27.0.1-26A200\n\tTitle: macOS 27.0.1, Version: 27.0.1, Size: 1000KiB, Recommended: YES, Action: restart, \n"

func TestCollectedTextThatHidesCharactersIsSkippedWithAnError(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.AddApp("Widget\nvendor: Microsoft", "com.example.widget", "1.0")
	c.mac.AddApp("Bidi App", "com.example.\u202ebidi", "1.0")
	c.mac.AddApp("Tagged", "com.example.tagged", "1.0\U000e0041")
	c.mac.AddApp("Util\u202e\nvendor: Microsoft/Plain", "com.example.plain", "1.0")
	c.mac.AddBundle("Bad\nkev: yes \u202e", []byte("not a plist"))
	c.mac.AddApp("Zeta Tool", "com.example.zeta", "1.2")
	c.mac.RespondFixed("softwareupdate", fakemac.Response{Out: strings.Replace(pending, "Title: macOS", "Title: \u202emacOS", 1)})
	c.mac.RespondFixed("systemextensionsctl", fakemac.Response{Out: "2 extension(s)\n" +
		"--- com.apple.system_extension.network_extension\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"*\t*\tEXAMPLE123\tcom.example.filter (1.0/1)\tExample Network Filter\t[activated enabled]\n" +
		"*\t*\tEXAMPLE456\tcom.example.other (1.0/1)\tExample\u202e Filter\t[activated enabled]\n"})
	c.mac.BrewVulns(fakemac.VulnsReport{Incomplete: true, Skipped: []string{"evil/tap/x\u202e\nCVE-2099-0999"},
		Unscanned:           map[string]string{"plainlib": "no\u200bdata", "bad\u202elib": "untrusted_tap"},
		OutdatedWithoutSBOM: []string{"y\U000e0041"}})

	c.scan(now)

	snapshot := c.snapshot()
	apps := [][3]any{{"Example Editor", "com.example.editor", "3.1.0"}, {"Zeta Tool", "com.example.zeta", "1.2"}}
	if got := appRows(snapshot); !reflect.DeepEqual(got, apps) {
		t.Errorf("apps = %q, want %q", got, apps)
	}
	if snapshot["pending_updates"] != nil {
		t.Errorf("pending_updates = %v, want null", snapshot["pending_updates"])
	}
	if got := snapshot["management"].(map[string]any)["system_extensions"]; !reflect.DeepEqual(got, []any{"Example Network Filter"}) {
		t.Errorf("system_extensions = %q, want [Example Network Filter]", got)
	}
	vulns := snapshot["brew"].(map[string]any)["vulns"].(map[string]any)
	if got, want := [3]any{vulns["skipped"], vulns["unscanned"], vulns["outdated_without_sbom"]},
		[3]any{[]any{}, map[string]any{"plainlib": "unknown"}, []any{}}; !reflect.DeepEqual(got, want) {
		t.Errorf("skipped, unscanned, outdated_without_sbom = %q, want %q", got, want)
	}
	// test_collectors.py compares these in any order; this is the order collect.py records them in.
	want := collectorErrors(
		"pending_updates", "softwareupdate listed an update whose label, title or version holds a control or invisible character",
		"management.system_extensions", "skipped 1 system extension whose name holds a control or invisible character",
		"apps", "skipped 5 apps whose folder name, bundle id or version holds a control or invisible character",
		"brew.vulns", "skipped a package name with characters outside A-Z a-z 0-9 @ . _ + / -",
		"brew.vulns", "read the reason brew vulns gave for plainlib as unknown: it holds a control or invisible character",
		"brew.vulns", "skipped a package name with characters outside A-Z a-z 0-9 @ . _ + / -",
		"brew.vulns", "skipped a package name with characters outside A-Z a-z 0-9 @ . _ + / -")
	if !reflect.DeepEqual(snapshot["errors"], want) {
		t.Errorf("errors = %q, want %q", snapshot["errors"], want)
	}
}

func TestFindingsOfASectionThatFailedAreCarriedNotResolved(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.RespondFixed("softwareupdate", fakemac.Response{Out: pending})
	first := c.scan(now)
	if got := c.finding(first, "os-update:macOS 27.0.1").Severity; got != "high" {
		t.Fatalf("os-update:macOS 27.0.1 severity = %s, want high", got)
	}

	c.mac.RespondFixed("softwareupdate", fakemac.Response{Err: "Cannot reach the update server.\n", Code: 1})
	second := c.scan(now.Add(24 * time.Hour))

	carried := c.finding(second, "os-update:macOS 27.0.1")
	if carried.Status != "unchanged" || carried.CarriedFrom == nil || *carried.CarriedFrom != "2026-11-20T09:00:00Z" {
		t.Errorf("carried = status %q, carried_from %v; want unchanged, 2026-11-20T09:00:00Z", carried.Status, carried.CarriedFrom)
	}
	if len(second.Resolved) != 0 {
		t.Errorf("resolved = %+v, want none", second.Resolved)
	}
}

// The branches of collect.py that read output in no known shape: each leaves its section unknown with an error, and
// only an existing Remote Management flag file reads as on.
func TestOutputInNoKnownShapeReadsUnknownWithAnError(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.RespondFixed("sw_vers", fakemac.Response{Out: "ProductName:\tmacOS\n"})
	c.mac.RespondFixed("softwareupdate", fakemac.Response{Out: "Software Update Tool\n\nFinding available software\n"})
	c.mac.RespondFixed("filevault", fakemac.Response{Out: "FileVault status is pending.\n"})
	c.mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Err: "Operation not permitted\n", Code: 5})
	if err := os.WriteFile(c.mac.Sources.ARDFlag, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	doc := c.scan(now)

	snapshot := c.snapshot()
	want := map[string]any{
		"os":              map[string]any{"product_version": nil, "build": nil, "arch": snapshot["os"].(map[string]any)["arch"]},
		"pending_updates": nil,
		"filevault":       "unknown",
		"sharing": map[string]any{"remote_login": "unknown", "screen_sharing": "off", "file_sharing": "off",
			"remote_management": "on"},
		"errors": collectorErrors(
			"os", "sw_vers printed no ProductVersion or BuildVersion: ProductName:\tmacOS",
			"pending_updates", "softwareupdate printed neither updates nor 'No new software available': "+
				"Software Update Tool\n\nFinding available software",
			"posture.filevault", "unrecognized output: FileVault status is pending.",
			"sharing.remote_login", "launchctl print system/com.openssh.sshd exited 5: Operation not permitted"),
	}
	got := map[string]any{
		"os":              snapshot["os"],
		"pending_updates": snapshot["pending_updates"],
		"filevault":       snapshot["posture"].(map[string]any)["filevault"],
		"sharing":         snapshot["sharing"],
		"errors":          snapshot["errors"],
	}
	for key := range want {
		if !reflect.DeepEqual(got[key], want[key]) {
			t.Errorf("%s = %q, want %q", key, got[key], want[key])
		}
	}
	if got := c.finding(doc, "sharing:remote_management").Title; got != "Remote Management is on" {
		t.Errorf("sharing:remote_management title = %q, want Remote Management is on", got)
	}
	report := c.read("report.md")
	for _, line := range []string{"Scan at 2026-11-20T09:00:00Z. macOS unknown (unknown build), ", "| Pending Apple updates | unknown |",
		"| FileVault | unknown |", "| Remote Login (ssh) | unknown |", "| Remote Management | on |"} {
		if !strings.Contains(report, line) {
			t.Errorf("report.md has no %q:\n%s", line, report)
		}
	}
}

// analyze.py carries old["carried_from"] or previous["snapshot_taken_at"], so a null scan time carries as null.
func TestAFindingCarriedFromAScanOfNullTimeIsCarriedFromNull(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	text := `{"schema": 3, "snapshot_taken_at": null, "findings": [{"fingerprint": "os-update:macOS 27.0.1", ` +
		`"kind": "os-update", "source": "pending_updates", "severity": "high", "title": "macOS 27.0.1 is available", ` +
		`"carried_from": null, "status": "new"}]}`
	if err := os.WriteFile(filepath.Join(c.data, "findings.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	c.mac.RespondFixed("softwareupdate", fakemac.Response{Err: "Cannot reach the update server.\n", Code: 1})

	c.scan(now)

	var doc map[string]any
	if err := json.Unmarshal([]byte(c.read("findings.json")), &doc); err != nil {
		t.Fatal(err)
	}
	for _, item := range doc["findings"].([]any) {
		finding := item.(map[string]any)
		if finding["fingerprint"] != "os-update:macOS 27.0.1" {
			continue
		}
		if carried, present := finding["carried_from"]; !present || carried != nil || finding["status"] != "unchanged" {
			t.Errorf("carried finding = %v, want carried_from null and status unchanged", finding)
		}
		return
	}
	t.Errorf("findings.json does not carry os-update:macOS 27.0.1: %v", doc["findings"])
}

func TestGatekeeperOffReadsOffAlthoughSpctlExits1(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.RespondFixed("gatekeeper", fakemac.Response{Out: "assessments disabled\n", Code: 1})

	doc := c.scan(now)

	snapshot := c.snapshot()
	if got := snapshot["posture"].(map[string]any)["gatekeeper"]; got != "off" {
		t.Errorf("posture.gatekeeper = %v, want off", got)
	}
	if !reflect.DeepEqual(snapshot["errors"], []any{}) {
		t.Errorf("errors = %v, want none", snapshot["errors"])
	}
	if got := c.finding(doc, "posture:gatekeeper:off").Severity; got != "critical" {
		t.Errorf("posture:gatekeeper:off severity = %s, want critical", got)
	}

	c.mac.RespondFixed("gatekeeper", fakemac.Response{Err: "spctl: internal error\n", Code: 1})
	c.scan(now.Add(time.Hour))

	snapshot = c.snapshot()
	if got := snapshot["posture"].(map[string]any)["gatekeeper"]; got != "unknown" {
		t.Errorf("posture.gatekeeper = %v, want unknown", got)
	}
	want := collectorErrors("posture.gatekeeper", "gatekeeper exited 1: spctl: internal error")
	if !reflect.DeepEqual(snapshot["errors"], want) {
		t.Errorf("errors = %v, want %v", snapshot["errors"], want)
	}
}

func TestAnExtensionWithAnEmptyNameReadsAsNoneInTheReport(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.RespondFixed("systemextensionsctl", fakemac.Response{Out: "1 extension(s)\n" +
		"--- com.apple.system_extension.network_extension\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"*\t*\tEXAMPLE123\tcom.example.filter (1.0/1)\t\t[activated enabled]\n"})

	c.scan(now)

	if got := c.snapshot()["management"].(map[string]any)["system_extensions"]; !reflect.DeepEqual(got, []any{""}) {
		t.Errorf("system_extensions = %q, want one empty name", got)
	}
	// report.py writes ", ".join(exts) or "none": the joined text is empty, so the row says none.
	if !strings.Contains(c.read("report.md"), "| System extensions | none |") {
		t.Errorf("report.md has no row \"| System extensions | none |\":\n%s", c.read("report.md"))
	}
}

func TestSystemExtensionsAreReadWithoutTheirHeaderRows(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.RespondFixed("systemextensionsctl", fakemac.Response{Out: "1 extension(s)\n" +
		"--- com.apple.system_extension.network_extension\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"*\t*\tEXAMPLE123\tcom.example.filter (1.0/1)\tExample Network Filter\t[activated enabled]\n"})
	c.mac.RespondFixed("profiles", fakemac.Response{Out: "Enrolled via DEP: No\nMDM enrollment: Yes (User Approved)\n"})

	c.scan(now)

	want := map[string]any{"mdm_enrolled": true, "system_extensions": []any{"Example Network Filter"}}
	if got := c.snapshot()["management"]; !reflect.DeepEqual(got, want) {
		t.Errorf("management = %v, want %v", got, want)
	}
}
