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

const pending = "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n" +
	"* Label: macOS 27.0.1-26A200\n\tTitle: macOS 27.0.1, Version: 27.0.1, Size: 1000KiB, Recommended: YES, Action: restart, \n"

// The two collectors of test_collected_text_that_hides_characters_is_skipped_with_an_error that this build runs; the
// apps and brew vulns parts of that test need their collectors.
func TestCollectedTextThatHidesCharactersIsSkippedWithAnError(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.RespondFixed("softwareupdate", fakemac.Response{Out: strings.Replace(pending, "Title: macOS", "Title: \u202emacOS", 1)})
	c.mac.RespondFixed("systemextensionsctl", fakemac.Response{Out: "2 extension(s)\n" +
		"--- com.apple.system_extension.network_extension\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"*\t*\tEXAMPLE123\tcom.example.filter (1.0/1)\tExample Network Filter\t[activated enabled]\n" +
		"*\t*\tEXAMPLE456\tcom.example.other (1.0/1)\tExample\u202e Filter\t[activated enabled]\n"})

	c.scan(now)

	snapshot := c.snapshot()
	if snapshot["pending_updates"] != nil {
		t.Errorf("pending_updates = %v, want null", snapshot["pending_updates"])
	}
	if got := snapshot["management"].(map[string]any)["system_extensions"]; !reflect.DeepEqual(got, []any{"Example Network Filter"}) {
		t.Errorf("system_extensions = %q, want [Example Network Filter]", got)
	}
	want := collectorErrors(
		"pending_updates", "softwareupdate listed an update whose label, title or version holds a control or invisible character",
		"management.system_extensions", "skipped 1 system extension whose name holds a control or invisible character")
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
