// ABOUTME: Ported from tests/test_collectors.py: a collector that fails, times out or prints something unexpected never
// ABOUTME: reads as clean, and what an earlier scan found in a section that failed is carried, not resolved.

//go:build darwin

package scan

import (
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
