// ABOUTME: Ported from tests/test_diff.py: the diff against the previous scan, with stable fingerprints and findings that
// ABOUTME: resolve. Its suppression cases drive the suppress command, so they live with it in cmd/bloodhounds.

//go:build darwin

package scan

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/fakemac"
)

const sshLoaded = "system/com.openssh.sshd = {\n}\n"

// The feeds are down in these tests, so coverage:kev-unavailable is a third new finding on the first scan, where
// test_diff.py counts two.
func TestTheSameStateTwiceHasNothingNewTheSecondTime(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
		fakemac.Formula("examplelib", "1.0.0", fakemac.Vuln("CVE-2099-0201", "MEDIUM", "1.0.2"))}})

	first := c.scan(now)
	second := c.scan(now.Add(time.Hour))

	if first.Counts.New != 3 {
		t.Errorf("counts.new on the first scan = %d, want 3: %v", first.Counts.New, fingerprints(first))
	}
	if second.Counts.New != 0 {
		t.Errorf("counts.new on the second scan = %d, want 0", second.Counts.New)
	}
	statuses := map[string]bool{}
	for _, item := range second.Findings {
		statuses[item.Status] = true
	}
	if want := map[string]bool{"unchanged": true}; !reflect.DeepEqual(statuses, want) {
		t.Errorf("statuses on the second scan = %v, want %v", statuses, want)
	}
	if len(second.Resolved) != 0 {
		t.Errorf("resolved = %+v, want none", second.Resolved)
	}
}

func TestAListenerKeepsItsFingerprintWhenItsPidChanges(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.RespondFixed("firewall", fakemac.Response{Out: "Firewall is disabled. (State = 0)\n"})
	c.mac.Listeners(fakemac.Listener{Name: "exampled", Address: "*:5000", Kind: fakemac.OtherProcess},
		fakemac.Listener{Name: "exampled", Address: "*:5000", Kind: fakemac.OtherProcess})
	first := c.scan(now)
	if got := c.finding(first, "listener:any:5000:exampled").Status; got != "new" {
		t.Errorf("status on the first scan = %s, want new", got)
	}

	c.mac.Listeners(fakemac.Listener{Name: "exampled", Address: "*:5000", Kind: fakemac.OtherProcess})
	second := c.scan(now.Add(time.Hour))

	if got := c.finding(second, "listener:any:5000:exampled").Status; got != "unchanged" {
		t.Errorf("status on the second scan = %s, want unchanged", got)
	}
	if second.Counts.New != 0 {
		t.Errorf("counts.new on the second scan = %d, want 0", second.Counts.New)
	}
}

// The feeds are down in these tests, so coverage:kev-unavailable joins the fingerprints test_diff.py expects.
func TestAnAppleProcessOnAnyInterfaceIsNotAFinding(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.RespondFixed("firewall", fakemac.Response{Out: "Firewall is disabled. (State = 0)\n"})
	c.mac.Listeners(fakemac.Listener{Name: "ControlCenter", Address: "*:7000", Kind: fakemac.AppleProcess})

	doc := c.scan(now)

	if got, want := fingerprints(doc), []string{"coverage:kev-unavailable", "posture:firewall:off"}; !reflect.DeepEqual(got, want) {
		t.Errorf("fingerprints = %q, want %q", got, want)
	}
}

// analyze.py's listener_findings returns no finding while the firewall is on, which the fake Mac reports by default.
func TestAListenerOnAnyInterfaceIsNotAFindingWhileTheFirewallIsOn(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.Listeners(fakemac.Listener{Name: "exampled", Address: "*:5000", Kind: fakemac.OtherProcess})

	doc := c.scan(now)

	if got, want := fingerprints(doc), []string{"coverage:kev-unavailable"}; !reflect.DeepEqual(got, want) {
		t.Errorf("fingerprints = %q, want %q", got, want)
	}
}

func TestWhetherAListenerIsApplesComesFromItsExecutableNotItsArgv0(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.RespondFixed("firewall", fakemac.Response{Out: "Firewall is disabled. (State = 0)\n"})
	c.mac.Listeners(
		fakemac.Listener{Name: "exampled", Address: "*:5000", Kind: fakemac.OtherProcess, Argv0: "/usr/sbin/exampled"},
		fakemac.Listener{Name: "sleep", Address: "*:5001", Kind: fakemac.AppleProcess, Argv0: "/opt/example/sleeper"})

	doc := c.scan(now)

	want := []string{"coverage:kev-unavailable", "listener:any:5000:exampled", "posture:firewall:off"}
	if got := fingerprints(doc); !reflect.DeepEqual(got, want) {
		t.Errorf("fingerprints = %q, want %q", got, want)
	}

	c.mac.Stop(c.mac.Processes[len(c.mac.Processes)-1])
	doc = c.scan(now.Add(time.Hour))

	if got, want := c.finding(doc, "listener:any:5001:sleep").Evidence,
		"sleep (its executable could not be read) listens on *:5001 and the firewall is off."; got != want {
		t.Errorf("evidence = %q, want %q", got, want)
	}
}

// The resolved entry is the one analyze.py's mark_status builds and report.py's resolved_lines writes.
func TestAFindingTheScanNoLongerHasIsResolved(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
	c.scan(now)
	c.mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Code: 113})

	doc := c.scan(now.Add(time.Hour))

	want := []analyze.Resolved{{Fingerprint: "sharing:remote_login", Title: "Remote Login (ssh) is on", Severity: "medium"}}
	if !reflect.DeepEqual(doc.Resolved, want) || doc.Counts.Resolved != 1 {
		t.Errorf("resolved = %+v, count %d; want %+v, 1", doc.Resolved, doc.Counts.Resolved, want)
	}
	section := "## Resolved since the last scan\n\n- Remote Login (ssh) is on (`sharing:remote_login`, was medium)\n"
	if report := c.read("report.md"); !strings.Contains(report, section) {
		t.Errorf("report.md has no section %q:\n%s", section, report)
	}
}
