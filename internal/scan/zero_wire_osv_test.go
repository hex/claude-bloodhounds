// ABOUTME: Tests the Zero Wire version checks in a scan: OSV looked up only for formulae a briefing's tags name, each
// ABOUTME: check's verdict in findings.json, an affected check as a finding, and how that finding is carried and resolved.

//go:build darwin

package scan

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/fakemac"
)

const nodeFingerprint = "zero-wire:CVE-2026-140001:node"

// osvCVE is an OSV record for a CVE id with GIT ranges only, naming Bitnami ids among its aliases.
func osvCVE(cve string, aliases ...string) map[string]any {
	return map[string]any{"id": cve, "aliases": aliases, "affected": []any{map[string]any{"ranges": []any{map[string]any{
		"type": "GIT", "repo": "https://example.com/repo.git", "events": []any{map[string]any{"introduced": "0"}}}}}}}
}

// osvBitnami is a Bitnami OSV record for name, upstream of cve, with one SEMVER range of kind and version pairs.
func osvBitnami(id, cve, name string, pairs ...string) map[string]any {
	events := []any{}
	for i := 0; i < len(pairs); i += 2 {
		events = append(events, map[string]any{pairs[i]: pairs[i+1]})
	}
	return map[string]any{"id": id, "aliases": []any{}, "upstream": []any{cve}, "affected": []any{map[string]any{
		"package": map[string]any{"ecosystem": "Bitnami", "name": name}, "ranges": []any{map[string]any{"type": "SEMVER",
			"events": events}}}}}
}

// newOSVCase is a Mac with ruby, node, openjdk@21, brotli, a lua with no version and a temurin cask, five briefings that
// name them, and OSV records that make ruby fixed, node affected, openjdk on a Bitnami build's patch line, and brotli
// without a Bitnami record.
func newOSVCase(t *testing.T) *scanCase {
	c := newFeedCase(t)
	c.mac.Respond("brew", "list --formula --versions", fakemac.Response{Out: "brotli 1.2.0\nlua\nnode 26.12.0\n" +
		"openjdk@21 27.0.1\nruby 4.0.10\n"})
	c.mac.Respond("brew", "list --cask --versions", fakemac.Response{Out: "temurin 21.0.1\n"})
	c.fixtures.ZeroWire(
		briefing("ruby2shell", "ruby2shell", []string{"CVE-2026-132825"}, []string{"Ruby"}, ""),
		briefing("node2shell", "node2shell", []string{"CVE-2026-140001"}, []string{"Node.js", "Brotli"}, ""),
		briefing("java4shell", "java4shell", []string{"CVE-2026-114938"}, []string{"OpenJDK"}, ""),
		briefing("lua-flaw", "Lua flaw", []string{"CVE-2026-150001"}, []string{"Lua"}, ""),
		briefing("temurin-flaw", "Temurin flaw", []string{"CVE-2026-160001"}, []string{"Temurin"}, ""),
	)
	c.fixtures.OSV(osvCVE("CVE-2026-132825", "BIT-ruby-2026-132825"))
	c.fixtures.OSV(osvBitnami("BIT-ruby-2026-132825", "CVE-2026-132825", "ruby", "introduced", "0", "fixed", "3.3.14",
		"introduced", "3.4.0", "fixed", "3.4.13", "introduced", "4.0.0", "fixed", "4.0.10"))
	c.fixtures.OSV(osvCVE("CVE-2026-140001", "BIT-node-2026-140001"))
	c.fixtures.OSV(osvBitnami("BIT-node-2026-140001", "CVE-2026-140001", "node", "introduced", "0", "fixed", "26.12.1"))
	c.fixtures.OSV(osvCVE("CVE-2026-114938", "BIT-java-2026-114938", "BIT-jre-2026-114938"))
	c.fixtures.OSV(osvBitnami("BIT-java-2026-114938", "CVE-2026-114938", "java", "introduced", "0", "fixed", "8.0.513",
		"introduced", "17.0.0", "fixed", "17.0.21-1", "introduced", "27.0.0", "fixed", "27.0.1-1"))
	c.fixtures.OSV(osvBitnami("BIT-jre-2026-114938", "CVE-2026-114938", "jre", "introduced", "27.0.0", "fixed", "27.0.1-1"))
	return c
}

// checksIn are the checks of each briefing in a parsed findings.json, by slug.
func checksIn(doc map[string]any) map[string]any {
	checks := map[string]any{}
	for _, item := range doc["zero_wire"].(map[string]any)["briefings"].([]any) {
		b := item.(map[string]any)
		checks[b["slug"].(string)] = b["checks"]
	}
	return checks
}

func check(formula string, installed any, cve, verdict string, fixedIn, reason any) map[string]any {
	return map[string]any{"formula": formula, "installed": installed, "cve": cve, "verdict": verdict, "fixed_in": fixedIn,
		"reason": reason}
}

func TestEachFormulaABriefingNamesIsCheckedAgainstOSVsBitnamiRanges(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)

	doc := c.scan(now)

	want := map[string]any{
		"ruby2shell": []any{check("ruby", "4.0.10", "CVE-2026-132825", "fixed", "4.0.10", nil)},
		"node2shell": []any{check("brotli", "1.2.0", "CVE-2026-140001", "unverified", nil, "no-bitnami-record"),
			check("node", "26.12.0", "CVE-2026-140001", "affected", "26.12.1", nil)},
		"java4shell":   []any{check("openjdk@21", "27.0.1", "CVE-2026-114938", "unverified", nil, "same-patch-line")},
		"lua-flaw":     []any{check("lua", nil, "CVE-2026-150001", "unverified", nil, "version-unknown")},
		"temurin-flaw": []any{},
	}
	findings := c.findingsJSON()
	if got := checksIn(findings); !reflect.DeepEqual(got, want) {
		t.Errorf("checks = %v, want %v", got, want)
	}
	var osvPaths []string
	for _, path := range c.fixtures.Requested() {
		if len(path) > 5 && path[:5] == "/osv/" {
			osvPaths = append(osvPaths, path)
		}
	}
	wantPaths := []string{"/osv/CVE-2026-132825", "/osv/BIT-ruby-2026-132825", "/osv/CVE-2026-140001",
		"/osv/BIT-node-2026-140001", "/osv/CVE-2026-114938", "/osv/BIT-java-2026-114938", "/osv/BIT-jre-2026-114938"}
	if !reflect.DeepEqual(osvPaths, wantPaths) {
		t.Errorf("OSV requests = %q, want %q", osvPaths, wantPaths)
	}
	if doc.OSV.Status != "fresh" || doc.OSV.Error != nil {
		t.Errorf("osv = %s, %q; want fresh, no error", doc.OSV.Status, text(doc.OSV.Error))
	}
	wantFinding := map[string]any{"fingerprint": nodeFingerprint, "kind": "zero-wire", "source": "zero-wire",
		"severity": "high", "title": "node 26.12.0 is affected by CVE-2026-140001",
		"evidence": "OSV's Bitnami ranges for CVE-2026-140001 hold node 26.12.0; fixed in 26.12.1.",
		"fix":      "Homebrew has no newer version of node yet. Remove it if you do not need it.",
		"cves":     []any{"CVE-2026-140001"}, "kev": false, "epss": nil, "advisory": nil,
		"formula": map[string]any{"name": "node", "version": "26.12.0", "fixed_versions": []any{"26.12.1"}, "upgrade_to": nil,
			"upgrade": nil},
		"carried_from": nil, "zero_wire": []any{"node2shell"}, "suppressed": nil, "status": "new"}
	if got := c.findingIn(findings, nodeFingerprint); !reflect.DeepEqual(got, wantFinding) {
		t.Errorf("finding = %v, want %v", got, wantFinding)
	}
	var zeroWireFindings []string
	for _, item := range doc.Findings {
		if item.Kind == "zero-wire" {
			zeroWireFindings = append(zeroWireFindings, item.Fingerprint)
		}
	}
	if want := []string{nodeFingerprint}; !reflect.DeepEqual(zeroWireFindings, want) {
		t.Errorf("zero-wire findings = %q, want %q", zeroWireFindings, want)
	}
	node := doc.ZeroWire.Briefings[1]
	if node.Slug != "node2shell" || !reflect.DeepEqual(node.Findings, []string{nodeFingerprint}) {
		t.Errorf("node2shell findings = %q, want %q", node.Findings, []string{nodeFingerprint})
	}
}

func TestAnAffectedCheckUpgradesWithHomebrewAndIsCriticalInKEV(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.fixtures.KEV(kevEntry("CVE-2026-140001", "Nodejs", "Node", "2026-11-19"))
	c.mac.Respond("brew", "outdated --json=v2 --greedy", fakemac.Response{Out: `{"formulae": [{"name": "node", ` +
		`"installed_versions": ["26.12.0"], "current_version": "26.12.2", "pinned": false}], "casks": []}`})

	doc := c.scan(now)

	found := c.finding(doc, nodeFingerprint)
	if found.Severity != "critical" || !found.KEV ||
		found.Fix != "brew upgrade node (26.12.0 to 26.12.2): fixed by the upgrade" ||
		found.Evidence != "OSV's Bitnami ranges for CVE-2026-140001 hold node 26.12.0; fixed in 26.12.1. "+
			"CISA lists it as exploited in the wild (KEV)." {
		t.Errorf("finding = %s, kev %v, %q, %q; want critical, in KEV, the upgrade, the KEV evidence", found.Severity,
			found.KEV, found.Fix, found.Evidence)
	}
}

func TestAnOpenBrewVulnsAdvisoryMakesTheCheckAffectedWithoutASecondFinding(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.fixtures.OSV(osvBitnami("BIT-node-2026-140001", "CVE-2026-140001", "node", "introduced", "0", "fixed", "26.11.0"))
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
		fakemac.Formula("node", "26.12.0", fakemac.Vuln("CVE-2026-140001", "HIGH", "26.12.1"))}})

	doc := c.scan(now)

	want := []any{check("brotli", "1.2.0", "CVE-2026-140001", "unverified", nil, "no-bitnami-record"),
		check("node", "26.12.0", "CVE-2026-140001", "affected", nil, nil)}
	if got := checksIn(c.findingsJSON())["node2shell"]; !reflect.DeepEqual(got, want) {
		t.Errorf("node2shell checks = %v, want %v", got, want)
	}
	if got, want := doc.ZeroWire.Briefings[1].Findings, []string{"brew-vuln:node:CVE-2026-140001"}; !reflect.DeepEqual(got, want) {
		t.Errorf("node2shell findings = %q, want %q", got, want)
	}
	for _, item := range doc.Findings {
		if item.Kind == "zero-wire" {
			t.Errorf("the scan made the zero-wire finding %s beside brew vulns' advisory", item.Fingerprint)
		}
	}
}

func TestWithOSVUnavailableEveryCheckIsUnverifiedAndTheScanGoesOn(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)

	doc := c.scanWith(now, c.down("osv"))

	want := map[string]any{
		"ruby2shell": []any{check("ruby", "4.0.10", "CVE-2026-132825", "unverified", nil, "osv-unavailable")},
		"node2shell": []any{check("brotli", "1.2.0", "CVE-2026-140001", "unverified", nil, "osv-unavailable"),
			check("node", "26.12.0", "CVE-2026-140001", "unverified", nil, "osv-unavailable")},
		"java4shell":   []any{check("openjdk@21", "27.0.1", "CVE-2026-114938", "unverified", nil, "osv-unavailable")},
		"lua-flaw":     []any{check("lua", nil, "CVE-2026-150001", "unverified", nil, "version-unknown")},
		"temurin-flaw": []any{},
	}
	if got := checksIn(c.findingsJSON()); !reflect.DeepEqual(got, want) {
		t.Errorf("checks = %v, want %v", got, want)
	}
	fetchErr := "could not fetch https://down.example/unreachable/CVE-2026-132825: connection refused"
	if doc.OSV.Status != "unavailable" || text(doc.OSV.Error) != fetchErr {
		t.Errorf("osv = %s, %q; want unavailable, %q", doc.OSV.Status, text(doc.OSV.Error), fetchErr)
	}
}

func TestAnAffectedFindingIsCarriedWhileNothingSettlesItAndResolvedPastItsFix(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.scan(now)
	forget := func() {
		if err := os.Remove(filepath.Join(c.data, "osv.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	brewList := func(node string) {
		c.mac.Respond("brew", "list --formula --versions", fakemac.Response{Out: "brotli 1.2.0\n" + node +
			"openjdk@21 27.0.1\nruby 4.0.10\n"})
	}
	steps := []struct {
		name     string
		prepare  func()
		feed     string
		status   string
		resolved bool
	}{
		{"OSV down, the same version", forget, "osv", "unchanged", false},
		{"OSV down, an older version", func() { forget(); brewList("node 26.11.0\n") }, "osv", "unchanged", false},
		{"brew list failed", func() {
			forget()
			c.mac.Respond("brew", "list --formula --versions", fakemac.Response{Err: "Error: failed", Code: 1})
		}, "osv", "unchanged", false},
		{"Zero Wire gone", func() {
			brewList("node 26.12.0\n")
			if err := os.Remove(filepath.Join(c.data, "zero_wire.json")); err != nil {
				t.Fatal(err)
			}
		}, "zero-wire", "unchanged", false},
		{"OSV down, past the fix", func() { forget(); brewList("node 26.12.1\n") }, "osv", "", true},
	}
	for i, step := range steps {
		step.prepare()

		doc := c.scanWith(now.Add(time.Duration(i+1)*time.Hour), c.down(step.feed))

		var found *analyze.Finding
		for j := range doc.Findings {
			if doc.Findings[j].Fingerprint == nodeFingerprint {
				found = &doc.Findings[j]
			}
		}
		resolved := false
		for _, gone := range doc.Resolved {
			resolved = resolved || gone.Fingerprint == nodeFingerprint
		}
		switch {
		case step.resolved && (found != nil || !resolved):
			t.Errorf("%s: finding %v, resolved %v; want it resolved", step.name, found, resolved)
		case !step.resolved && (found == nil || found.Status != step.status || text(found.CarriedFrom) != "2026-11-20T09:00:00Z"):
			t.Errorf("%s: finding %+v; want it %s, carried from 2026-11-20T09:00:00Z", step.name, found, step.status)
		}
	}
}

func TestAnAffectedFindingResolvesOnceOSVSaysFixedAndCanBeSuppressed(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	suppressions := `{"zero-wire:CVE-2026-140001:node": {"reason": "Synthetic reason.", "until": "2026-12-31T00:00:00Z"}}`
	if err := os.WriteFile(filepath.Join(c.data, "suppressions.json"), []byte(suppressions), 0o600); err != nil {
		t.Fatal(err)
	}

	first := c.scan(now)
	c.mac.Respond("brew", "list --formula --versions", fakemac.Response{Out: "brotli 1.2.0\nnode 26.12.1\n" +
		"openjdk@21 27.0.1\nruby 4.0.10\n"})
	second := c.scan(now.Add(time.Hour))

	if found := c.finding(first, nodeFingerprint); found.Status != "suppressed" || first.Counts.Suppressed != 1 {
		t.Errorf("first scan: %s, %d suppressed; want suppressed, 1", found.Status, first.Counts.Suppressed)
	}
	want := []analyze.Resolved{{Fingerprint: nodeFingerprint, Title: "node 26.12.0 is affected by CVE-2026-140001",
		Severity: "high", Formula: ptrTo("node")}}
	if !reflect.DeepEqual(second.Resolved, want) {
		t.Errorf("resolved = %+v, want %+v", second.Resolved, want)
	}
}

func ptrTo(text string) *string { return &text }
