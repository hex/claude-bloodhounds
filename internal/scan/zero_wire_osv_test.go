// ABOUTME: Tests the Zero Wire version checks in a scan: OSV looked up only for formulae a briefing's tags name, each
// ABOUTME: check's verdict in findings.json, an affected check as a finding, and how that finding is carried and resolved.

//go:build darwin

package scan

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
		"reason": reason, "record_age_hours": nil}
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

// brew outdated names a formula from a tap in full, and brew list by its short name.
func TestAnAffectedCheckUpgradesWithHomebrewAndIsCriticalInKEV(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"node", "example/tap/node"} {
		c := newOSVCase(t)
		c.fixtures.KEV(kevEntry("CVE-2026-140001", "Nodejs", "Node", "2026-11-19"))
		c.mac.Respond("brew", "outdated --json=v2 --greedy", fakemac.Response{Out: `{"formulae": [{"name": "` + name +
			`", "installed_versions": ["26.12.0"], "current_version": "26.12.2", "pinned": false}], "casks": []}`})

		doc := c.scan(now)

		found := c.finding(doc, nodeFingerprint)
		if found.Severity != "critical" || !found.KEV ||
			found.Fix != "brew upgrade "+name+" (26.12.0 to 26.12.2): fixed by the upgrade" ||
			found.Evidence != "OSV's Bitnami ranges for CVE-2026-140001 hold node 26.12.0; fixed in 26.12.1. "+
				"CISA lists it as exploited in the wild (KEV)." {
			t.Errorf("%s: finding = %s, kev %v, %q, %q; want critical, in KEV, the upgrade, the KEV evidence", name,
				found.Severity, found.KEV, found.Fix, found.Evidence)
		}
	}
}

// brew vulns names a formula from a tap in full, and brew list by its short name.
func TestAnOpenBrewVulnsAdvisoryMakesTheCheckAffectedWithoutASecondFinding(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"node", "example/tap/node"} {
		c := newOSVCase(t)
		c.fixtures.OSV(osvBitnami("BIT-node-2026-140001", "CVE-2026-140001", "node", "introduced", "0", "fixed", "26.11.0"))
		c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
			fakemac.Formula(name, "26.12.0", fakemac.Vuln("CVE-2026-140001", "HIGH", "26.12.1"))}})

		doc := c.scan(now)

		want := []any{check("brotli", "1.2.0", "CVE-2026-140001", "unverified", nil, "no-bitnami-record"),
			check("node", "26.12.0", "CVE-2026-140001", "affected", nil, nil)}
		if got := checksIn(c.findingsJSON())["node2shell"]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: node2shell checks = %v, want %v", name, got, want)
		}
		if got, want := doc.ZeroWire.Briefings[1].Findings, []string{"brew-vuln:" + name + ":CVE-2026-140001"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: node2shell findings = %q, want %q", name, got, want)
		}
		for _, item := range doc.Findings {
			if item.Kind == "zero-wire" {
				t.Errorf("%s: the scan made the zero-wire finding %s beside brew vulns' advisory", name, item.Fingerprint)
			}
		}
	}
}

// A zero-wire finding carried beside brew vulns' advisory for the same formula and CVE never promises more of the upgrade
// than the advisory does. brew vulns and brew outdated name a formula from a tap in full, and brew list by its short name.
func TestACarriedFindingBesideAnAdvisoryPromisesNoMoreOfTheUpgradeThanTheAdvisory(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"node", "example/tap/node"} {
		cases := []struct {
			name    string
			report  fakemac.VulnsReport
			upgrade string
			label   string
		}{
			{"found in Homebrew's version", fakemac.VulnsReport{Findings: []map[string]any{fakemac.Formula(name, "26.12.0",
				fakemac.Vuln("CVE-2026-140001", "HIGH", "26.12.1"))}, OutdatedWithoutSBOM: []string{name}},
				"short-of-fix", "not fixed by the upgrade"},
			{"found in the installed version, fixed past the upgrade", fakemac.VulnsReport{Findings: []map[string]any{
				fakemac.Formula(name, "26.12.0", fakemac.Vuln("CVE-2026-140001", "HIGH", "26.12.2"))}},
				"short-of-fix", "not fixed by the upgrade"},
			{"found in the installed version, with no fixed version", fakemac.VulnsReport{Findings: []map[string]any{
				fakemac.Formula(name, "26.12.0", fakemac.Vuln("CVE-2026-140001", "HIGH"))}},
				"fix-unverified", "fix unverified"},
		}
		for _, step := range cases {
			c := newOSVCase(t)
			c.mac.Respond("brew", "outdated --json=v2 --greedy", fakemac.Response{Out: `{"formulae": [{"name": "` + name +
				`", "installed_versions": ["26.12.0"], "current_version": "26.12.1", "pinned": false}], "casks": []}`})
			first := c.finding(c.scan(now), nodeFingerprint)
			if want := "brew upgrade " + name + " (26.12.0 to 26.12.1): fixed by the upgrade"; first.Fix != want {
				t.Fatalf("%s, %s: first scan's fix = %q, want %q", name, step.name, first.Fix, want)
			}
			c.mac.BrewVulns(step.report)

			doc := c.scan(now.Add(time.Hour))

			found := c.finding(doc, nodeFingerprint)
			fix := "brew upgrade " + name + " (26.12.0 to 26.12.1): " + step.label
			if found.Status != "unchanged" || found.Fix != fix || text(found.Formula.Upgrade) != step.upgrade {
				t.Errorf("%s, %s: carried finding = %s, %q, %s; want unchanged, %q, %s", name, step.name, found.Status,
					found.Fix, text(found.Formula.Upgrade), fix, step.upgrade)
			}
			if advisory := c.finding(doc, "brew-vuln:"+name+":CVE-2026-140001"); text(advisory.Formula.Upgrade) != step.upgrade {
				t.Errorf("%s, %s: the advisory's upgrade = %s, want %s", name, step.name, text(advisory.Formula.Upgrade),
					step.upgrade)
			}
		}
	}
}

// An advisory brew vulns did not recheck this run is carried, and still caps the upgrade of a carried zero-wire finding.
func TestACarriedAdvisoryStillCapsTheUpgradeOfACarriedFinding(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.mac.Respond("brew", "outdated --json=v2 --greedy", fakemac.Response{Out: `{"formulae": [{"name": "node", ` +
		`"installed_versions": ["26.12.0"], "current_version": "26.12.1", "pinned": false}], "casks": []}`})
	c.scan(now)
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
		fakemac.Formula("node", "26.12.0", fakemac.Vuln("CVE-2026-140001", "HIGH", "26.12.2"))}})
	c.scan(now.Add(time.Hour))
	c.mac.Respond("brew", "vulns --json", fakemac.Response{Err: "Error: OSV is unreachable", Code: 1})

	doc := c.scan(now.Add(2 * time.Hour))

	if vulns := c.snapshot()["brew"].(map[string]any)["vulns"]; vulns != nil {
		t.Fatalf("brew.vulns = %v, want it unread", vulns)
	}
	advisory := c.finding(doc, "brew-vuln:node:CVE-2026-140001")
	if advisory.CarriedFrom == nil || text(advisory.Formula.Upgrade) != "short-of-fix" {
		t.Errorf("advisory = carried from %q, upgrade %s; want carried, short-of-fix", text(advisory.CarriedFrom),
			text(advisory.Formula.Upgrade))
	}
	found := c.finding(doc, nodeFingerprint)
	fix := "brew upgrade node (26.12.0 to 26.12.1): not fixed by the upgrade"
	if found.CarriedFrom == nil || found.Fix != fix || text(found.Formula.Upgrade) != "short-of-fix" {
		t.Errorf("zero-wire finding = carried from %q, %q, %s; want carried, %q, short-of-fix", text(found.CarriedFrom),
			found.Fix, text(found.Formula.Upgrade), fix)
	}
}

func TestACarriedFindingWhoseVersionChangedOffersNoUpgrade(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	outdated := func(installed string) {
		c.mac.Respond("brew", "outdated --json=v2 --greedy", fakemac.Response{Out: `{"formulae": [{"name": "node", ` +
			`"installed_versions": ["` + installed + `"], "current_version": "26.12.2", "pinned": false}], "casks": []}`})
	}
	outdated("26.12.0")
	c.scan(now)
	before := c.findingIn(c.findingsJSON(), nodeFingerprint)["formula"].(map[string]any)
	if before["upgrade_to"] != "26.12.2" || before["upgrade"] == nil {
		t.Fatalf("first scan: formula %v; want an upgrade to 26.12.2", before)
	}
	if err := os.Remove(filepath.Join(c.data, "osv.json")); err != nil {
		t.Fatal(err)
	}
	c.mac.Respond("brew", "list --formula --versions", fakemac.Response{Out: "brotli 1.2.0\nnode 26.12.1\n" +
		"openjdk@21 27.0.1\nruby 4.0.10\n"})
	outdated("26.12.1")

	c.scanWith(now.Add(time.Hour), c.down("osv"))

	found := c.findingIn(c.findingsJSON(), nodeFingerprint)
	want := map[string]any{"name": "node", "version": "26.12.0", "fixed_versions": []any{"26.12.1"}, "upgrade_to": nil,
		"upgrade": nil}
	fix := "Carried from an earlier scan; node is 26.12.1 now, and this finding stays open until a check finds that " +
		"version fixed."
	if !reflect.DeepEqual(found["formula"], want) || found["fix"] != fix {
		t.Errorf("carried finding: formula %v, fix %q; want %v, %q", found["formula"], found["fix"], want, fix)
	}
}

// brew outdated names a cask from a tap in full; a cask is never the formula brew list names.
func TestAnOutdatedCaskOfTheFormulasNameIsNotItsUpgrade(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.mac.Respond("brew", "outdated --json=v2 --greedy", fakemac.Response{Out: `{"formulae": [], "casks": [{"name": ` +
		`"example/tap/node", "installed_versions": ["1.0"], "current_version": "1.1", "pinned": false}]}`})

	doc := c.scan(now)

	if fix := c.finding(doc, nodeFingerprint).Fix; fix != "Homebrew has no newer version of node yet. Remove it if you do not need it." {
		t.Errorf("fix = %q, want Homebrew to have no newer version of node", fix)
	}
}

// brew vulns names a formula from a tap in full, so only the part after its last slash names a formula brew list gives.
func TestAnAdvisoryOfAnotherFormulaWhoseNameEndsTheSameLeavesTheCheckToOSV(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
		fakemac.Formula("xnode", "1.0.0", fakemac.Vuln("CVE-2026-140001", "HIGH", "1.0.1"))}})

	doc := c.scan(now)

	want := []any{check("brotli", "1.2.0", "CVE-2026-140001", "unverified", nil, "no-bitnami-record"),
		check("node", "26.12.0", "CVE-2026-140001", "affected", "26.12.1", nil)}
	if got := checksIn(c.findingsJSON())["node2shell"]; !reflect.DeepEqual(got, want) {
		t.Errorf("node2shell checks = %v, want %v", got, want)
	}
	if found := c.finding(doc, nodeFingerprint); found.Status != "new" {
		t.Errorf("%s = %s, want new", nodeFingerprint, found.Status)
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

// Only proof settles a zero-wire finding: a check that says fixed, Homebrew gone, or brew list without the formula.
func TestAnAffectedFindingIsCarriedUntilACheckSaysFixedOrTheFormulaIsGone(t *testing.T) {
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
	changed := func(version string) string {
		return "Carried from an earlier scan; node is " + version + " now, and this finding stays open until a check " +
			"finds that version fixed."
	}
	steps := []struct {
		name     string
		prepare  func()
		feed     string
		resolved bool
		fix      string
	}{
		{"OSV down, the same version", forget, "osv", false,
			"Homebrew has no newer version of node yet. Remove it if you do not need it."},
		{"OSV down, an older version", func() { forget(); brewList("node 26.11.0\n") }, "osv", false, changed("26.11.0")},
		{"brew list failed", func() {
			forget()
			c.mac.Respond("brew", "list --formula --versions", fakemac.Response{Err: "Error: failed", Code: 1})
		}, "osv", false, "Homebrew has no newer version of node yet. Remove it if you do not need it."},
		{"Zero Wire gone", func() {
			brewList("node 26.12.0\n")
			if err := os.Remove(filepath.Join(c.data, "zero_wire.json")); err != nil {
				t.Fatal(err)
			}
		}, "zero-wire", false, "Homebrew has no newer version of node yet. Remove it if you do not need it."},
		{"OSV down, past the fix", func() { forget(); brewList("node 26.12.1\n") }, "osv", false, changed("26.12.1")},
		{"an open brew vulns advisory, past the fix", func() {
			c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
				fakemac.Formula("node", "26.12.1", fakemac.Vuln("CVE-2026-140001", "HIGH", "26.12.2"))}})
		}, "", false, changed("26.12.1")},
		{"node uninstalled", func() { brewList("") }, "", true, ""},
	}
	for i, step := range steps {
		step.prepare()
		endpoints := c.feeds
		if step.feed != "" {
			endpoints = c.down(step.feed)
		}

		doc := c.scanWith(now.Add(time.Duration(i+1)*time.Hour), endpoints)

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
		case !step.resolved && (found == nil || found.Status != "unchanged" || text(found.CarriedFrom) != "2026-11-20T09:00:00Z" ||
			found.Fix != step.fix):
			t.Errorf("%s: finding %+v; want it unchanged, carried from 2026-11-20T09:00:00Z, fix %q", step.name, found, step.fix)
		}
	}

	gone := newOSVCase(t)
	gone.scan(now)
	gone.mac.Sources.Brew = nil
	doc := gone.scan(now.Add(time.Hour))
	if len(doc.Resolved) != 1 || doc.Resolved[0].Fingerprint != nodeFingerprint {
		t.Errorf("with Homebrew gone, resolved = %+v; want %s", doc.Resolved, nodeFingerprint)
	}
}

// A record OSV answers for is never set aside for an older cached copy, which may still list the CVE.
func TestABitnamiRecordThatNoLongerListsTheCVEGivesNoVerdictFromTheCache(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.scan(now)
	c.mac.Respond("brew", "list --formula --versions", fakemac.Response{Out: "brotli 1.2.0\nnode 26.12.1\n" +
		"openjdk@21 27.0.1\nruby 4.0.10\n"})
	c.fixtures.OSV(osvBitnami("BIT-node-2026-140001", "CVE-2026-140999", "node", "introduced", "0", "fixed", "26.12.1"))

	doc := c.scan(now.Add(30 * time.Hour))

	want := []any{check("brotli", "1.2.0", "CVE-2026-140001", "unverified", nil, "no-bitnami-record"),
		check("node", "26.12.1", "CVE-2026-140001", "unverified", nil, "osv-unavailable")}
	if got := checksIn(c.findingsJSON())["node2shell"]; !reflect.DeepEqual(got, want) {
		t.Errorf("node2shell checks = %v, want %v", got, want)
	}
	if found := c.finding(doc, nodeFingerprint); found.Status != "unchanged" || len(doc.Resolved) != 0 {
		t.Errorf("finding %s, resolved %+v; want it carried, none resolved", found.Status, doc.Resolved)
	}
	fetchErr := "OSV's record BIT-node-2026-140001 does not list CVE-2026-140001"
	if doc.OSV.Status != "unavailable" || text(doc.OSV.Error) != fetchErr {
		t.Errorf("osv = %s, %q; want unavailable, %q", doc.OSV.Status, text(doc.OSV.Error), fetchErr)
	}
	line := "- OSV: unavailable for some checks. A lookup got no usable answer and no cached record stood in, so those " +
		"checks are unverified.\n"
	if report := c.read("report.md"); !strings.Contains(report, line) {
		t.Errorf("report lacks %q:\n%s", line, report)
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
	section := "## Resolved since the last scan\n\n- node: CVE-2026-140001 resolved (`" + nodeFingerprint + "`, was high)\n\n"
	if report := c.read("report.md"); !strings.Contains(report, section) {
		t.Errorf("report lacks %q:\n%s", section, report)
	}
}

func ptrTo(text string) *string { return &text }

func TestTheReportAndTheBriefSayEachChecksVerdict(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)

	doc := c.scan(now)

	report := c.read("report.md")
	section := "## Zero Wire briefings\n\n" +
		"Cloudflare Radar's briefings that share a CVE id with a finding, or whose tags name an app or formula here. " +
		"Each formula they name is checked against OSV's Bitnami version ranges for each of their CVE ids, and an affected " +
		"one is a finding. A possible match (an app, a cask, or a formula with no CVE id to check) is not a finding until " +
		"the versions are checked. Titles are quoted from Cloudflare Radar.\n\n" +
		"```text\n" +
		"https://radar.cloudflare.com/zero-wire/ruby2shell\nreviewed: 2026-11-19\nfindings: none\npossible match: none\n" +
		"check: fixed here per OSV's Bitnami record: ruby 4.0.10 is at or past 4.0.10 (CVE-2026-132825)\ntitle: ruby2shell\n\n" +
		"https://radar.cloudflare.com/zero-wire/node2shell\nreviewed: 2026-11-19\nfindings: " + nodeFingerprint + "\n" +
		"possible match: none\n" +
		"check: could not verify brotli (CVE-2026-140001): OSV has no Bitnami record of this formula for the CVE\n" +
		"check: affected: node 26.12.0 is below 26.12.1 (CVE-2026-140001)\ntitle: node2shell\n\n" +
		"https://radar.cloudflare.com/zero-wire/java4shell\nreviewed: 2026-11-19\nfindings: none\npossible match: none\n" +
		"check: could not verify openjdk@21 (CVE-2026-114938): the installed version is on the patch line of a Bitnami " +
		"build, which may hold the fix or not\ntitle: java4shell\n\n" +
		"https://radar.cloudflare.com/zero-wire/lua-flaw\nreviewed: 2026-11-19\nfindings: none\npossible match: none\n" +
		"check: could not verify lua (CVE-2026-150001): the installed version is unknown or not a plain dotted version\n" +
		"title: Lua flaw\n\n" +
		"https://radar.cloudflare.com/zero-wire/temurin-flaw\nreviewed: 2026-11-19\nfindings: none\n" +
		"possible match: formula:temurin\ntitle: Temurin flaw\n" +
		"```\n"
	start := strings.Index(report, "## Zero Wire briefings")
	if start < 0 || report[start:] != section {
		t.Errorf("report's Zero Wire section = %q, want %q", report[max(start, 0):], section)
	}
	if line := "- OSV: fresh.\n"; !strings.Contains(report, line) {
		t.Errorf("report lacks %q:\n%s", line, report)
	}

	markdown := c.markdown(doc, 0)
	want := "### Zero Wire\n\n" +
		"- [ruby2shell](https://radar.cloudflare.com/zero-wire/ruby2shell): fixed here per OSV's Bitnami record: ruby 4.0.10 " +
		"is at or past 4.0.10 " +
		"([CVE-2026-132825](https://nvd.nist.gov/vuln/detail/CVE-2026-132825)).\n" +
		"- [node2shell](https://radar.cloudflare.com/zero-wire/node2shell): " +
		"[CVE-2026-140001](https://nvd.nist.gov/vuln/detail/CVE-2026-140001) in node; could not verify brotli " +
		"([CVE-2026-140001](https://nvd.nist.gov/vuln/detail/CVE-2026-140001)): OSV has no Bitnami record of this formula for the CVE; " +
		"affected: node 26.12.0 is below 26.12.1 ([CVE-2026-140001](https://nvd.nist.gov/vuln/detail/CVE-2026-140001)).\n" +
		"- [java4shell](https://radar.cloudflare.com/zero-wire/java4shell): could not verify openjdk@21 " +
		"([CVE-2026-114938](https://nvd.nist.gov/vuln/detail/CVE-2026-114938)): the installed version is on the patch line of a Bitnami build, " +
		"which may hold the fix or not.\n" +
		"- [lua-flaw](https://radar.cloudflare.com/zero-wire/lua-flaw): could not verify lua " +
		"([CVE-2026-150001](https://nvd.nist.gov/vuln/detail/CVE-2026-150001)): the installed version is unknown or not a plain dotted version.\n" +
		"- [temurin-flaw](https://radar.cloudflare.com/zero-wire/temurin-flaw): possible match (matched on formula:temurin).\n\n"
	begin, end := strings.Index(markdown, "### Zero Wire"), strings.Index(markdown, "### Sources")
	if begin < 0 || end < begin || markdown[begin:end] != want {
		t.Errorf("brief's Zero Wire section =\n%s\nwant\n%s", markdown[max(begin, 0):max(end, 0)], want)
	}

	view := c.view(doc, 0)
	node := view["zero_wire"].(map[string]any)["briefings"].([]any)[1].(map[string]any)
	cve := map[string]any{"cve": "CVE-2026-140001", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-140001"}
	wantChecks := []any{
		map[string]any{"formula": "brotli", "installed": "1.2.0", "cve": cve, "verdict": "unverified", "fixed_in": nil,
			"reason": "no-bitnami-record", "reason_label": "OSV has no Bitnami record of this formula for the CVE",
			"record_age_hours": nil},
		map[string]any{"formula": "node", "installed": "26.12.0", "cve": cve, "verdict": "affected", "fixed_in": "26.12.1",
			"reason": nil, "reason_label": nil, "record_age_hours": nil},
	}
	if !reflect.DeepEqual(node["checks"], wantChecks) || !reflect.DeepEqual(node["possible_match"], []any{}) {
		t.Errorf("node2shell checks = %v, possible match %v; want %v, []", node["checks"], node["possible_match"], wantChecks)
	}
}

func TestTheReportSaysHowOSVStood(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	if err := os.WriteFile(filepath.Join(c.data, "osv.json"), []byte("["), 0o600); err != nil {
		t.Fatal(err)
	}
	c.scan(now)
	for _, line := range []string{"- OSV: fresh. Its cache osv.json was malformed, so every record was fetched again.\n",
		"- The failed fetches, with their errors:\n\n```text\nOSV: the cache osv.json is malformed: it is not valid JSON\n```\n"} {
		if report := c.read("report.md"); !strings.Contains(report, line) {
			t.Errorf("the report after a malformed osv.json lacks %q:\n%s", line, report)
		}
	}
	c.scan(now.Add(time.Minute))
	lines := []string{"- OSV: fresh.\n"}
	if report := c.read("report.md"); !strings.Contains(report, lines[0]) {
		t.Errorf("the fresh report lacks %q:\n%s", lines[0], report)
	}

	c.scanWith(now.Add(21*time.Hour), c.down("osv"))
	lines = append(lines, "- OSV: stale. A lookup failed; using records cached 21.0 h ago.\n",
		"- The failed fetches, with their errors:\n\n```text\nOSV: could not fetch "+
			"https://down.example/unreachable/CVE-2026-132825: connection refused\n```\n",
		"check: fixed here per OSV's Bitnami record: ruby 4.0.10 is at or past 4.0.10 (CVE-2026-132825), from a record "+
			"cached 21.0 h before the scan\n")
	stale := c.read("report.md")
	// With node's CVE record gone from osv.json, its lookup has no answer while the others use their old records.
	var cache map[string]map[string]any
	if err := json.Unmarshal([]byte(c.read("osv.json")), &cache); err != nil {
		t.Fatal(err)
	}
	delete(cache["records"], "CVE-2026-140001")
	if text, err := json.Marshal(cache); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(filepath.Join(c.data, "osv.json"), text, 0o600); err != nil {
		t.Fatal(err)
	}
	partly := c.scanWith(now.Add(21*time.Hour+30*time.Minute), c.down("osv"))
	partlyReport := c.read("report.md")
	for _, line := range []string{"- OSV: unavailable for some checks. A lookup got no usable answer and no cached record " +
		"stood in, so those checks are unverified. Other checks used records cached 21.5 h ago.\n",
		"check: fixed here per OSV's Bitnami record: ruby 4.0.10 is at or past 4.0.10 (CVE-2026-132825), from a record " +
			"cached 21.5 h before the scan\n",
		"check: could not verify node (CVE-2026-140001): OSV gave no usable answer and no cached record stood in\n"} {
		if !strings.Contains(partlyReport, line) {
			t.Errorf("the partly unavailable report lacks %q:\n%s", line, partlyReport)
		}
	}
	if line := "- [ruby2shell](https://radar.cloudflare.com/zero-wire/ruby2shell): fixed here per OSV's Bitnami record: " +
		"ruby 4.0.10 is at or past 4.0.10 ([CVE-2026-132825](https://nvd.nist.gov/vuln/detail/CVE-2026-132825)), from a " +
		"record cached 21.5 h before the scan.\n"; !strings.Contains(c.markdown(partly, 22), line) {
		t.Errorf("the brief lacks %q:\n%s", line, c.markdown(partly, 22))
	}
	ruby := c.view(partly, 22)["zero_wire"].(map[string]any)["briefings"].([]any)[0].(map[string]any)["checks"].([]any)[0]
	if age := ruby.(map[string]any)["record_age_hours"]; age != 21.5 {
		t.Errorf("ruby's check in brief --json has record_age_hours %v, want 21.5", age)
	}
	if err := os.Remove(filepath.Join(c.data, "osv.json")); err != nil {
		t.Fatal(err)
	}
	c.scanWith(now.Add(22*time.Hour), c.down("osv"))
	unavailable := c.read("report.md")
	c.mac.Respond("brew", "list --formula --versions", fakemac.Response{Out: "lua\n"})
	c.scan(now.Add(23 * time.Hour))
	notNeeded := c.read("report.md")

	for _, line := range lines[1:] {
		if !strings.Contains(stale, line) {
			t.Errorf("the stale report lacks %q:\n%s", line, stale)
		}
	}
	if line := "- OSV: unavailable for some checks. A lookup got no usable answer and no cached record stood in, so " +
		"those checks are unverified.\n"; !strings.Contains(unavailable, line) {
		t.Errorf("the unavailable report lacks %q:\n%s", line, unavailable)
	}
	if line := "- OSV: not needed; no Zero Wire briefing names a formula installed here at one plain version.\n"; !strings.Contains(notNeeded, line) {
		t.Errorf("the not-needed report lacks %q:\n%s", line, notNeeded)
	}
}

func TestTheSessionStartNoteNamesAnAffectedFormulaByItsFingerprintNeverItsBriefing(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.scan(now)

	note := c.note(now)

	if listed := newFindingsListed(t, note); listed != "zero-wire:CVE-2026-140001:node" {
		t.Errorf("new findings = %q, want zero-wire:CVE-2026-140001:node", listed)
	}
	if context := note.HookSpecificOutput.AdditionalContext; strings.Contains(context, "node2shell") {
		t.Errorf("the note names the briefing: %s", context)
	}
}
