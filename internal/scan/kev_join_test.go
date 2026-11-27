// ABOUTME: Tests that a formula advisory listed in KEV is critical whichever way its CVE id reaches the join, with its
// ABOUTME: EPSS score, and the report's rows and fenced advisories for it (tests/test_kev_join.py).

//go:build darwin

package scan

import (
	"reflect"
	"strings"
	"testing"

	"claude-bloodhounds/internal/fakemac"
)

const fence = "```"

// newKEVJoinCase is test_kev_join.py's setUp: two KEV entries, two EPSS scores, and two vulnerable formulae, one advisory
// in KEV by its id, one by an alias, and one in neither.
func newKEVJoinCase(t *testing.T) *scanCase {
	c := newFeedCase(t)
	c.fixtures.kev(
		kevEntry("CVE-2099-0001", "Examplesoft", "Examplelib", "2026-11-01"),
		kevEntry("CVE-2099-0002", "Othersoft", "Otherlib", "2026-11-01"),
	)
	c.fixtures.epss(map[string]float64{"CVE-2099-0001": 0.42, "CVE-2099-0003": 0.07})
	byAlias := fakemac.Vuln("OSV-2099-7", "MEDIUM")
	byAlias["aliases"] = []any{"GHSA-aaaa-bbbb-cccc", "CVE-2099-0002"}
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
		fakemac.Formula("examplelib", "1.0.0", fakemac.Vuln("CVE-2099-0001", "LOW")),
		fakemac.Formula("otherlib", "2.0.0", byAlias, fakemac.Vuln("CVE-2099-0003", "HIGH", "2.0.1")),
	}})
	return c
}

func TestAKEVCVEInAnInstalledFormulaIsCritical(t *testing.T) {
	t.Parallel()
	c := newKEVJoinCase(t)

	doc := c.scan(now)

	byID := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0001")
	if byID.Severity != "critical" || !byID.KEV || !reflect.DeepEqual(byID.CVEs, []string{"CVE-2099-0001"}) ||
		byID.EPSS == nil || *byID.EPSS != 0.42 {
		t.Errorf("by id = %s, %v, %v, %v; want critical, true, [CVE-2099-0001], 0.42", byID.Severity, byID.KEV, byID.CVEs,
			score(byID.EPSS))
	}
	byAlias := c.finding(doc, "brew-vuln:otherlib:OSV-2099-7")
	if byAlias.Severity != "critical" || !byAlias.KEV || !reflect.DeepEqual(byAlias.CVEs, []string{"CVE-2099-0002"}) ||
		byAlias.EPSS != nil {
		t.Errorf("by alias = %s, %v, %v, %v; want critical, true, [CVE-2099-0002], None", byAlias.Severity, byAlias.KEV,
			byAlias.CVEs, score(byAlias.EPSS))
	}
	control := c.finding(doc, "brew-vuln:otherlib:CVE-2099-0003")
	if control.Severity != "high" || control.KEV || control.EPSS == nil || *control.EPSS != 0.07 {
		t.Errorf("control = %s, %v, %v; want high, false, 0.07", control.Severity, control.KEV, score(control.EPSS))
	}
	if doc.KEV.Status != "fresh" {
		t.Errorf("kev status = %s, want fresh", doc.KEV.Status)
	}
}

func TestTheReportHasOneRowPerFormulaAndItsAdvisoriesFencedBeneath(t *testing.T) {
	t.Parallel()
	c := newKEVJoinCase(t)
	c.scan(now)

	report := c.read("report.md")

	newSection := report[strings.Index(report, "## New since the last scan"):strings.Index(report, "## Open findings")]
	wantNew := "## New since the last scan\n\n" +
		"| Severity | Finding | Fingerprint |\n| --- | --- | --- |\n" +
		"| critical | examplelib 1.0.0: 1 new advisory | under Homebrew advisories |\n" +
		"| critical | otherlib 2.0.0: 2 new advisories | under Homebrew advisories |\n\n"
	if newSection != wantNew {
		t.Errorf("new section =\n%s\nwant\n%s", newSection, wantNew)
	}
	if !strings.Contains(report, "## Open findings\n\nNone.\n\n## Homebrew advisories") {
		t.Errorf("report has open findings beside the advisories:\n%s", report)
	}
	section := report[strings.Index(report, "## Homebrew advisories"):strings.Index(report, "## Resolved since the last scan")]
	wantSection := strings.Join([]string{
		"## Homebrew advisories",
		"",
		"One row per formula with open advisories. Each formula's advisories follow the table, quoted from OSV as data.",
		"",
		"| Formula | Version | Advisories | Highest EPSS | KEV | Fix |",
		"| --- | --- | --- | --- | --- | --- |",
		"| examplelib | 1.0.0 | 1 critical | 0.420 | yes | Homebrew has no newer version of examplelib yet. Remove it if you do not need it. |",
		"| otherlib | 2.0.0 | 1 critical, 1 high | 0.070 | yes | Homebrew has no newer version of otherlib yet. Remove it if you do not need it. |",
		"",
		"### examplelib 1.0.0",
		"",
		fence + "text",
		"CVE-2099-0001: critical, new, KEV yes, EPSS 0.420",
		"brew vulns rates it LOW; no fixed version is published. CISA lists it as exploited in the wild (KEV).",
		"Fix: Homebrew has no newer version of examplelib yet. Remove it if you do not need it.",
		"Fingerprint: brew-vuln:examplelib:CVE-2099-0001",
		"Summary: Synthetic advisory.",
		fence,
		"",
		"### otherlib 2.0.0",
		"",
		fence + "text",
		"OSV-2099-7: critical, new, KEV yes, EPSS unknown",
		"brew vulns rates it MEDIUM; no fixed version is published. CISA lists it as exploited in the wild (KEV).",
		"Fix: Homebrew has no newer version of otherlib yet. Remove it if you do not need it.",
		"Fingerprint: brew-vuln:otherlib:OSV-2099-7",
		"Summary: Synthetic advisory.",
		"",
		"CVE-2099-0003: high, new, KEV no, EPSS 0.070",
		"brew vulns rates it HIGH; fixed in 2.0.1.",
		"Fix: Homebrew has no newer version of otherlib yet. Remove it if you do not need it.",
		"Fingerprint: brew-vuln:otherlib:CVE-2099-0003",
		"Summary: Synthetic advisory.",
		fence,
		"",
		"",
	}, "\n")
	if section != wantSection {
		t.Errorf("advisories section =\n%s\nwant\n%s", section, wantSection)
	}
}
