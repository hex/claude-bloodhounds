// ABOUTME: Tests analysis rules on their own, with cases the scan tests do not drive: how far a Homebrew upgrade goes, an
// ABOUTME: advisory's fix and severity, brew vulns' coverage, a collector's coverage fix, and feed ages rounded as Python's round does.
package analyze

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/snapshot"
)

// scanMoment is when these tests' snapshots were taken and when their Homebrew last refreshed its list of versions.
var scanMoment = "2026-11-20T09:00:00Z"

// The cases of tests/test_collectors.py's test_the_fix_offers_an_upgrade_only_when_homebrew_has_a_newer_version: upgrading
// examplelib from 1.0.0 to 1.0.3.
func TestAnUpgradeReachesFallsShortOfOrLeavesUnverifiedAnAdvisorysFix(t *testing.T) {
	cases := []struct {
		fixed []string
		want  string
	}{
		{[]string{"1.0.1"}, "reaches-fix"},
		{[]string{"2.0.0"}, "short-of-fix"},
		{[]string{"0123456789abcdef0123456789abcdef01234567"}, "fix-unverified"},
		{[]string{"0.9.5", "1.0.5"}, "short-of-fix"},
		{[]string{"1.0.2", "1.1.5"}, "fix-unverified"},
		{[]string{}, "fix-unverified"},
		{[]string{"v1.0.3_1", "1.0.3.0"}, "reaches-fix"},
		{[]string{"18446744073709551617.0"}, "short-of-fix"},
	}
	for _, c := range cases {
		if got := upgradeReach("1.0.0", "1.0.3", c.fixed); got != c.want {
			t.Errorf("upgradeReach(1.0.0, 1.0.3, %q) = %s, want %s", c.fixed, got, c.want)
		}
	}
}

func TestTheFixOffersAnUpgradeOnlyWhenHomebrewHasANewerVersion(t *testing.T) {
	outdated := []snapshot.Outdated{
		{Name: "examplelib", Installed: "1.0.0", Current: "1.0.3"},
		{Name: "example/tap/otherlib", Installed: "2.0.0", Current: "2.0.5"},
		{Name: "pinnedlib", Installed: "3.0.0", Current: "3.0.4", Pinned: true},
		{Name: "caskthing", Installed: "1.0", Current: "2.0", Cask: true},
	}
	text := func(s *string) string {
		if s == nil {
			return "nil"
		}
		return *s
	}
	cases := []struct {
		outdated  []snapshot.Outdated
		name      string
		checkedAt string
		fix       string
		upgradeTo string
		upgrade   string
	}{
		{outdated, "examplelib", "installed", "brew upgrade examplelib (1.0.0 to 1.0.3): fixed by the upgrade", "1.0.3", "reaches-fix"},
		{outdated, "examplelib", "current", "brew upgrade examplelib (1.0.0 to 1.0.3): not fixed by the upgrade", "1.0.3", "short-of-fix"},
		{outdated, "pinnedlib", "installed", "pinnedlib is pinned at 3.0.0, so brew upgrade leaves it; Homebrew has 3.0.4. " +
			"Run `brew unpin pinnedlib` yourself if you mean to upgrade it.", "nil", "nil"},
		{outdated, "otherlib", "installed", "Homebrew has no newer version of otherlib yet. Remove it if you do not need it.", "nil", "nil"},
		{outdated, "caskthing", "installed", "Homebrew has no newer version of caskthing yet. Remove it if you do not need it.", "nil", "nil"},
		{[]snapshot.Outdated{}, "examplelib", "not rechecked", "Carried from an earlier scan; examplelib is not outdated now, so " +
			"recheck this advisory once brew vulns checks examplelib again.", "nil", "nil"},
		{nil, "examplelib", "installed", "Homebrew's list of outdated formulae could not be read: run `brew outdated examplelib` " +
			"to see whether it has a newer version.", "nil", "nil"},
	}
	for _, c := range cases {
		snap := snapshot.Snapshot{TakenAt: scanMoment, Brew: snapshot.Brew{Present: true, Outdated: c.outdated, UpdatedAt: &scanMoment}}
		fix, upgradeTo, upgrade := upgradeAdvice(snap, c.name, "1.0.0", []string{"1.0.1"}, c.checkedAt)
		if fix != c.fix || text(upgradeTo) != c.upgradeTo || text(upgrade) != c.upgrade {
			t.Errorf("upgradeAdvice(%s, %s) = %q, %s, %s; want %q, %s, %s", c.name, c.checkedAt, fix, text(upgradeTo),
				text(upgrade), c.fix, c.upgradeTo, c.upgrade)
		}
	}
}

func TestAFeedsAgeIsRoundedToOneDecimalOnTheFloatsBinaryValue(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	cases := []struct {
		before time.Duration
		want   float64
	}{
		{540 * time.Second, 0.1},  // 0.15 h is just below 0.15 in binary
		{900 * time.Second, 0.2},  // 0.25 h is a tie, which rounds to even
		{1260 * time.Second, 0.3}, // 0.35 h is just below 0.35 in binary
		{20 * time.Hour, 20.0},
	}
	for _, c := range cases {
		stamp := now.Add(-c.before).Format(snapshot.TimeFormat)
		if got := hoursSince(now, &stamp); got == nil || *got != c.want {
			t.Errorf("hoursSince(%s before) = %v, want %v", c.before, got, c.want)
		}
	}
	if got := hoursSince(now, nil); got != nil {
		t.Errorf("hoursSince(nil) = %v, want nil", *got)
	}
}

// analyze.py's brew_findings adds the coverage finding when brew vulns says it is incomplete or names any formula it did
// not check.
func TestBrewVulnsCoverageIsIncompleteWhenAnyFormulaWentUnchecked(t *testing.T) {
	cases := []struct {
		vulns snapshot.Vulns
		want  string
	}{
		{snapshot.Vulns{Complete: true}, "no finding"},
		{snapshot.Vulns{Complete: false}, "complete=false; 0 not checked: none listed."},
		{snapshot.Vulns{Complete: true, Skipped: []string{"skipped-one"}}, "complete=true; 1 not checked: skipped-one (skipped)."},
		{snapshot.Vulns{Complete: true, Unscanned: map[string]string{"tap-formula": "untrusted_tap"}},
			"complete=true; 1 not checked: tap-formula (untrusted_tap)."},
		{snapshot.Vulns{Complete: true, OutdatedWithoutSBOM: []string{"stalelib"}},
			"complete=true; 1 not checked: stalelib (installed version unknown)."},
	}
	for _, c := range cases {
		snap := snapshot.Snapshot{Brew: snapshot.Brew{Present: true, Outdated: []snapshot.Outdated{}, Vulns: &c.vulns}}
		got := "no finding"
		for _, found := range brewFindings(snap, nil, nil) {
			if found.Fingerprint == "coverage:brew-vulns-incomplete" {
				got = found.Evidence
			}
		}
		if got != c.want {
			t.Errorf("coverage for %+v = %q, want %q", c.vulns, got, c.want)
		}
	}
}

// analyze.py's brew_vuln_finding gives an advisory the highest EPSS score of its CVE ids that has one.
func TestAnAdvisoryTakesTheHighestEPSSScoreOfItsCVEIds(t *testing.T) {
	advisory := snapshot.Advisory{ID: "OSV-2099-1", Severity: "HIGH", Summary: "Synthetic advisory.",
		CVEs: []string{"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"}, FixedVersions: []string{}, FixCommits: []string{}}
	vulns := snapshot.Vulns{Complete: true, Findings: []snapshot.VulnFormula{
		{Formula: "examplelib", Version: "1.0.0", Vulnerabilities: []snapshot.Advisory{advisory}}}}
	scores := map[string]float64{"CVE-2099-0001": 0.1, "CVE-2099-0002": 0.4, "CVE-2099-0003": 0.2}

	found := brewFindings(snapshot.Snapshot{TakenAt: scanMoment, Brew: snapshot.Brew{Present: true, Outdated: []snapshot.Outdated{},
		Vulns: &vulns, UpdatedAt: &scanMoment}}, nil, scores)

	if len(found) != 1 || found[0].EPSS == nil || *found[0].EPSS != 0.4 {
		t.Errorf("brewFindings = %+v, want one finding with EPSS 0.4", found)
	}
}

// analyze.py's brew_vuln_finding rates an advisory by brew vulns' rating when a fix is published, and low when none is.
func TestAnAdvisorysSeverityFollowsItsRatingOnlyWhenAFixIsPublished(t *testing.T) {
	cases := []struct {
		rating    string
		fixed     []string
		published bool
		severity  string
		evidence  string
	}{
		{"CRITICAL", []string{"1.0.1"}, true, "high", "brew vulns rates it CRITICAL; fixed in 1.0.1."},
		{"HIGH", []string{"1.0.1"}, true, "high", "brew vulns rates it HIGH; fixed in 1.0.1."},
		{"MEDIUM", []string{"1.0.1"}, true, "medium", "brew vulns rates it MEDIUM; fixed in 1.0.1."},
		{"MODERATE", []string{"1.0.1"}, true, "medium", "brew vulns rates it MODERATE; fixed in 1.0.1."},
		{"LOW", []string{"1.0.1"}, true, "low", "brew vulns rates it LOW; fixed in 1.0.1."},
		{"UNKNOWN", []string{"1.0.1"}, true, "medium", "brew vulns rates it UNKNOWN; fixed in 1.0.1."},
		{"CRITICAL", []string{}, false, "low", "brew vulns rates it CRITICAL; no fixed version is published."},
		{"HIGH", []string{}, true, "high", "brew vulns rates it HIGH; a fix is published, in a form this report does not show."},
	}
	for _, c := range cases {
		advisory := snapshot.Advisory{ID: "CVE-2099-0601", Severity: c.rating, Summary: "Synthetic advisory.",
			CVEs: []string{"CVE-2099-0601"}, FixedVersions: c.fixed, FixCommits: []string{}, FixPublished: c.published}
		vulns := snapshot.Vulns{Complete: true, Findings: []snapshot.VulnFormula{
			{Formula: "examplelib", Version: "1.0.0", Vulnerabilities: []snapshot.Advisory{advisory}}}}
		found := brewFindings(snapshot.Snapshot{TakenAt: scanMoment, Brew: snapshot.Brew{Present: true, Outdated: []snapshot.Outdated{},
			Vulns: &vulns, UpdatedAt: &scanMoment}}, nil, nil)
		if len(found) != 1 {
			t.Fatalf("%s with fixes %q: %d findings, want 1", c.rating, c.fixed, len(found))
		}
		if found[0].Severity != c.severity || found[0].Evidence != c.evidence || !slices.Equal(found[0].CVEs, []string{"CVE-2099-0601"}) {
			t.Errorf("%s with fixes %q, published %t = %s, %q, cves %q; want %s, %q, [CVE-2099-0601]", c.rating, c.fixed, c.published,
				found[0].Severity, found[0].Evidence, found[0].CVEs, c.severity, c.evidence)
		}
	}
}

func TestACollectorThatOnlySkippedItemsGetsAPartialFindingAndAnyFailureMakesItFailed(t *testing.T) {
	snap := snapshot.Snapshot{Errors: []snapshot.CollectorError{
		{Collector: "apps", Message: "cannot list /Applications: permission denied"},
		{Collector: "brew.vulns", Message: "skipped an advisory id that is not PREFIX-id in A-Z a-z 0-9 . _ : -", Partial: true},
		{Collector: "brew.outdated", Message: "skipped examplelib: a version holds characters outside A-Z", Partial: true},
		{Collector: "brew.vulns", Message: "dropped the summary of CVE-2099-0901: it holds a control or invisible character",
			Partial: true},
		{Collector: "brew.outdated", Message: "brew outdated printed unexpected JSON: pinned of otherlib is \"yes\""},
		{Collector: "apps", Message: "unreadable Info.plist in: /Applications/Example.app", Partial: true},
	}}

	got := coverageFindings(snap, feeds.Status{})

	want := []Finding{
		{Fingerprint: "coverage:collector:apps", Kind: "coverage", Source: "coverage", Severity: "info",
			Title:    "Could not check apps",
			Evidence: "cannot list /Applications: permission denied unreadable Info.plist in: /Applications/Example.app",
			Fix:      "Rerun the scan. Until it succeeds, this part of the report is unknown, not clean.", CVEs: []string{},
			ZeroWire: []string{}},
		{Fingerprint: "coverage:collector:brew.outdated", Kind: "coverage", Source: "coverage", Severity: "info",
			Title: "Could not check brew.outdated",
			Evidence: "skipped examplelib: a version holds characters outside A-Z brew outdated printed unexpected JSON: " +
				"pinned of otherlib is \"yes\"",
			Fix: "Rerun the scan. Until it succeeds, this part of the report is unknown, not clean.", CVEs: []string{},
			ZeroWire: []string{}},
		{Fingerprint: "coverage:partial:brew.vulns", Kind: "coverage", Source: "coverage", Severity: "info",
			Title: "Checked brew.vulns but skipped some items",
			Evidence: "skipped an advisory id that is not PREFIX-id in A-Z a-z 0-9 . _ : - dropped the summary of " +
				"CVE-2099-0901: it holds a control or invisible character",
			Fix:  "report.md says under Coverage what the scan skipped or read in part as unknown. Check those items yourself; the rest of this part of the report is checked.",
			CVEs: []string{}, ZeroWire: []string{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("coverage findings =\n%+v\nwant\n%+v", got, want)
	}
}

func TestACoverageFindingSaysANewerScanIsNeededOnlyForAFormatItDoesNotReadYet(t *testing.T) {
	snap := snapshot.Snapshot{Errors: []snapshot.CollectorError{
		{Collector: "plugins", Message: "~/.claude/plugins/installed_plugins.json is malformed: its version is 3, not 2",
			UnsupportedFormat: true},
		{Collector: "listeners", Message: "lsof exited 1: lsof: permission denied"},
	}}

	got := coverageFindings(snap, feeds.Status{})

	want := []Finding{
		{Fingerprint: "coverage:collector:listeners", Kind: "coverage", Source: "coverage", Severity: "info",
			Title: "Could not check listeners", Evidence: "lsof exited 1: lsof: permission denied",
			Fix: "Rerun the scan. Until it succeeds, this part of the report is unknown, not clean.", CVEs: []string{},
			ZeroWire: []string{}},
		{Fingerprint: "coverage:collector:plugins", Kind: "coverage", Source: "coverage", Severity: "info",
			Title:    "Could not check plugins",
			Evidence: "~/.claude/plugins/installed_plugins.json is malformed: its version is 3, not 2",
			Fix: "The file's format is a version this scan does not read yet, so a newer bloodhounds is needed. Until " +
				"then this part of the report is unknown, not clean.", CVEs: []string{}, ZeroWire: []string{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("coverage findings =\n%+v\nwant\n%+v", got, want)
	}
}
