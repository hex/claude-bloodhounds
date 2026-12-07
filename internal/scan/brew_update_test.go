// ABOUTME: Tests what a scan says of a vulnerable formula brew outdated does not list, by when Homebrew last checked for
// ABOUTME: updates: nothing newer after a check within a day, and to run brew update after an older or unknown one.

//go:build darwin

package scan

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/fakemac"
)

const (
	nothingNewer = "Homebrew has no newer version of otherlib yet. Remove it if you do not need it."
	checkUnknown = "The scan could not tell when Homebrew last checked for updates, so it may have a newer version of " +
		"otherlib that this scan did not see. Run `brew update`, then scan again."
	staleFingerprint = "coverage:brew-metadata-stale"
	staleTitle       = "Homebrew's list of versions may be out of date"
	staleFix         = "The scan never updates Homebrew, so it sees only the versions Homebrew knew of at its last check. " +
		"Run `brew update`, then scan again."
)

// newUpdateCase is a Mac whose examplelib and otherlib have one advisory each, with brew outdated listing only
// examplelib.
func newUpdateCase(t *testing.T) *scanCase {
	c := newScanCase(t)
	c.mac.Respond("brew", "outdated --json=v2 --greedy", fakemac.Response{Out: outdatedJSON(t,
		outdatedFormula("examplelib", "1.0.0", "1.0.3", false))})
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
		fakemac.Formula("examplelib", "1.0.0", fakemac.Vuln("CVE-2099-0107", "HIGH", "1.0.1")),
		fakemac.Formula("otherlib", "2.0.0", fakemac.Vuln("CVE-2099-0108", "HIGH", "2.0.1")),
	}})
	return c
}

func TestHomebrewHasNoNewerVersionOnlyAfterAnUpdateCheckWithinADay(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		checked   time.Duration
		updatedAt string
		fix       string
		evidence  string
	}{
		{"a day ago", 24 * time.Hour, "2026-11-19T09:00:00Z", nothingNewer, ""},
		{"a second over a day ago", 24*time.Hour + time.Second, "2026-11-19T08:59:59Z",
			"Homebrew last checked for updates 1 day ago, so it may have a newer version of otherlib that this scan did " +
				"not see. Run `brew update`, then scan again.",
			"Homebrew last checked for updates at 2026-11-19T08:59:59Z, 1 day before this scan."},
		{"a second under 22 days ago", 22*24*time.Hour - time.Second, "2026-10-29T09:00:01Z",
			"Homebrew last checked for updates 21 days ago, so it may have a newer version of otherlib that this scan did " +
				"not see. Run `brew update`, then scan again.",
			"Homebrew last checked for updates at 2026-10-29T09:00:01Z, 21 days before this scan."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newUpdateCase(t)
			c.mac.BrewCheckedForUpdates(now.Add(-tc.checked))

			doc := c.scan(now)

			snapshot := c.snapshot()
			if got := snapshot["brew"].(map[string]any)["updated_at"]; got != tc.updatedAt {
				t.Errorf("updated_at = %v, want %s", got, tc.updatedAt)
			}
			if got, want := snapshot["errors"], collectorErrors(); !reflect.DeepEqual(got, want) {
				t.Errorf("errors = %q, want none", got)
			}
			if fix := c.finding(doc, "brew-vuln:otherlib:CVE-2099-0108").Fix; fix != tc.fix {
				t.Errorf("otherlib fix = %q, want %q", fix, tc.fix)
			}
			listed := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0107")
			if want := "brew upgrade examplelib (1.0.0 to 1.0.3): fixed by the upgrade"; listed.Fix != want ||
				text(listed.Formula.UpgradeTo) != "1.0.3" {
				t.Errorf("examplelib = fix %q, upgrade_to %s; want %q, 1.0.3", listed.Fix, text(listed.Formula.UpgradeTo), want)
			}
			if tc.evidence == "" {
				if slices.Contains(fingerprints(doc), staleFingerprint) {
					t.Errorf("the scan has %s after an update check %s", staleFingerprint, tc.name)
				}
				return
			}
			stale := c.finding(doc, staleFingerprint)
			got := []string{stale.Kind, stale.Source, stale.Severity, stale.Title, stale.Evidence, stale.Fix}
			if want := []string{"coverage", "coverage", "info", staleTitle, tc.evidence, staleFix}; !reflect.DeepEqual(got, want) {
				t.Errorf("%s = %q, want %q", staleFingerprint, got, want)
			}
		})
	}
}

func TestAnUpdateCheckTheScanCannotDateIsUnknownNotRecent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		undo  func(c *scanCase)
		error string
	}{
		{"no FETCH_HEAD", func(c *scanCase) { c.mac.BrewNeverCheckedForUpdates() },
			"cannot read when Homebrew last checked for updates: .git/FETCH_HEAD in its folder: no such file or directory"},
		{"brew --repository fails", func(c *scanCase) {
			c.mac.Respond("brew", "--repository", fakemac.Response{Err: "Error: no repository", Code: 1})
		}, "brew exited 1: Error: no repository"},
		{"brew --repository names no folder", func(c *scanCase) {
			c.mac.Respond("brew", "--repository", fakemac.Response{Out: "homebrew\n"})
		}, "brew --repository printed no absolute path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newUpdateCase(t)
			tc.undo(c)

			doc := c.scan(now)

			snapshot := c.snapshot()
			if got, present := snapshot["brew"].(map[string]any)["updated_at"]; got != nil || !present {
				t.Errorf("updated_at = %v, present %t; want null", got, present)
			}
			if got, want := snapshot["errors"], collectorErrors("brew.updated_at", tc.error); !reflect.DeepEqual(got, want) {
				t.Errorf("errors = %q, want %q", got, want)
			}
			if fix := c.finding(doc, "brew-vuln:otherlib:CVE-2099-0108").Fix; fix != checkUnknown {
				t.Errorf("otherlib fix = %q, want %q", fix, checkUnknown)
			}
			if fix := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0107").Fix; fix != "brew upgrade examplelib (1.0.0 to 1.0.3): fixed by the upgrade" {
				t.Errorf("examplelib fix = %q, want the upgrade to 1.0.3", fix)
			}
			stale := c.finding(doc, staleFingerprint)
			got := []string{stale.Title, stale.Evidence, stale.Fix}
			if want := []string{staleTitle, "The scan could not tell when Homebrew last checked for updates.", staleFix}; !reflect.DeepEqual(got, want) {
				t.Errorf("%s = %q, want %q", staleFingerprint, got, want)
			}
			if want := []string{staleFingerprint, "coverage:collector:brew.updated_at", "coverage:kev-unavailable"}; !reflect.DeepEqual(coverageFingerprints(doc), want) {
				t.Errorf("coverage = %v, want %v", coverageFingerprints(doc), want)
			}
		})
	}
}

func TestAZeroWireFindingAsksForBrewUpdateAfterAnOldUpdateCheck(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.mac.BrewCheckedForUpdates(now.Add(-3 * 24 * time.Hour))

	doc := c.scan(now)

	if got, want := c.finding(doc, nodeFingerprint).Fix, "Homebrew last checked for updates 3 days ago, so it may have a newer "+
		"version of node that this scan did not see. Run `brew update`, then scan again."; got != want {
		t.Errorf("fix = %q, want %q", got, want)
	}
}

// brew vulns did not recheck otherlib on the second scan, so its advisory is carried; Homebrew may still have a newer
// version than it knew of at its old update check.
func TestACarriedAdvisoryAsksForBrewUpdateAfterAnOldUpdateCheck(t *testing.T) {
	t.Parallel()
	c := newUpdateCase(t)
	c.mac.BrewCheckedForUpdates(now.Add(-25 * time.Hour))
	c.scan(now)
	c.mac.BrewVulns(fakemac.VulnsReport{Skipped: []string{"otherlib"}})

	doc := c.scan(now.Add(time.Hour))

	carried := c.finding(doc, "brew-vuln:otherlib:CVE-2099-0108")
	if want := "Homebrew last checked for updates 1 day ago, so it may have a newer version of otherlib that this scan did " +
		"not see. Run `brew update`, then scan again."; text(carried.CarriedFrom) != "2026-11-20T09:00:00Z" || carried.Fix != want {
		t.Errorf("otherlib = carried_from %s, fix %q; want 2026-11-20T09:00:00Z, %q", text(carried.CarriedFrom), carried.Fix, want)
	}
	lines := strings.Split(c.markdown(doc, 2), "\n")
	if want := "Homebrew may have a newer version of these; run `brew update`, then scan again: " +
		"[otherlib](https://formulae.brew.sh/formula/otherlib) 2.0.0 (1 high)."; !slices.Contains(lines, want) {
		t.Errorf("the brief lacks the line %q:\n%s", want, strings.Join(lines, "\n"))
	}
}

// OSV is down on the second scan, so the Zero Wire finding of node is carried.
func TestACarriedZeroWireFindingAsksForBrewUpdateAfterAnOldUpdateCheck(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.mac.BrewCheckedForUpdates(now.Add(-3 * 24 * time.Hour))
	c.scan(now)
	if err := os.Remove(filepath.Join(c.data, "osv.json")); err != nil {
		t.Fatal(err)
	}

	doc := c.scanWith(now.Add(time.Hour), c.down("osv"))

	carried := c.finding(doc, nodeFingerprint)
	if want := "Homebrew last checked for updates 3 days ago, so it may have a newer version of node that this scan did not " +
		"see. Run `brew update`, then scan again."; text(carried.CarriedFrom) != "2026-11-20T09:00:00Z" || carried.Fix != want {
		t.Errorf("node = carried_from %s, fix %q; want 2026-11-20T09:00:00Z, %q", text(carried.CarriedFrom), carried.Fix, want)
	}
}

func TestTheBriefListsFormulaeThatWaitForBrewUpdateApartFromThoseWithNothingNewer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		checked time.Duration
		line    string
	}{
		{"within a day", time.Hour, "Homebrew has no newer version yet, so these stay open: " +
			"[otherlib](https://formulae.brew.sh/formula/otherlib) 2.0.0 (1 high)."},
		{"three days ago", 3 * 24 * time.Hour, "Homebrew may have a newer version of these; run `brew update`, then scan " +
			"again: [otherlib](https://formulae.brew.sh/formula/otherlib) 2.0.0 (1 high)."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newUpdateCase(t)
			c.mac.BrewCheckedForUpdates(now.Add(-tc.checked))

			lines := strings.Split(c.markdown(c.scan(now), 1), "\n")

			var waiting []string
			for _, line := range lines {
				if strings.Contains(line, "otherlib") {
					waiting = append(waiting, line)
				}
			}
			if want := []string{tc.line}; !reflect.DeepEqual(waiting, want) {
				t.Errorf("the brief's lines naming otherlib = %q, want %q", waiting, want)
			}
		})
	}
}
