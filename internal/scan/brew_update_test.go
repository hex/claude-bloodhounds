// ABOUTME: Tests what a scan says of a vulnerable formula brew outdated does not list, by when Homebrew last refreshed its
// ABOUTME: list of versions: nothing newer within a day of it, and to run brew update after longer or when unknown.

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
	nothingNewer   = "Homebrew has no newer version of otherlib yet. Remove it if you do not need it."
	refreshUnknown = "The scan could not tell when Homebrew last refreshed its list of versions, so it may have a newer " +
		"version of otherlib that this scan did not see. Run `brew update`, then scan again."
	examplelibUpgrade = "brew upgrade examplelib (1.0.0 to 1.0.3): fixed by the upgrade"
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

// updatedAt is brew.updated_at of the snapshot the last scan wrote; present is false when the snapshot lacks the key.
func (c *scanCase) updatedAt() (value any, present bool) {
	c.t.Helper()
	value, present = c.snapshot()["brew"].(map[string]any)["updated_at"]
	return value, present
}

func TestHomebrewHasNoNewerVersionOnlyWithinADayOfRefreshingItsVersions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		refreshed time.Duration
		updatedAt string
		fix       string
	}{
		{"a day ago", 24 * time.Hour, "2026-11-19T09:00:00Z", nothingNewer},
		{"a second over a day ago", 24*time.Hour + time.Second, "2026-11-19T08:59:59Z",
			"Homebrew last refreshed its list of versions 1 day ago, so it may have a newer version of otherlib that this " +
				"scan did not see. Run `brew update`, then scan again."},
		{"a second under 22 days ago", 22*24*time.Hour - time.Second, "2026-10-29T09:00:01Z",
			"Homebrew last refreshed its list of versions 21 days ago, so it may have a newer version of otherlib that this " +
				"scan did not see. Run `brew update`, then scan again."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newUpdateCase(t)
			c.mac.BrewRefreshedVersions(now.Add(-tc.refreshed))

			doc := c.scan(now)

			if got, _ := c.updatedAt(); got != tc.updatedAt {
				t.Errorf("updated_at = %v, want %s", got, tc.updatedAt)
			}
			if got, want := c.snapshot()["errors"], collectorErrors(); !reflect.DeepEqual(got, want) {
				t.Errorf("errors = %q, want none", got)
			}
			if fix := c.finding(doc, "brew-vuln:otherlib:CVE-2099-0108").Fix; fix != tc.fix {
				t.Errorf("otherlib fix = %q, want %q", fix, tc.fix)
			}
			listed := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0107")
			if listed.Fix != examplelibUpgrade || text(listed.Formula.UpgradeTo) != "1.0.3" {
				t.Errorf("examplelib = fix %q, upgrade_to %s; want %q, 1.0.3", listed.Fix, text(listed.Formula.UpgradeTo),
					examplelibUpgrade)
			}
			if want := []string{"coverage:kev-unavailable"}; !reflect.DeepEqual(coverageFingerprints(doc), want) {
				t.Errorf("coverage = %v, want %v", coverageFingerprints(doc), want)
			}
		})
	}
}

// Homebrew keeps the list beside its ETag and its unpacked payload, and keeps the list of an earlier macOS version until
// the next brew update.
func TestTheVersionsAreAsOldAsTheNewestPackagesFile(t *testing.T) {
	t.Parallel()
	c := newUpdateCase(t)
	c.mac.BrewRefreshedVersions(now.Add(-30 * 24 * time.Hour))
	c.mac.BrewVersionsFile("packages.arm64_sequoia.jws.json", now.Add(-2*time.Hour))
	for _, other := range []string{"packages.arm64_tahoe.jws.json.etag", "packages.arm64_tahoe.jws.json.etag.url",
		"packages.arm64_tahoe.jws.json.payload", "packages.arm64_tahoe.jws.json.payload.index", "executables.txt",
		"formula.arm64_tahoe.jws.json"} {
		c.mac.BrewVersionsFile(other, now.Add(-time.Hour))
	}
	if err := os.Mkdir(filepath.Join(c.mac.BrewVersionsFolder(), "packages.folder.jws.json"), 0o755); err != nil {
		t.Fatal(err)
	}

	doc := c.scan(now)

	if got, _ := c.updatedAt(); got != "2026-11-20T07:00:00Z" {
		t.Errorf("updated_at = %v, want 2026-11-20T07:00:00Z", got)
	}
	if fix := c.finding(doc, "brew-vuln:otherlib:CVE-2099-0108").Fix; fix != nothingNewer {
		t.Errorf("otherlib fix = %q, want %q", fix, nothingNewer)
	}
}

func TestVersionsTheScanCannotDateAreUnknownNotCurrent(t *testing.T) {
	t.Parallel()
	removeAll := func(path string) func(c *scanCase) {
		return func(c *scanCase) {
			if err := os.RemoveAll(filepath.Join(c.mac.Root, "brew-cache", path)); err != nil {
				c.t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		undo   func(c *scanCase)
		errors []any
	}{
		{"no packages file", removeAll("api/internal/packages.arm64_tahoe.jws.json"), collectorErrors()},
		{"only the files beside a packages file", func(c *scanCase) {
			removeAll("api/internal/packages.arm64_tahoe.jws.json")(c)
			c.mac.BrewVersionsFile("packages.arm64_tahoe.jws.json.payload", now)
			c.mac.BrewVersionsFile("packages.arm64_tahoe.jws.json.etag", now)
		}, collectorErrors()},
		{"no folder of downloads", removeAll("api"), collectorErrors()},
		{"a file where the folder of downloads belongs", func(c *scanCase) {
			removeAll("api/internal")(c)
			if err := os.WriteFile(c.mac.BrewVersionsFolder(), nil, 0o644); err != nil {
				c.t.Fatal(err)
			}
		}, collectorErrors("brew.updated_at", "cannot read when Homebrew last refreshed its list of versions: api/internal in "+
			"its cache: not a directory")},
		{"brew --cache fails", func(c *scanCase) {
			c.mac.Respond("brew", "--cache", fakemac.Response{Err: "Error: no cache", Code: 1})
		}, collectorErrors("brew.updated_at", "brew exited 1: Error: no cache")},
		{"brew --cache names no folder", func(c *scanCase) {
			c.mac.Respond("brew", "--cache", fakemac.Response{Out: "brew-cache\n"})
		}, collectorErrors("brew.updated_at", "brew --cache printed no absolute path")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newUpdateCase(t)
			tc.undo(c)

			doc := c.scan(now)

			if got, present := c.updatedAt(); got != nil || !present {
				t.Errorf("updated_at = %v, present %t; want null", got, present)
			}
			if got := c.snapshot()["errors"]; !reflect.DeepEqual(got, tc.errors) {
				t.Errorf("errors = %q, want %q", got, tc.errors)
			}
			if fix := c.finding(doc, "brew-vuln:otherlib:CVE-2099-0108").Fix; fix != refreshUnknown {
				t.Errorf("otherlib fix = %q, want %q", fix, refreshUnknown)
			}
			if fix := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0107").Fix; fix != examplelibUpgrade {
				t.Errorf("examplelib fix = %q, want %q", fix, examplelibUpgrade)
			}
			want := []string{"coverage:kev-unavailable"}
			if len(tc.errors) > 0 {
				want = []string{"coverage:collector:brew.updated_at", "coverage:kev-unavailable"}
			}
			if !reflect.DeepEqual(coverageFingerprints(doc), want) {
				t.Errorf("coverage = %v, want %v", coverageFingerprints(doc), want)
			}
		})
	}
}

func TestAZeroWireFindingAsksForBrewUpdateWhenTheVersionsAreOld(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.mac.BrewRefreshedVersions(now.Add(-3 * 24 * time.Hour))

	doc := c.scan(now)

	if got, want := c.finding(doc, nodeFingerprint).Fix, "Homebrew last refreshed its list of versions 3 days ago, so it may "+
		"have a newer version of node that this scan did not see. Run `brew update`, then scan again."; got != want {
		t.Errorf("fix = %q, want %q", got, want)
	}
}

// brew vulns did not recheck otherlib on the second scan, so its advisory is carried; Homebrew may still have a newer
// version than its list holds.
func TestACarriedAdvisoryAsksForBrewUpdateWhenTheVersionsAreOldOrUndated(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		list func(c *scanCase)
		fix  string
	}{
		{"an old list", func(c *scanCase) { c.mac.BrewRefreshedVersions(now.Add(-25 * time.Hour)) },
			"Homebrew last refreshed its list of versions 1 day ago, so it may have a newer version of otherlib that this " +
				"scan did not see. Run `brew update`, then scan again."},
		{"no list", func(c *scanCase) {
			if err := os.RemoveAll(c.mac.BrewVersionsFolder()); err != nil {
				c.t.Fatal(err)
			}
		}, refreshUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newUpdateCase(t)
			tc.list(c)
			c.scan(now)
			c.mac.BrewVulns(fakemac.VulnsReport{Skipped: []string{"otherlib"}})

			doc := c.scan(now.Add(time.Hour))

			carried := c.finding(doc, "brew-vuln:otherlib:CVE-2099-0108")
			if text(carried.CarriedFrom) != "2026-11-20T09:00:00Z" || carried.Fix != tc.fix {
				t.Errorf("otherlib = carried_from %s, fix %q; want 2026-11-20T09:00:00Z, %q", text(carried.CarriedFrom), carried.Fix,
					tc.fix)
			}
			lines := strings.Split(c.markdown(doc, 2), "\n")
			if want := "Homebrew may have a newer version of these; run `brew update`, then scan again: " +
				"[otherlib](https://formulae.brew.sh/formula/otherlib) 2.0.0 (1 high)."; !slices.Contains(lines, want) {
				t.Errorf("the brief lacks the line %q:\n%s", want, strings.Join(lines, "\n"))
			}
		})
	}
}

// OSV is down on the second scan, so the Zero Wire finding of node is carried.
func TestACarriedZeroWireFindingAsksForBrewUpdateWhenTheVersionsAreOld(t *testing.T) {
	t.Parallel()
	c := newOSVCase(t)
	c.mac.BrewRefreshedVersions(now.Add(-3 * 24 * time.Hour))
	c.scan(now)
	if err := os.Remove(filepath.Join(c.data, "osv.json")); err != nil {
		t.Fatal(err)
	}

	doc := c.scanWith(now.Add(time.Hour), c.down("osv"))

	carried := c.finding(doc, nodeFingerprint)
	if want := "Homebrew last refreshed its list of versions 3 days ago, so it may have a newer version of node that this " +
		"scan did not see. Run `brew update`, then scan again."; text(carried.CarriedFrom) != "2026-11-20T09:00:00Z" || carried.Fix != want {
		t.Errorf("node = carried_from %s, fix %q; want 2026-11-20T09:00:00Z, %q", text(carried.CarriedFrom), carried.Fix, want)
	}
}

func TestTheBriefListsFormulaeThatWaitForBrewUpdateApartFromThoseWithNothingNewer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		refreshed time.Duration
		line      string
	}{
		{"within a day", time.Hour, "Homebrew has no newer version yet, so these stay open: " +
			"[otherlib](https://formulae.brew.sh/formula/otherlib) 2.0.0 (1 high)."},
		{"three days ago", 3 * 24 * time.Hour, "Homebrew may have a newer version of these; run `brew update`, then scan " +
			"again: [otherlib](https://formulae.brew.sh/formula/otherlib) 2.0.0 (1 high)."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newUpdateCase(t)
			c.mac.BrewRefreshedVersions(now.Add(-tc.refreshed))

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
