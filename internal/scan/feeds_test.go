// ABOUTME: Tests KEV and EPSS outages: a cached catalog is used and its age shown, a rejected catalog keeps the cache, a
// ABOUTME: malformed cache counts as none, and with no cache KEV is unknown (tests/test_feeds.py, KevOutageTest).

//go:build darwin

package scan

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/fakemac"
	"claude-bloodhounds/internal/feeds"
)

// newKEVOutageCase is KevOutageTest's setUp: one KEV entry, and one formula whose advisory it lists.
func newKEVOutageCase(t *testing.T) *scanCase {
	c := newFeedCase(t)
	c.fixtures.kev(kevEntry("CVE-2099-0301", "Examplesoft", "Examplelib", "2026-11-01"))
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
		fakemac.Formula("examplelib", "1.0.0", fakemac.Vuln("CVE-2099-0301", "LOW")),
	}})
	return c
}

// down are the case's feeds with the one named, kev or epss, at a URL that refuses every request.
func (c *scanCase) down(feed string) feeds.Endpoints {
	endpoints := c.feeds
	switch feed {
	case "kev":
		endpoints.KEV = downURL
	case "epss":
		endpoints.EPSS = downURL
	default:
		c.t.Fatalf("no feed %q to take down", feed)
	}
	return endpoints
}

func TestAFailedFetchUsesTheCacheAndReportsItsAge(t *testing.T) {
	t.Parallel()
	c := newKEVOutageCase(t)
	c.scan(now)

	doc := c.scanWith(now.Add(30*time.Hour), c.down("kev"))

	if doc.KEV.Status != "stale" || doc.KEV.AgeHours == nil || *doc.KEV.AgeHours != 30.0 ||
		text(doc.KEV.FetchedAt) != "2026-11-20T09:00:00Z" {
		t.Errorf("kev = %s, %v, %s; want stale, 30.0, 2026-11-20T09:00:00Z", doc.KEV.Status, doc.KEV.AgeHours,
			text(doc.KEV.FetchedAt))
	}
	if got := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0301").Severity; got != "critical" {
		t.Errorf("severity = %s, want critical", got)
	}
	report := c.read("report.md")
	if want := "- KEV catalog: stale. The fetch failed; using the cache from 30.0 h ago.\n"; !strings.Contains(report, want) {
		t.Errorf("report lacks %q:\n%s", want, report)
	}
	// Zero Wire is unreachable in these tests, so its failed fetch follows KEV's.
	want := "- The failed fetches, with their errors:\n\n```text\n" +
		"KEV catalog: could not fetch https://down.example/unreachable: connection refused\n" +
		"Zero Wire: could not fetch https://down.example/zero-wire: connection refused\n```\n"
	if !strings.Contains(report, want) {
		t.Errorf("report lacks %q:\n%s", want, report)
	}
	if got, want := text(doc.KEV.Error), "could not fetch https://down.example/unreachable: connection refused"; got != want {
		t.Errorf("kev error = %q, want %q", got, want)
	}
}

func TestACatalogWithAnImpossibleDateOrNoEntriesIsRejectedAndTheCacheKept(t *testing.T) {
	t.Parallel()
	c := newKEVOutageCase(t)
	c.scan(now)
	rejected := []struct {
		hours   time.Duration
		entries []map[string]any
		error   string
	}{
		{30, []map[string]any{kevEntry("CVE-2099-0302", "Examplesoft", "Examplelib", "9999-99-99")},
			"KEV entry 0 (CVE-2099-0302) has an invalid dateAdded"},
		{60, []map[string]any{}, "the KEV catalog has no entries"},
		{90, []map[string]any{kevEntry("CVE-2099-0303", "Example\nsoft", "Examplelib", "2026-11-01")},
			"every KEV entry holds a control or invisible character"},
	}
	for _, r := range rejected {
		c.fixtures.kev(r.entries...)

		doc := c.scan(now.Add(r.hours * time.Hour))

		if doc.KEV.Status != "stale" || text(doc.KEV.Error) != r.error || doc.KEV.Entries == nil || *doc.KEV.Entries != 1 {
			t.Errorf("%s: kev = %s, %q, %v; want stale, the error, 1", r.error, doc.KEV.Status, text(doc.KEV.Error), doc.KEV.Entries)
		}
		if got := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0301").Severity; got != "critical" {
			t.Errorf("%s: severity = %s, want critical", r.error, got)
		}
	}
}

func TestAnEntryWhoseTextHidesCharactersIsLeftOutAndNamed(t *testing.T) {
	t.Parallel()
	// A line break, a control, a direction mark, an unassigned, private-use or surrogate code point, a line or
	// paragraph separator, a variation selector, a Hangul filler and the other characters that draw nothing. Each is
	// written as JSON, since Go's strings cannot hold a lone surrogate.
	hidden := []string{`"Example\nsoft"`, `"Bell\u0007"`, `"Example\u061clib"`, `"Un\u0378assigned"`, `"Private\ue000"`,
		`"Half\ud800"`, `"Line\u2028"`, `"Para\u2029"`, `"Selector\ufe00"`, `"Selector\udb40\udd00"`,
		`"Selector\udb40\uddef"`, `"Filler\u115f"`, `"Filler\u1160"`, `"Filler\u3164"`, `"Filler\uffa0"`,
		`"Joiner\u034f"`, `"Khmer\u17b4"`, `"Khmer\u17b5"`, `"Braille\u2800"`, `"Object\ufffc"`, `"Wide\u3000space"`}
	leftOut := []string{}
	entries := []map[string]any{kevEntry("CVE-2099-0301", "Examplesoft", "Examplelib", "2026-11-01")}
	for n, product := range hidden {
		cve := fmt.Sprintf("CVE-2099-%d", 1000+n)
		leftOut = append(leftOut, cve)
		entry := kevEntry(cve, "Examplesoft", "", "2026-11-01")
		entry["product"] = json.RawMessage(product)
		entries = append(entries, entry)
	}
	c := newKEVOutageCase(t)
	c.fixtures.kev(entries...)
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{fakemac.Formula("examplelib", "1.0.0",
		fakemac.Vuln("CVE-2099-0301", "LOW"), fakemac.Vuln("CVE-2099-1000", "LOW"))}})

	fetched := c.scan(now)
	fetchedReport := c.read("report.md")
	cached := c.scan(now.Add(time.Hour))
	cachedReport := c.read("report.md")

	want := "- The KEV catalog had 21 entries whose vendor, product or name holds a control or invisible character. The " +
		"scan left them out: CVE-2099-1000, CVE-2099-1001, CVE-2099-1002, CVE-2099-1003, CVE-2099-1004, CVE-2099-1005, " +
		"CVE-2099-1006, CVE-2099-1007, CVE-2099-1008, CVE-2099-1009, CVE-2099-1010, CVE-2099-1011, CVE-2099-1012, " +
		"CVE-2099-1013, CVE-2099-1014, CVE-2099-1015, CVE-2099-1016, CVE-2099-1017, CVE-2099-1018, CVE-2099-1019 and 1 more.\n"
	for name, scan := range map[string]struct {
		doc    analyze.Doc
		report string
	}{"fetched": {fetched, fetchedReport}, "cached": {cached, cachedReport}} {
		doc := scan.doc
		if doc.KEV.Status != "fresh" || doc.KEV.Entries == nil || *doc.KEV.Entries != 1 || !reflect.DeepEqual(doc.KEV.LeftOut, leftOut) {
			t.Errorf("%s: kev = %s, %v, %q; want fresh, 1, %q", name, doc.KEV.Status, doc.KEV.Entries, doc.KEV.LeftOut, leftOut)
		}
		if got := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0301").Severity; got != "critical" {
			t.Errorf("%s: severity = %s, want critical", name, got)
		}
		left := c.finding(doc, "brew-vuln:examplelib:CVE-2099-1000")
		if left.Severity != "critical" || !left.KEV {
			t.Errorf("%s: left out = %s, %v; want critical, true", name, left.Severity, left.KEV)
		}
		if !strings.Contains(scan.report, want) {
			t.Errorf("%s: report lacks %q:\n%s", name, want, scan.report)
		}
	}
	if got := c.fixtures.requested(); !reflect.DeepEqual(got, []string{"/kev", "/epss", "/epss"}) {
		t.Errorf("requests = %q, want one for KEV, then the cache, and two for EPSS", got)
	}
}

func TestACacheYoungerThan20HoursIsNotFetchedAgain(t *testing.T) {
	t.Parallel()
	c := newKEVOutageCase(t)
	c.scan(now)
	c.scan(now.Add(19 * time.Hour))
	c.scan(now.Add(21 * time.Hour))

	var kev []string
	for _, path := range c.fixtures.requested() {
		if strings.HasPrefix(path, "/kev") {
			kev = append(kev, path)
		}
	}
	if !reflect.DeepEqual(kev, []string{"/kev", "/kev"}) {
		t.Errorf("KEV requests = %q, want two", kev)
	}
}

func TestAFailedFetchWithoutACacheLeavesKEVUnknown(t *testing.T) {
	t.Parallel()
	c := newKEVOutageCase(t)

	doc := c.scanWith(now, c.down("kev"))

	if doc.KEV.Status != "unavailable" || doc.KEV.Entries != nil {
		t.Errorf("kev = %s, %v; want unavailable, None", doc.KEV.Status, doc.KEV.Entries)
	}
	advisory := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0301")
	if advisory.Severity != "low" || advisory.KEV {
		t.Errorf("advisory = %s, %v; want low, false", advisory.Severity, advisory.KEV)
	}
	if got := c.finding(doc, "coverage:kev-unavailable").Severity; got != "info" {
		t.Errorf("coverage:kev-unavailable severity = %s, want info", got)
	}
	report := c.read("report.md")
	for _, want := range []string{"KEV status is unknown: no finding below can be marked as exploited in the wild.",
		"## New in KEV\n\nUnknown: the KEV catalog is unavailable."} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}
}

// jsonOf writes value as JSON, as Python's json.dumps does for the test's spoiled caches.
func jsonOf(t *testing.T, value any) string {
	t.Helper()
	text, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// with is a copy of fields with one field set, as Python's dict(fields, key=value) gives it.
func with(fields map[string]any, key string, value any) map[string]any {
	copied := maps.Clone(fields)
	copied[key] = value
	return copied
}

func TestAMalformedCacheCountsAsNone(t *testing.T) {
	t.Parallel()
	c := newKEVOutageCase(t)
	c.fixtures.epss(map[string]float64{"CVE-2099-0301": 0.25})
	c.scan(now)
	var kev map[string]any
	if err := json.Unmarshal([]byte(c.read("kev.json")), &kev); err != nil {
		t.Fatal(err)
	}
	entries := kev["entries"].([]any)
	spoiledEntry := with(entries[0].(map[string]any), "cveID", "CVE-2099-0399")
	spoiledEntry["vendorProject"] = "Example\nsoft"
	spoiled := []struct{ name, text, why string }{
		{"kev.json", jsonOf(t, with(kev, "entries", append(slices.Clone(entries), spoiledEntry))),
			"it holds an entry with a control or invisible character"},
		{"kev.json", jsonOf(t, with(kev, "entries", nil)), "the KEV catalog has no vulnerabilities list"},
		{"kev.json", jsonOf(t, with(kev, "left_out", []string{"CVE-99-1"})), "it has an invalid left_out list"},
		{"kev.json", jsonOf(t, with(kev, "fetched_at", "yesterday")), "it has an invalid fetched_at"},
		{"kev.json", "{", "it is not valid JSON"},
		{"kev.json", strings.Repeat("[", 100000), "it is not valid JSON"},
		{"kev.json", jsonOf(t, with(kev, "fetched_at", "2099-01-01T00:00:00Z")), "it has a fetched_at after the scan"},
		{"epss.json", `{"fetched_at": "2026-11-20T09:00:00Z", "scores": {"CVE-2099-0301": 7}}`,
			"an EPSS row has an epss that is not a number from 0 to 1"},
	}
	for i, s := range spoiled {
		if err := os.WriteFile(filepath.Join(c.data, s.name), []byte(s.text), 0o600); err != nil {
			t.Fatal(err)
		}
		feed := strings.TrimSuffix(s.name, ".json")

		doc := c.scanWith(now.Add(time.Duration(i+1)*time.Hour), c.down(feed))

		status, fetchErr := doc.KEV.Status, doc.KEV.Error
		if feed == "epss" {
			status, fetchErr = doc.EPSS.Status, doc.EPSS.Error
		}
		// The EPSS request asks for the scan's CVE ids in its query, which its error names.
		address := downURL
		if feed == "epss" {
			address += "?cve=CVE-2099-0301"
		}
		want := "could not fetch " + address + ": connection refused; the cache " + s.name + " is malformed: " + s.why
		if status != "unavailable" || text(fetchErr) != want {
			t.Errorf("%s: %s = %s, %q; want unavailable, %q", s.why, feed, status, text(fetchErr), want)
		}
	}

	doc := c.scan(now.Add(10 * time.Hour))

	if doc.KEV.Status != "fresh" || text(doc.KEV.FetchedAt) != "2026-11-20T17:00:00Z" {
		t.Errorf("kev = %s, %s; want fresh, 2026-11-20T17:00:00Z", doc.KEV.Status, text(doc.KEV.FetchedAt))
	}
	if got := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0301").Severity; got != "critical" {
		t.Errorf("severity = %s, want critical", got)
	}
}

func TestEPSSScoresThatAreNotNumbersFrom0To1FallBackToTheCache(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"true", "1" + strings.Repeat("0", 400), `"NaN"`, "1.5"} {
		t.Run(bad[:min(len(bad), 12)], func(t *testing.T) {
			t.Parallel()
			c := newKEVOutageCase(t)
			c.fixtures.epss(map[string]float64{"CVE-2099-0301": 0.25})
			c.scan(now)
			c.fixtures.respond("/epss", `{"status": "OK", "data": [{"cve": "CVE-2099-0301", "epss": `+bad+`, "percentile": "0.5"}]}`)

			doc := c.scan(now.Add(time.Hour))

			if doc.EPSS.Status != "stale" || text(doc.EPSS.FetchedAt) != "2026-11-20T09:00:00Z" ||
				text(doc.EPSS.Error) != "an EPSS row has an epss that is not a number from 0 to 1" {
				t.Errorf("epss = %s, %s, %q; want stale, 2026-11-20T09:00:00Z, the error", doc.EPSS.Status,
					text(doc.EPSS.FetchedAt), text(doc.EPSS.Error))
			}
			if got := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0301").EPSS; got == nil || *got != 0.25 {
				t.Errorf("epss score = %s, want 0.25", score(got))
			}
		})
	}
}

func TestAFailedEPSSFetchLeavesScoresUnknown(t *testing.T) {
	t.Parallel()
	c := newKEVOutageCase(t)

	doc := c.scanWith(now, c.down("epss"))

	if doc.EPSS.Status != "unavailable" {
		t.Errorf("epss status = %s, want unavailable", doc.EPSS.Status)
	}
	if got := c.finding(doc, "brew-vuln:examplelib:CVE-2099-0301").EPSS; got != nil {
		t.Errorf("epss score = %v, want None", *got)
	}
	report := c.read("report.md")
	for _, want := range []string{"- EPSS: unavailable. The fetch failed; every EPSS score is unknown.\n",
		"```text\nEPSS: could not fetch https://down.example/unreachable?cve=CVE-2099-0301: connection refused\n"} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}
}
