// ABOUTME: Tests Cloudflare Radar's Zero Wire briefings in a scan: fetched, checked and cached like KEV, keeping only what
// ABOUTME: the scan uses, joined to findings by CVE id and matched to apps and formulae by tag (tests/test_zero_wire.py).

//go:build darwin

package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/fakemac"
)

func TestTheCacheKeepsSlugTitleCVEsTagsAndReviewDateAndNoProse(t *testing.T) {
	t.Parallel()
	c := newFeedCase(t)
	c.fixtures.ZeroWire(
		briefing("nginx2root", "nginx2root: nginx memory corruption", []string{"CVE-2099-0701", "CVE-2099-0702"},
			[]string{"nginx", "RCE"}, ""),
		briefing("emudhra-certificate-compromise", "eMudhra certificate compromise", []string{}, []string{"Certificates"},
			"2026-11-12"),
	)

	doc := c.scan(now)

	var cache any
	if err := json.Unmarshal([]byte(c.read("zero_wire.json")), &cache); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"fetched_at": "2026-11-20T09:00:00Z", "briefings": []any{
		map[string]any{"slug": "nginx2root", "title": "nginx2root: nginx memory corruption",
			"cves": []any{"CVE-2099-0701", "CVE-2099-0702"}, "tags": []any{"nginx", "RCE"}, "last_reviewed": "2026-11-19"},
		map[string]any{"slug": "emudhra-certificate-compromise", "title": "eMudhra certificate compromise",
			"cves": []any{}, "tags": []any{"Certificates"}, "last_reviewed": "2026-11-12"},
	}}
	if !reflect.DeepEqual(cache, want) {
		t.Errorf("zero_wire.json = %v, want %v", cache, want)
	}
	if doc.ZeroWire.Status != "fresh" || doc.ZeroWire.Entries == nil || *doc.ZeroWire.Entries != 2 || doc.ZeroWire.Error != nil {
		t.Errorf("zero_wire = %s, %v, %q; want fresh, 2, no error", doc.ZeroWire.Status, doc.ZeroWire.Entries,
			text(doc.ZeroWire.Error))
	}
}

func TestAFeedWithOneBadBriefingIsRejectedAndTheCacheKept(t *testing.T) {
	t.Parallel()
	c := newFeedCase(t)
	c.scan(now)
	good := briefing("good-one", "Good one", []string{"CVE-2099-0703"}, []string{"Example"}, "")
	moved := briefing("moved", "Moved", []string{}, []string{"Example"}, "")
	moved["url"] = "https://example.com/zero-wire/moved"
	manyCVEs := []string{}
	for n := range 101 {
		manyCVEs = append(manyCVEs, fmt.Sprintf("CVE-2099-%d", 1000+n))
	}
	rejected := []struct {
		item  map[string]any
		error string
	}{
		{with(good, "title", "Bell\u0007 in the title"), "Zero Wire item 0 (good-one) has an invalid title"},
		{briefing("Bad Slug", "Bad slug", []string{}, []string{"Example"}, ""), "Zero Wire item 0 has an invalid slug"},
		{moved, "Zero Wire item 0 (moved) has a url other than https://radar.cloudflare.com/zero-wire/moved"},
		{briefing("bad-cve", "Bad CVE", []string{"CVE-99-1"}, []string{"Example"}, ""), "Zero Wire item 0 (bad-cve) has an invalid CVE id"},
		{briefing("bad-tag", "Bad tag", []string{}, []string{"Tab\there"}, ""), "Zero Wire item 0 (bad-tag) has an invalid tag"},
		{briefing("bad-date", "Bad date", []string{}, []string{"Example"}, "2026-13-40"),
			"Zero Wire item 0 (bad-date) has an invalid last_reviewed"},
		{briefing("newline\n", "Newline", []string{}, []string{"Example"}, ""), "Zero Wire item 0 has an invalid slug"},
		{briefing("newline-cve", "Newline CVE", []string{"CVE-2099-0704\n"}, []string{"Example"}, ""),
			"Zero Wire item 0 (newline-cve) has an invalid CVE id"},
		{briefing("wide-cve", "Wide CVE", []string{"CVE-2099-\u0661\u0662\u0663\u0664"}, []string{"Example"}, ""),
			"Zero Wire item 0 (wide-cve) has an invalid CVE id"},
		{briefing("many-cves", "Many CVEs", manyCVEs, []string{"Example"}, ""), "Zero Wire item 0 (many-cves) has more than 100 CVE ids"},
		{with(good, "title", "Good \u202egnp.exe"), "Zero Wire item 0 (good-one) has an invalid title"},
		{briefing("bidi-tag", "Bidi tag", []string{}, []string{"Zero\u200bwidth"}, ""), "Zero Wire item 0 (bidi-tag) has an invalid tag"},
		{briefing("tag-chars", "Tag chars", []string{}, []string{"Acme\U000e0041\U000e0042"}, ""),
			"Zero Wire item 0 (tag-chars) has an invalid tag"},
		{with(good, "title", "Soft\u00adhyphen"), "Zero Wire item 0 (good-one) has an invalid title"},
		{with(good, "title", "Selector\ufe0f"), "Zero Wire item 0 (good-one) has an invalid title"},
		{with(good, "title", "Filler\u3164"), "Zero Wire item 0 (good-one) has an invalid title"},
		{good, "Zero Wire item 1 (good-one) repeats a slug"},
	}
	for i, r := range rejected {
		c.fixtures.ZeroWire(r.item, good)

		doc := c.scan(now.Add(time.Duration(21+i) * time.Hour))

		if doc.ZeroWire.Status != "stale" || text(doc.ZeroWire.Error) != r.error || doc.ZeroWire.Entries == nil ||
			*doc.ZeroWire.Entries != 1 {
			t.Errorf("%s: zero_wire = %s, %q, %v; want stale, the error, 1", r.error, doc.ZeroWire.Status,
				text(doc.ZeroWire.Error), doc.ZeroWire.Entries)
		}
		if line := "- Zero Wire: stale. The fetch failed; using the cache from 21.0 h ago.\n"; i == 0 &&
			!strings.Contains(c.read("report.md"), line) {
			t.Errorf("report lacks %q:\n%s", line, c.read("report.md"))
		}
	}
	c.fixtures.ZeroWire()
	doc := c.scan(now.Add(40 * time.Hour))
	if got, want := text(doc.ZeroWire.Error), "the Zero Wire feed has no briefings"; got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
	var many []map[string]any
	for n := range 201 {
		many = append(many, briefing(fmt.Sprintf("item-%d", n), "Item", []string{}, []string{"Example"}, ""))
	}
	c.fixtures.ZeroWire(many...)
	doc = c.scan(now.Add(41 * time.Hour))
	if got, want := text(doc.ZeroWire.Error), "the Zero Wire feed has more than 200 briefings"; got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
	c.fixtures.Respond("/zero-wire", strings.Repeat("[", 100000))
	doc = c.scan(now.Add(42 * time.Hour))
	if prefix := "https://feeds.example/zero-wire sent invalid JSON: "; doc.ZeroWire.Status != "stale" ||
		!strings.HasPrefix(text(doc.ZeroWire.Error), prefix) {
		t.Errorf("zero_wire = %s, %q; want stale, an error starting %q", doc.ZeroWire.Status, text(doc.ZeroWire.Error), prefix)
	}
}

func TestAMalformedZeroWireCacheCountsAsNone(t *testing.T) {
	t.Parallel()
	c := newFeedCase(t)
	c.fixtures.ZeroWire(briefing("good-one", "Good one", []string{}, []string{"Example"}, ""))
	c.scan(now)
	var cache map[string]any
	if err := json.Unmarshal([]byte(c.read("zero_wire.json")), &cache); err != nil {
		t.Fatal(err)
	}
	cache["briefings"].([]any)[0].(map[string]any)["title"] = "Good \u202egnp.exe"
	if err := os.WriteFile(filepath.Join(c.data, "zero_wire.json"), []byte(jsonOf(t, cache)), 0o600); err != nil {
		t.Fatal(err)
	}

	doc := c.scanWith(now.Add(time.Hour), c.down("zero-wire"))

	suffix := "; the cache zero_wire.json is malformed: Zero Wire item 0 (good-one) has an invalid title"
	if doc.ZeroWire.Status != "unavailable" || !strings.HasSuffix(text(doc.ZeroWire.Error), suffix) {
		t.Errorf("zero_wire = %s, %q; want unavailable, an error ending %q", doc.ZeroWire.Status, text(doc.ZeroWire.Error),
			suffix)
	}
}

func TestAZeroWireCacheYoungerThan20HoursIsNotRefetched(t *testing.T) {
	t.Parallel()
	c := newFeedCase(t)
	c.scan(now)
	cached := c.scan(now.Add(19 * time.Hour))
	cachedReport := c.read("report.md")
	refetched := c.scan(now.Add(21 * time.Hour))

	// The cache's one briefing shares no CVE id with a finding and names nothing here.
	if cached.ZeroWire.Entries == nil || *cached.ZeroWire.Entries != 1 {
		t.Errorf("entries at 19 h = %v, want 1", cached.ZeroWire.Entries)
	}
	if want := "## Zero Wire briefings\n\nNone concerns this Mac.\n"; !strings.HasSuffix(cachedReport, want) {
		t.Errorf("report at 19 h ends %q, want %q", cachedReport[max(0, len(cachedReport)-200):], want)
	}

	// Two fetches alone would also come from a limit under 19 h, refetching at 19 h and reading that cache at 21 h.
	if got := [2]string{text(cached.ZeroWire.FetchedAt), text(refetched.ZeroWire.FetchedAt)}; got !=
		[2]string{"2026-11-20T09:00:00Z", "2026-11-21T06:00:00Z"} {
		t.Errorf("fetched_at at 19 h and 21 h = %q, want 2026-11-20T09:00:00Z, 2026-11-21T06:00:00Z", got)
	}
	var fetched []string
	for _, path := range c.fixtures.Requested() {
		if strings.HasPrefix(path, "/zero-wire") {
			fetched = append(fetched, path)
		}
	}
	if want := []string{"/zero-wire", "/zero-wire"}; !reflect.DeepEqual(fetched, want) {
		t.Errorf("Zero Wire requests = %q, want %q", fetched, want)
	}
}

func TestAFailedFetchWithoutACacheLeavesZeroWireUnknown(t *testing.T) {
	t.Parallel()
	c := newFeedCase(t)

	doc := c.scanWith(now, c.down("zero-wire"))

	if doc.ZeroWire.Status != "unavailable" || doc.ZeroWire.Entries != nil || doc.ZeroWire.Briefings == nil ||
		len(doc.ZeroWire.Briefings) != 0 {
		t.Errorf("zero_wire = %s, %v, %v; want unavailable, no entries, an empty briefings list", doc.ZeroWire.Status,
			doc.ZeroWire.Entries, doc.ZeroWire.Briefings)
	}
	fetchErr := "could not fetch https://down.example/unreachable: connection refused"
	if got := text(doc.ZeroWire.Error); got != fetchErr {
		t.Errorf("error = %q, want %q", got, fetchErr)
	}
	report := c.read("report.md")
	for _, want := range []string{
		"- Zero Wire: unavailable. The fetch failed and there is no cache.\n",
		"- The failed fetches, with their errors:\n\n```text\nZero Wire: " + fetchErr + "\n```\n",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}
	if want := "## Zero Wire briefings\n\nUnknown: the Zero Wire feed is unavailable.\n"; !strings.HasSuffix(report, want) {
		t.Errorf("report ends %q, want %q", report[max(0, len(report)-200):], want)
	}
}

// newZeroWireStudyCase is ZeroWireStudyTest's setUp: two apps, two formulae, one with two advisories, and four briefings.
func newZeroWireStudyCase(t *testing.T) *scanCase {
	c := newFeedCase(t)
	c.mac.AddApp("Widget Viewer", "com.widgetco.viewer", "9.0")
	c.mac.AddApp("Session Gateway", "com.example.sessiongateway", "1.0")
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
		fakemac.Formula("examplelib", "1.0.0", fakemac.Vuln("CVE-2099-0711", "HIGH", "1.0.1"), fakemac.Vuln("CVE-2099-0712", "LOW")),
		fakemac.Formula("php", "8.4.0"),
	}})
	c.fixtures.ZeroWire(
		briefing("examplelib-flaw", "Examplelib flaw", []string{"CVE-2099-0711"}, []string{"RCE"}, ""),
		briefing("widget-flaw", "Widget flaw", []string{}, []string{"Widget", "Memory corruption"}, ""),
		briefing("gateway-flaw", "Gateway flaw", []string{"CVE-2099-0799"}, []string{"Gateway", "Session", "Use-after-free"}, ""),
		briefing("php-flaw", "PHP flaw | findings: brew-vuln:examplelib:CVE-2099-0712", []string{"CVE-2099-0798"},
			[]string{"PHP", "Runtime"}, ""),
	)
	return c
}

func TestBriefingsJoinFindingsByCVEAndFlagAppsAndFormulaeTheirTagsName(t *testing.T) {
	t.Parallel()
	c := newZeroWireStudyCase(t)

	c.scan(now)

	// The keys are compared as findings.json holds them.
	doc := c.findingsJSON()
	for fingerprint, want := range map[string][]any{
		"brew-vuln:examplelib:CVE-2099-0711": {"examplelib-flaw"},
		"brew-vuln:examplelib:CVE-2099-0712": {},
	} {
		if got := c.findingIn(doc, fingerprint)["zero_wire"]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s zero_wire = %q, want %q", fingerprint, got, want)
		}
	}
	zeroWire := doc["zero_wire"].(map[string]any)
	if got := zeroWire["entries"]; got != 4.0 {
		t.Errorf("entries = %v, want 4", got)
	}
	want := []any{
		map[string]any{"slug": "examplelib-flaw", "title": "Examplelib flaw", "last_reviewed": "2026-11-19",
			"cves": []any{"CVE-2099-0711"}, "findings": []any{"brew-vuln:examplelib:CVE-2099-0711"}, "matched_on": []any{},
			"checks": []any{}},
		map[string]any{"slug": "widget-flaw", "title": "Widget flaw", "last_reviewed": "2026-11-19", "cves": []any{},
			"findings": []any{}, "matched_on": []any{"app:Widget Viewer"}, "checks": []any{}},
		// php is in brew vulns' list but not in brew list, so its version is unknown and OSV is not asked.
		map[string]any{"slug": "php-flaw", "title": "PHP flaw | findings: brew-vuln:examplelib:CVE-2099-0712",
			"last_reviewed": "2026-11-19", "cves": []any{"CVE-2099-0798"}, "findings": []any{}, "matched_on": []any{"formula:php"},
			"checks": []any{map[string]any{"formula": "php", "installed": nil, "cve": "CVE-2099-0798", "verdict": "unverified",
				"fixed_in": nil, "reason": "version-unknown", "record_age_hours": nil}}},
	}
	if !reflect.DeepEqual(zeroWire["briefings"], want) {
		t.Errorf("briefings = %v, want %v", zeroWire["briefings"], want)
	}
	report := c.read("report.md")
	for _, want := range []string{
		"Fingerprint: brew-vuln:examplelib:CVE-2099-0711\nZero Wire: https://radar.cloudflare.com/zero-wire/examplelib-flaw\n",
		"Fingerprint: brew-vuln:examplelib:CVE-2099-0712\nSummary",
		"- Zero Wire: fresh, fetched 0.0 h ago, 4 briefings.\n",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}
	section := "## Zero Wire briefings\n\n" +
		"Cloudflare Radar's briefings that share a CVE id with a finding, or whose tags name an app or formula here. " +
		"Each formula they name is checked against OSV's Bitnami version ranges for each of their CVE ids, and an affected " +
		"one is a finding. A possible match (an app, a cask, or a formula with no CVE id to check) is not a finding until " +
		"the versions are checked. Titles are quoted from Cloudflare Radar.\n\n" +
		"```text\n" +
		"https://radar.cloudflare.com/zero-wire/examplelib-flaw\nreviewed: 2026-11-19\n" +
		"findings: brew-vuln:examplelib:CVE-2099-0711\npossible match: none\ntitle: Examplelib flaw\n\n" +
		"https://radar.cloudflare.com/zero-wire/widget-flaw\nreviewed: 2026-11-19\n" +
		"findings: none\npossible match: app:Widget Viewer\ntitle: Widget flaw\n\n" +
		"https://radar.cloudflare.com/zero-wire/php-flaw\nreviewed: 2026-11-19\n" +
		"findings: none\npossible match: none\n" +
		"check: could not verify php (CVE-2099-0798): the installed version is unknown or not a plain dotted version\n" +
		"title: PHP flaw | findings: brew-vuln:examplelib:CVE-2099-0712\n" +
		"```\n"
	start := strings.Index(report, "## Zero Wire briefings")
	if start < 0 || report[start:] != section {
		t.Errorf("report's Zero Wire section = %q, want %q", report[max(start, 0):], section)
	}
}

func TestATagNamesAFormulaOnlyByTheFormulasWholeName(t *testing.T) {
	t.Parallel()
	c := newZeroWireStudyCase(t)
	var formulae []map[string]any
	for _, name := range []string{"hashicorp/tap/terraform", "node", "openssl@3", "pam-reattach", "proxy", "ruby", "ruby-build"} {
		formulae = append(formulae, fakemac.Formula(name, "1.0.0"))
	}
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: formulae})
	// brew list names a formula from a tap by its short name, as brew vulns does not.
	c.mac.Respond("brew", "list --formula --versions", fakemac.Response{Out: "node 1.0.0\nopenssl@3 1.0.0\n" +
		"pam-reattach 1.0.0\nproxy 1.0.0\nruby 1.0.0\nruby-build 1.0.0\nterraform 1.0.0\n"})
	c.fixtures.ZeroWire(
		briefing("pam-flaw", "PAM flaw", []string{}, []string{"PAM", "SSH"}, ""),
		briefing("ruby-flaw", "Ruby flaw", []string{}, []string{"Build", "Ruby"}, ""),
		briefing("openssl-flaw", "OpenSSL flaw", []string{}, []string{"OpenSSL"}, ""),
		briefing("node-flaw", "Node flaw", []string{}, []string{"Node.js", "Brotli"}, ""),
		briefing("proxy-flaw", "Proxy flaw", []string{}, []string{"Reverse proxy"}, ""),
		briefing("terraform-flaw", "Terraform flaw", []string{}, []string{"Terraform"}, ""),
	)

	doc := c.scan(now)

	var got [][2]string
	for _, b := range doc.ZeroWire.Briefings {
		got = append(got, [2]string{b.Slug, strings.Join(b.MatchedOn, ", ")})
	}
	want := [][2]string{
		{"ruby-flaw", "formula:ruby"},
		{"openssl-flaw", "formula:openssl@3"},
		{"node-flaw", "formula:node"},
		{"terraform-flaw", "formula:terraform"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("(slug, matched_on) = %q, want %q", got, want)
	}
}

func TestAFindingNamesEachBriefingSharingItsCVEOnceEvenWhenCarried(t *testing.T) {
	t.Parallel()
	c := newZeroWireStudyCase(t)
	c.fixtures.ZeroWire(
		briefing("examplelib-flaw", "Examplelib flaw", []string{"CVE-2099-0711"}, []string{"RCE"}, ""),
		briefing("examplelib-exploited", "Examplelib exploited", []string{"CVE-2099-0711", "CVE-2099-0797"}, []string{"RCE"}, ""),
	)
	fingerprint := "brew-vuln:examplelib:CVE-2099-0711"
	pages := "Zero Wire: https://radar.cloudflare.com/zero-wire/examplelib-flaw, " +
		"https://radar.cloudflare.com/zero-wire/examplelib-exploited\n"
	c.scan(now)
	first, firstReport := c.findingIn(c.findingsJSON(), fingerprint), c.read("report.md")

	// brew vulns skips examplelib, so its advisories are carried, with the slugs the last scan gave them.
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{fakemac.Formula("php", "8.4.0")},
		Skipped: []string{"examplelib"}})
	c.scan(now.Add(time.Hour))
	carried, carriedReport := c.findingIn(c.findingsJSON(), fingerprint), c.read("report.md")

	want := []any{"examplelib-flaw", "examplelib-exploited"}
	if !reflect.DeepEqual(first["zero_wire"], want) || !reflect.DeepEqual(carried["zero_wire"], want) {
		t.Errorf("zero_wire = %q, then carried %q; want %q both times", first["zero_wire"], carried["zero_wire"], want)
	}
	if carried["carried_from"] != "2026-11-20T09:00:00Z" {
		t.Errorf("carried_from = %v, want 2026-11-20T09:00:00Z", carried["carried_from"])
	}
	for _, report := range []string{firstReport, carriedReport} {
		if !strings.Contains(report, "Fingerprint: "+fingerprint+"\n"+pages) {
			t.Errorf("report lacks %q after the fingerprint:\n%s", pages, report)
		}
	}
}
