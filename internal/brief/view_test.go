// ABOUTME: Tests the brief of findings files the scan tests do not reach: ranking, links and lines the Python wrote for
// ABOUTME: a KEV or Zero Wire feed that is down, a formula listed with its own fix, shared CVEs, and the scan's age.
package brief

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/analyze"
)

// generated is readable's generated_at.
var generated = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

// loaded is text read back through Load.
func loaded(t *testing.T, text string) analyze.Doc {
	t.Helper()
	path := filepath.Join(t.TempDir(), "findings.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := Load(path)
	if err != nil {
		t.Fatalf("Load = %v", err)
	}
	return doc
}

// sourcesLine is the brief's last line before the report path.
const sourcesLine = "[CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · " +
	"[FIRST EPSS](https://www.first.org/epss/) · [OSV](https://osv.dev) · " +
	"[Apple security releases](https://support.apple.com/en-us/100100) · " +
	"[Cloudflare Radar Zero Wire](https://radar.cloudflare.com/zero-wire)"

// outdatedFinding is a brew-outdated finding with title.
func outdatedFinding(title string) map[string]any {
	return map[string]any{"fingerprint": "brew-outdated", "kind": "brew-outdated", "severity": "info", "kev": false,
		"epss": nil, "formula": nil, "title": title, "fix": "Upgrade formulae by name.", "cves": []any{},
		"zero_wire": []any{}, "status": "new"}
}

// Both feeds down, a formula with an upgrade_to of "" (which Python reads as no upgrade) and a fix of its own, a file
// holding the outdated finding twice (Python names the first), and a report under the home folder.
func TestTheBriefWithBothFeedsDownListsAFormulaWithItsOwnFix(t *testing.T) {
	doc := loaded(t, edited(t, func(doc map[string]any) {
		doc["kev"].(map[string]any)["status"] = "unavailable"
		doc["new_kev"] = []any{}
		doc["zero_wire"] = map[string]any{"status": "unavailable", "briefings": []any{}}
		finding(doc)["zero_wire"] = []any{}
		finding(doc)["formula"].(map[string]any)["upgrade_to"] = ""
		doc["findings"] = append(doc["findings"].([]any), outdatedFinding("1 Homebrew formulae and 0 casks are outdated"),
			outdatedFinding("2 Homebrew formulae and 1 casks are outdated"))
		doc["counts"].(map[string]any)["info"] = 2
		doc["report_path"] = "/Users/example/data/report.md"
	}))

	got := Markdown(Of(doc, generated.Add(time.Hour), "/Users/example/"))

	want := "## Security brief\n" +
		"\n" +
		"**1 high · 2 info open** · 1 new · 0 resolved · scanned 1 h ago\n" +
		"KEV catalog unavailable · EPSS fresh · Zero Wire unavailable\n" +
		"\n" +
		"### Homebrew advisories\n" +
		"\n" +
		"- [examplelib](https://formulae.brew.sh/formula/examplelib) 1.0.0 (1 high): brew upgrade examplelib\n" +
		"1 Homebrew formulae and 0 casks are outdated.\n" +
		"\n" +
		"### New in KEV\n" +
		"\n" +
		"Unknown: the KEV catalog is unavailable.\n" +
		"\n" +
		"### Zero Wire\n" +
		"\n" +
		"Unknown: the Zero Wire feed is unavailable.\n" +
		"\n" +
		"### Sources\n" +
		"\n" +
		sourcesLine + " · full report: `~/data/report.md`\n"
	if got != want {
		t.Errorf("brief =\n%s\nwant\n%s", got, want)
	}
}

// ranked holds two actions, the lower one in KEV; a formula with two advisories of one EPSS score, the worse one in KEV
// with ids of which the first fails the CVE check; a second formula sharing two CVE ids with it; a briefing that names
// one of those ids; and two new KEV entries, the one that may match with an id that fails the check.
const ranked = `{"schema": 3, "generated_at": "2026-11-20T09:00:00Z", "snapshot_taken_at": "2026-11-20T09:00:00Z",
	"report_path": "/data/report.md", "kev": {"status": "stale"}, "epss": {"status": "fresh"},
	"zero_wire": {"status": "fresh", "briefings": [{"slug": "examplelib-flaw", "title": "Examplelib flaw",
		"last_reviewed": "2026-11-19", "cves": ["CVE-2099-0711"], "findings": ["brew-vuln:examplelib:GHSA-aaaa-bbbb-cccc"],
		"matched_on": []}]},
	"counts": {"critical": 0, "high": 1, "medium": 2, "low": 2, "info": 0, "new": 4, "suppressed": 0, "resolved": 0},
	"findings": [
		{"fingerprint": "posture:firewall:off", "kind": "posture", "severity": "medium", "kev": false, "epss": null,
		 "formula": null, "title": "The application firewall | off", "fix": "Turn on the firewall.", "cves": [],
		 "zero_wire": [], "status": "new"},
		{"fingerprint": "os-update:macOS 27.0.1", "kind": "os-update", "severity": "low", "kev": true, "epss": null,
		 "formula": null, "title": "macOS 27.0.1 is available", "fix": "Install it.", "cves": [], "zero_wire": [],
		 "status": "unchanged"},
		{"fingerprint": "brew-vuln:examplelib:CVE-2099-0714", "kind": "brew-vuln", "severity": "low", "kev": false,
		 "epss": 0.5, "formula": {"name": "examplelib", "version": "1.0.0", "upgrade_to": "1.0.3", "upgrade": "short-of-fix"},
		 "title": "examplelib 1.0.0: CVE-2099-0714", "fix": "brew upgrade examplelib", "cves": ["CVE-2099-0714"],
		 "zero_wire": [], "status": "new"},
		{"fingerprint": "brew-vuln:examplelib:GHSA-aaaa-bbbb-cccc", "kind": "brew-vuln", "severity": "high", "kev": true,
		 "epss": 0.5, "formula": {"name": "examplelib", "version": "1.0.0", "upgrade_to": "1.0.3", "upgrade": "reaches-fix"},
		 "title": "examplelib 1.0.0: GHSA-aaaa-bbbb-cccc", "fix": "brew upgrade examplelib",
		 "cves": ["CVE-2099-0712)](https://evil.invalid", "CVE-2099-0711", "CVE-2099-0713"],
		 "zero_wire": ["examplelib-flaw"], "status": "new"},
		{"fingerprint": "brew-vuln:otherlib:GHSA-dddd-eeee-ffff", "kind": "brew-vuln", "severity": "medium", "kev": false,
		 "epss": null, "formula": {"name": "otherlib", "version": "2.0.0", "upgrade_to": null, "upgrade": null},
		 "title": "otherlib 2.0.0: GHSA-dddd-eeee-ffff",
		 "fix": "Homebrew has no newer version of otherlib yet. Remove it if you do not need it.",
		 "cves": ["CVE-2099-0711", "CVE-2099-0713"], "zero_wire": [], "status": "unchanged"}],
	"resolved": [],
	"new_kev": [
		{"cveID": "CVE-2099-0501)](https://evil.invalid", "dateAdded": "2026-11-19", "vendorProject": "Examplesoft",
		 "product": "examplelib", "vulnerabilityName": "Synthetic", "possible_match": true, "matched_on": ["formula:examplelib"]},
		{"cveID": "CVE-2099-0502", "dateAdded": "2026-11-19", "vendorProject": "Othersoft", "product": "otherthing",
		 "vulnerabilityName": "Synthetic", "possible_match": false, "matched_on": []}],
	"kev_watermark": null}`

func TestTheBriefRanksKEVFirstAndLinksOnlyCheckedIDs(t *testing.T) {
	doc := loaded(t, ranked)

	got := Markdown(Of(doc, generated.Add(time.Hour), "/Users/example"))

	want := "## Security brief\n" +
		"\n" +
		"**1 high · 2 medium · 2 low open** · 4 new · 0 resolved · scanned 1 h ago\n" +
		"KEV catalog stale · EPSS fresh · Zero Wire fresh\n" +
		"\n" +
		"### Fix first\n" +
		"\n" +
		"| Severity | Finding | Fix |\n" +
		"| --- | --- | --- |\n" +
		"| low | macOS 27.0.1 is available | Install it. [Apple security releases](https://support.apple.com/en-us/100100) |\n" +
		"| medium | The application firewall \\| off | Turn on the firewall. |\n" +
		"\n" +
		"### Homebrew advisories\n" +
		"\n" +
		"| Formula | Advisories | Top EPSS (one CVE) | In KEV | Upgrade |\n" +
		"| --- | --- | --- | --- | --- |\n" +
		"| [examplelib](https://formulae.brew.sh/formula/examplelib) 1.0.0 | 1 high, 1 low | 50.00%, " +
		"[CVE-2099-0711](https://nvd.nist.gov/vuln/detail/CVE-2099-0711) | yes | " +
		"to 1.0.3: 1 fixed by the upgrade, 1 not fixed by the upgrade |\n" +
		"\n" +
		"Homebrew has no newer version yet, so these stay open: [otherlib](https://formulae.brew.sh/formula/otherlib) 2.0.0 " +
		"(1 medium).\n" +
		"2 CVEs are in examplelib and otherlib: each is one vulnerability, listed once per formula.\n" +
		"\n" +
		"### New in KEV\n" +
		"\n" +
		"2 entries since the last scan; 1 possible match: CVE-2099-0501)](https://evil.invalid (matched on formula:examplelib).\n" +
		"\n" +
		"### Zero Wire\n" +
		"\n" +
		"- [examplelib-flaw](https://radar.cloudflare.com/zero-wire/examplelib-flaw): " +
		"[CVE-2099-0711](https://nvd.nist.gov/vuln/detail/CVE-2099-0711) in examplelib.\n" +
		"\n" +
		"### Sources\n" +
		"\n" +
		sourcesLine + " · full report: `/data/report.md`\n"
	if got != want {
		t.Errorf("brief =\n%s\nwant\n%s", got, want)
	}
}

func TestThePaneGetsTheFirstCheckedIDOfTheFirstTopScoreAndNoLinkForAnUncheckedOne(t *testing.T) {
	doc := loaded(t, ranked)

	text, err := json.Marshal(Of(doc, generated.Add(time.Hour), "/Users/example"))
	if err != nil {
		t.Fatal(err)
	}
	var view map[string]any
	if err := json.Unmarshal(text, &view); err != nil {
		t.Fatal(err)
	}

	cases := []struct{ key, want string }{
		{"homebrew", `[
			{"formula": "examplelib", "version": "1.0.0", "url": "https://formulae.brew.sh/formula/examplelib",
			 "severities": {"high": 1, "low": 1}, "worst": "high", "advisories": 2, "cves": 4, "kev": true,
			 "top_epss": {"score": 0.5, "cve": "CVE-2099-0711", "url": "https://nvd.nist.gov/vuln/detail/CVE-2099-0711"},
			 "upgrade_to": "1.0.3", "upgrade": "1 fixed by the upgrade, 1 not fixed by the upgrade", "fix": null,
			 "briefings": [{"label": "Examplelib flaw", "url": "https://radar.cloudflare.com/zero-wire/examplelib-flaw"}]},
			{"formula": "otherlib", "version": "2.0.0", "url": "https://formulae.brew.sh/formula/otherlib",
			 "severities": {"medium": 1}, "worst": "medium", "advisories": 1, "cves": 2, "kev": false, "top_epss": null,
			 "upgrade_to": null, "upgrade": null,
			 "fix": "Homebrew has no newer version of otherlib yet. Remove it if you do not need it.", "briefings": []}]`},
		{"new_kev", `{"count": 2, "matches": [{"cve": "CVE-2099-0501)](https://evil.invalid", "url": null,
			"vendor": "Examplesoft", "product": "examplelib", "matched_on": ["formula:examplelib"]}]}`},
	}
	for _, check := range cases {
		var want any
		if err := json.Unmarshal([]byte(check.want), &want); err != nil {
			t.Fatalf("%s: %v", check.key, err)
		}
		if !reflect.DeepEqual(view[check.key], want) {
			t.Errorf("%s =\n%v\nwant\n%v", check.key, view[check.key], want)
		}
	}
}

func TestTheNewInKEVLineSaysWhatTheScanFound(t *testing.T) {
	entry := func(possible bool) map[string]any {
		return map[string]any{"cveID": "CVE-2099-0501", "dateAdded": "2026-11-19", "vendorProject": "Examplesoft",
			"product": "examplething", "vulnerabilityName": "Synthetic", "possible_match": possible, "matched_on": []any{}}
	}
	cases := []struct {
		name   string
		kev    string
		newKEV []any
		want   string
	}{
		{"none with the catalog unavailable", "unavailable", []any{}, "Unknown: the KEV catalog is unavailable."},
		{"none", "fresh", []any{}, "None since the last scan."},
		{"one that matches nothing", "fresh", []any{entry(false)},
			"1 entry since the last scan; none matches an app or formula here."},
		{"two that match nothing", "stale", []any{entry(false), entry(false)},
			"2 entries since the last scan; none matches an app or formula here."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := loaded(t, edited(t, func(doc map[string]any) {
				doc["kev"].(map[string]any)["status"] = c.kev
				doc["new_kev"] = c.newKEV
			}))

			markdown := Markdown(Of(doc, generated, "/Users/example"))

			if want := "### New in KEV\n\n" + c.want + "\n\n### Zero Wire"; !strings.Contains(markdown, want) {
				t.Errorf("the brief has no section %q:\n%s", want, markdown)
			}
		})
	}
}

// coverageFinding is a coverage finding with fingerprint, title and fix.
func coverageFinding(fingerprint, title, fix string) map[string]any {
	return map[string]any{"fingerprint": fingerprint, "kind": "coverage", "source": "coverage", "severity": "info",
		"kev": false, "epss": nil, "formula": nil, "title": title, "fix": fix, "cves": []any{}, "zero_wire": []any{},
		"status": "new"}
}

// A check that ran and skipped some items is listed apart from what the scan could not check, a failed check and an
// incomplete brew vulns run, in the JSON and the Markdown.
func TestACheckThatSkippedSomeItemsIsListedApartFromWhatWasNotChecked(t *testing.T) {
	doc := loaded(t, edited(t, func(doc map[string]any) {
		doc["findings"] = append(doc["findings"].([]any),
			coverageFinding("coverage:brew-vulns-incomplete", "brew vulns did not check every formula", "Run brew vulns again."),
			coverageFinding("coverage:collector:brew.installed", "Could not check brew.installed", "Rerun the scan."),
			coverageFinding("coverage:partial:apps", "Checked apps but skipped some items", "Check those items yourself."))
		doc["counts"].(map[string]any)["info"] = 3
	}))

	b := Of(doc, generated, "/Users/example")

	text, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var view map[string]any
	if err := json.Unmarshal(text, &view); err != nil {
		t.Fatal(err)
	}
	unknown := []any{
		map[string]any{"title": "brew vulns did not check every formula", "fix": "Run brew vulns again."},
		map[string]any{"title": "Could not check brew.installed", "fix": "Rerun the scan."}}
	partial := []any{map[string]any{"title": "Checked apps but skipped some items", "fix": "Check those items yourself."}}
	if !reflect.DeepEqual(view["unknown"], unknown) || !reflect.DeepEqual(view["partial"], partial) {
		t.Errorf("unknown, partial = %v, %v; want %v, %v", view["unknown"], view["partial"], unknown, partial)
	}
	want := "### Not checked\n" +
		"\n" +
		"- brew vulns did not check every formula. Run brew vulns again.\n" +
		"- Could not check brew.installed. Rerun the scan.\n" +
		"\n" +
		"### Checked with gaps\n" +
		"\n" +
		"- Checked apps but skipped some items. Check those items yourself.\n" +
		"\n" +
		"### Sources\n"
	if markdown := Markdown(b); !strings.Contains(markdown, want) {
		t.Errorf("the brief has no sections\n%s\nin:\n%s", want, markdown)
	}
}

// Python's age is (now - generated_at).total_seconds() // 3600: whole hours rounded down, negative for a scan time
// after now, and stale from 26 h on.
func TestTheScanAgeIsWholeHoursRoundedDown(t *testing.T) {
	cases := []struct {
		name  string
		since string
		now   time.Time
		age   int64
		stale bool
	}{
		{"a second short of 26 h", "2026-11-20T09:00:00Z", generated.Add(26*time.Hour - time.Second), 25, false},
		{"26 h", "2026-11-20T09:00:00Z", generated.Add(26 * time.Hour), 26, true},
		{"a scan time 30 minutes ahead", "2026-11-20T09:00:00Z", generated.Add(-30 * time.Minute), -1, false},
		{"a scan in year 1", "0001-01-01T00:00:00Z", generated, 17758545, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := loaded(t, edited(t, func(doc map[string]any) { doc["generated_at"] = c.since }))

			b := Of(doc, c.now, "/Users/example")

			if b.AgeHours != c.age || b.Stale != c.stale {
				t.Errorf("age_hours, stale = %d, %v; want %d, %v", b.AgeHours, b.Stale, c.age, c.stale)
			}
		})
	}
}

// Load refuses such a severity and the scan writes none; Python's rank raised on it even for a finding alone.
func TestAFindingOfASeverityNoScanWritesPanics(t *testing.T) {
	doc := loaded(t, readable)
	doc.Findings[0].Severity = "severe"
	defer func() {
		want := "the finding brew-vuln:examplelib:CVE-2099-0711 has the severity severe, which no scan writes"
		if got := recover(); got != want {
			t.Errorf("Of panicked with %v, want %s", got, want)
		}
	}()

	Of(doc, generated, "/Users/example")
}
