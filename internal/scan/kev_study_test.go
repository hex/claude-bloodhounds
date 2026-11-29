// ABOUTME: Tests the KEV entries a scan reports as new since the last scan saw the catalog, and what on this Mac each may
// ABOUTME: concern (tests/test_feeds.py, KevStudyTest).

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

// newEntry is a new KEV entry's id, whether it is a possible match, and what it matched on.
type newEntry struct {
	cve      string
	possible bool
	matched  []string
}

func newEntries(doc analyze.Doc) []newEntry {
	entries := []newEntry{}
	for _, e := range doc.NewKEV {
		entries = append(entries, newEntry{e.CVEID, e.PossibleMatch, e.MatchedOn})
	}
	return entries
}

func newIDs(doc analyze.Doc) []string {
	ids := []string{}
	for _, e := range doc.NewKEV {
		ids = append(ids, e.CVEID)
	}
	return ids
}

func TestNewEntriesSinceTheLastScanWithPossibleMatches(t *testing.T) {
	t.Parallel()
	c := newFeedCase(t)
	c.mac.AddApp("Widget Viewer", "com.widgetco.viewer", "9.0")
	c.fixtures.KEV(
		kevEntry("CVE-2099-0401", "WidgetCo", "Widget Viewer", "2026-11-19"),
		kevEntry("CVE-2099-0402", "Nobody", "Nothing Here", "2026-11-14"),
		kevEntry("CVE-2099-0403", "Examplelib Project", "examplelib", "2026-11-01"),
	)

	first := c.scan(now)

	if got, want := newEntries(first), []newEntry{
		{"CVE-2099-0401", true, []string{"app:Widget Viewer"}},
		{"CVE-2099-0402", false, []string{}},
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("first new_kev = %v, want %v", got, want)
	}
	if len(first.Findings) != 0 {
		t.Errorf("first findings = %q, want none", fingerprints(first))
	}
	want := "```text\n" +
		"CVE-2099-0401\nadded: 2026-11-19\npossible match: app:Widget Viewer\nvendor: WidgetCo\nproduct: Widget Viewer\n\n" +
		"CVE-2099-0402\nadded: 2026-11-14\npossible match: none\nvendor: Nobody\nproduct: Nothing Here\n" +
		"```\n"
	if report := c.read("report.md"); !strings.Contains(report, want) {
		t.Errorf("report lacks %q:\n%s", want, report)
	}

	c.fixtures.KEV(
		kevEntry("CVE-2099-0401", "WidgetCo", "Widget Viewer", "2026-11-19"),
		kevEntry("CVE-2099-0404", "Othersoft", "examplelib", "2026-11-19"),
		kevEntry("CVE-2099-0405", "Othersoft", "Other", "2026-11-21"),
	)
	second := c.scan(now.Add(24 * time.Hour))

	if got, want := newEntries(second), []newEntry{
		{"CVE-2099-0405", false, []string{}},
		{"CVE-2099-0404", true, []string{"formula:examplelib"}},
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("second new_kev = %v, want %v", got, want)
	}
	third := c.scan(now.Add(48 * time.Hour))
	if got := newEntries(third); len(got) != 0 {
		t.Errorf("third new_kev = %v, want none", got)
	}
}

func TestAPossibleMatchNeedsADistinctiveWholeWordAndAnAppleEntrySoftwareForThisMac(t *testing.T) {
	t.Parallel()
	c := newFeedCase(t)
	c.mac.Respond("brew", "list --formula --versions", fakemac.Response{Out: "bats-core 1.11.0\nexamplelib 1.0.0\n"})
	c.mac.AddApp("Widget Viewer", "com.widgetco.viewer", "9.0")
	c.mac.AddApp("Pages", "com.apple.iWork.Pages", "14.0")
	c.mac.AddApp("Numbers Helper", "com.example.numbers", "1.0")
	appleSoftware := "macOS, Safari, WebKit or Xcode (compare with this Mac's macOS version, its apps and pending updates)"
	c.fixtures.KEV(
		kevEntry("CVE-2099-0421", "Drupal", "Core", "2026-11-19"),
		kevEntry("CVE-2099-0422", "WidgetCo", "Viewer Server", "2026-11-19"),
		kevEntry("CVE-2099-0423", "Apple", "Multiple Products", "2026-11-19"),
		kevEntry("CVE-2099-0424", "Exa", "Web App", "2026-11-19"),
		kevEntry("CVE-2099-0425", "Examplelibs", "Tools", "2026-11-19"),
		kevEntry("CVE-2099-0426", "Apple", "iOS and iPadOS", "2026-11-19"),
		kevEntry("CVE-2099-0427", "Apple", "iOS, iPadOS, and watchOS", "2026-11-19"),
		kevEntry("CVE-2099-0428", "Apple", "Safari", "2026-11-19"),
		kevEntry("CVE-2099-0429", "Apple", "Pages", "2026-11-19"),
		kevEntry("CVE-2099-0430", "Apple", "Numbers", "2026-11-19"),
		kevEntry("CVE-2099-0431", "Apple", "OS X", "2026-11-19"),
		kevEntry("CVE-2099-0432", "Apple", "iOS, iPadOS, and macOS", "2026-11-19"),
	)

	doc := c.scan(now)

	if got, want := newEntries(doc), []newEntry{
		{"CVE-2099-0432", true, []string{appleSoftware}},
		{"CVE-2099-0431", true, []string{appleSoftware}},
		{"CVE-2099-0430", false, []string{}},
		{"CVE-2099-0429", true, []string{"app:Pages"}},
		{"CVE-2099-0428", true, []string{appleSoftware}},
		{"CVE-2099-0427", false, []string{}},
		{"CVE-2099-0426", false, []string{}},
		{"CVE-2099-0425", false, []string{}},
		{"CVE-2099-0424", false, []string{}},
		{"CVE-2099-0423", true, []string{appleSoftware}},
		{"CVE-2099-0422", true, []string{"app:Widget Viewer"}},
		{"CVE-2099-0421", false, []string{}},
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("new_kev =\n%v\nwant\n%v", got, want)
	}
}

func TestAnEntryDatedAfterTodayDoesNotHideTheEntriesAddedBeforeIt(t *testing.T) {
	t.Parallel()
	c := newFeedCase(t)
	c.fixtures.KEV(
		kevEntry("CVE-2099-0411", "Nobody", "Nothing Here", "2026-11-19"),
		kevEntry("CVE-2099-0412", "Nobody", "Nothing Here", "2026-12-25"),
	)
	first := c.scan(now)
	if got, want := newIDs(first), []string{"CVE-2099-0412", "CVE-2099-0411"}; !reflect.DeepEqual(got, want) {
		t.Errorf("first new_kev = %q, want %q", got, want)
	}

	c.fixtures.KEV(
		kevEntry("CVE-2099-0411", "Nobody", "Nothing Here", "2026-11-19"),
		kevEntry("CVE-2099-0412", "Nobody", "Nothing Here", "2026-12-25"),
		kevEntry("CVE-2099-0413", "Nobody", "Nothing Here", "2026-11-21"),
	)
	second := c.scan(now.Add(24 * time.Hour))
	third := c.scan(now.Add(48 * time.Hour))

	if got, want := newIDs(second), []string{"CVE-2099-0413"}; !reflect.DeepEqual(got, want) {
		t.Errorf("second new_kev = %q, want %q", got, want)
	}
	if got := newIDs(third); len(got) != 0 {
		t.Errorf("third new_kev = %q, want none", got)
	}
}
