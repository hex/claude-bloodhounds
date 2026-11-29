// ABOUTME: Tests what a KEV entry matches on this Mac, word by word, and which entries a scan reports as new: the first
// ABOUTME: scan's seven days and the watermark a later scan starts from. Values are worked from analyze.py's rules.
package analyze

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/snapshot"
)

var studyTime = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

// macWith is a snapshot with the apps, given as name and bundle id pairs, Homebrew's installed formulae, and the formulae
// brew vulns found.
func macWith(apps []string, installed, vulnerable []string) snapshot.Snapshot {
	snap := snapshot.Snapshot{Brew: snapshot.Brew{Present: true, Vulns: &snapshot.Vulns{Complete: true}}}
	for i := 0; i < len(apps); i += 2 {
		snap.Apps = append(snap.Apps, snapshot.App{Name: apps[i], BundleID: apps[i+1]})
	}
	for _, name := range installed {
		snap.Brew.Installed = append(snap.Brew.Installed, snapshot.Installed{Name: name})
	}
	for _, name := range vulnerable {
		snap.Brew.Vulns.Findings = append(snap.Brew.Vulns.Findings, snapshot.VulnFormula{Formula: name})
	}
	return snap
}

// sprockets are eleven apps whose names share the word sprocket.
func sprockets() []string {
	var apps []string
	for n := 1; n <= 11; n++ {
		apps = append(apps, fmt.Sprintf("Sprocket %d", n), fmt.Sprintf("com.example.sprocket%d", n))
	}
	return apps
}

func TestWhatAKEVEntryMatchesOnThisMac(t *testing.T) {
	apps := append([]string{"Pages", "com.apple.iWork.Pages", "Gadget", "com.widgetco.gadget", "Xample Viewer",
		"com.example.xample", "Acme Tool", "com.example.acmetool"}, sprockets()...)
	haystack := matchHaystack(macWith(apps, []string{"examplelib"}, []string{"vulnonly"}))
	appleSoftware := "macOS, Safari, WebKit or Xcode (compare with this Mac's macOS version, its apps and pending updates)"
	cases := []struct {
		vendor, product string
		want            []string
	}{
		// The bundle id's words count: widgetco is in Gadget's alone.
		{"WidgetCo", "Thing", []string{"app:Gadget"}},
		// Python lowers U+0130 to an i and a combining dot, which splits the word: xample is left.
		{"Nobody", "\u0130xample", []string{"app:Xample Viewer"}},
		// Four letters are enough.
		{"Acme", "Acme", []string{"app:Acme Tool"}},
		// Apple with spaces around it is Apple, so the apple in Pages' bundle id does not match an iOS entry.
		{" Apple ", "iOS", []string{}},
		// WebKitGTK is not WebKit: the Apple products match as whole words.
		{"Apple", "WebKitGTK", []string{}},
		{"Apple", "Safari and WebKit", []string{appleSoftware}},
		// Ten matches at most, in the snapshot's order.
		{"Nobody", "Sprocket", []string{"app:Sprocket 1", "app:Sprocket 2", "app:Sprocket 3", "app:Sprocket 4",
			"app:Sprocket 5", "app:Sprocket 6", "app:Sprocket 7", "app:Sprocket 8", "app:Sprocket 9", "app:Sprocket 10"}},
		// A formula brew vulns found counts, though Homebrew's list lacks it.
		{"Nobody", "vulnonly", []string{"formula:vulnonly"}},
		{"Nobody", "examplelib", []string{"formula:examplelib"}},
	}
	for _, c := range cases {
		got := matchedOn(feeds.Entry{VendorProject: c.vendor, Product: c.product}, haystack)

		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("matchedOn(%q, %q) = %q, want %q", c.vendor, c.product, got, c.want)
		}
	}
}

func entriesOf(dated ...string) feeds.KEV {
	catalog := &feeds.Catalog{}
	for i := 0; i < len(dated); i += 2 {
		catalog.Entries = append(catalog.Entries, feeds.Entry{CVEID: dated[i], DateAdded: dated[i+1]})
	}
	return feeds.KEV{Catalog: catalog}
}

func studiedIDs(study []NewKEVEntry) []string {
	ids := []string{}
	for _, entry := range study {
		ids = append(ids, entry.CVEID)
	}
	return ids
}

func TestTheFirstScanReportsTheEntriesOfTheLastSevenDays(t *testing.T) {
	kev := entriesOf("CVE-2099-0001", "2026-11-12", "CVE-2099-0002", "2026-11-13", "CVE-2099-0003", "2026-11-14")

	study, _ := kevStudy(kev, nil, macWith(nil, nil, nil), studyTime)

	if got, want := studiedIDs(study), []string{"CVE-2099-0003", "CVE-2099-0002"}; !reflect.DeepEqual(got, want) {
		t.Errorf("new entries = %q, want %q", got, want)
	}
}

// The watermark keeps the ids it saw on its date even when the catalog drops one, so an entry that comes back on that
// date is not new again.
func TestTheWatermarkKeepsTheIdsOfItsDateWhenTheCatalogDropsOne(t *testing.T) {
	previous := &Previous{KEVWatermark: &Watermark{Date: "2026-11-19", IDs: []string{"CVE-2099-0001", "CVE-2099-0002"}}}

	study, mark := kevStudy(entriesOf("CVE-2099-0001", "2026-11-19"), previous, macWith(nil, nil, nil), studyTime)

	want := &Watermark{Date: "2026-11-19", IDs: []string{"CVE-2099-0001", "CVE-2099-0002"}}
	if len(study) != 0 || !reflect.DeepEqual(mark, want) {
		t.Errorf("kevStudy = %q, %+v; want no new entries, %+v", studiedIDs(study), mark, want)
	}

	study, _ = kevStudy(entriesOf("CVE-2099-0001", "2026-11-19", "CVE-2099-0002", "2026-11-19"), &Previous{KEVWatermark: mark},
		macWith(nil, nil, nil), studyTime.Add(24*time.Hour))

	if len(study) != 0 {
		t.Errorf("new entries once CVE-2099-0002 is back = %q, want none", studiedIDs(study))
	}
}
