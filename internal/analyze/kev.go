// ABOUTME: Studies the KEV entries added since the last scan saw the catalog: what on this Mac each may concern, by a
// ABOUTME: distinctive word it shares with an app or formula here, and the watermark the next scan starts from.
package analyze

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/snapshot"
)

// firstRunKEVDays is how far back a scan with no watermark looks for new entries.
const firstRunKEVDays = 7

// matchesPerEntry is how many apps and formulae a possible match names at most.
const matchesPerEntry = 10

// distinctiveLength is the fewest letters a KEV vendor or product word needs to name something on this Mac.
const distinctiveLength = 4

// genericWords never name something on this Mac, whatever their length.
var genericWords = map[string]bool{
	"core": true, "server": true, "client": true, "app": true, "apps": true, "application": true, "applications": true,
	"web": true, "framework": true, "system": true, "systems": true, "platform": true, "service": true, "services": true,
	"suite": true, "series": true, "manager": true, "management": true, "tool": true, "tools": true, "library": true,
	"project": true, "product": true, "products": true, "multiple": true, "software": true, "plugin": true,
	"module": true, "edition": true, "enterprise": true, "desktop": true, "mobile": true, "cloud": true, "network": true,
	"data": true, "center": true, "open": true, "source": true, "utility": true, "utilities": true, "component": true,
	"components": true, "engine": true, "runtime": true, "agent": true, "http": true, "https": true, "internet": true,
}

// appleMacProducts are the words of the Apple products every Mac has. Multiple Products is Apple's name for an entry
// that spans its systems.
var appleMacProducts = []string{"macos", "os x", "safari", "webkit", "xcode", "multiple products"}

// appleMatch is what an Apple entry for software every Mac has matches.
const appleMatch = "macOS, Safari, WebKit or Xcode (compare with this Mac's macOS version, its apps and pending updates)"

var asciiWord = regexp.MustCompile(`[a-z0-9]+`)

// wordList is the runs of ASCII letters and digits in text once Python's str.lower() has lowered it. Python lowers
// U+0130 to an i and a combining dot, which ends the run where Go's lower case would continue it.
func wordList(text string) []string {
	return asciiWord.FindAllString(strings.ToLower(strings.ReplaceAll(text, "\u0130", "i\u0307")), -1)
}

func words(text string) map[string]bool {
	set := map[string]bool{}
	for _, word := range wordList(text) {
		set[word] = true
	}
	return set
}

// distinctive are the words of text long enough and specific enough to name something on this Mac.
func distinctive(text string) map[string]bool {
	set := map[string]bool{}
	for word := range words(text) {
		if len(word) >= distinctiveLength && !genericWords[word] {
			set[word] = true
		}
	}
	return set
}

func shareAWord(a, b map[string]bool) bool {
	for word := range a {
		if b[word] {
			return true
		}
	}
	return false
}

// haystackItem is an app or formula on this Mac, as "app:<name>" or "formula:<name>", with the words of its names and
// whether it is one of Apple's apps.
type haystackItem struct {
	label string
	words map[string]bool
	apple bool
}

// matchHaystack lists the apps in the snapshot's order, then the formulae and casks Homebrew lists and the formulae
// brew vulns found, by name.
func matchHaystack(snap snapshot.Snapshot) []haystackItem {
	var haystack []haystackItem
	for _, app := range snap.Apps {
		found := words(app.Name)
		for word := range words(app.BundleID) {
			found[word] = true
		}
		haystack = append(haystack, haystackItem{"app:" + app.Name, found, strings.HasPrefix(app.BundleID, "com.apple.")})
	}
	if !snap.Brew.Present {
		return haystack
	}
	var names []string
	for _, installed := range snap.Brew.Installed {
		names = append(names, installed.Name)
	}
	// brew list names a formula from a tap by its short name, brew vulns in full; the formula goes by brew list's name.
	if snap.Brew.Vulns != nil {
		for _, item := range snap.Brew.Vulns.Findings {
			if !slices.ContainsFunc(snap.Brew.Installed, func(installed snapshot.Installed) bool {
				return namesFormula(item.Formula, installed.Name)
			}) {
				names = append(names, item.Formula)
			}
		}
	}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		haystack = append(haystack, haystackItem{"formula:" + name, words(name), false})
	}
	return haystack
}

// matchedOn is what on this Mac shares a distinctive whole word with the entry's vendor or product, at most
// matchesPerEntry of them. Apple's words are in every Apple bundle id, so an Apple entry matches on its product alone:
// one that names macOS (or OS X), Safari, WebKit, Xcode or Multiple Products is appleMatch, one that names an Apple app
// installed here is that app, and one for iOS, iPadOS or watchOS alone matches nothing.
func matchedOn(entry feeds.Entry, haystack []haystackItem) []string {
	hits := []string{}
	// Only Apple in ASCII letters of either case lowers to "apple", in Python's lower case and in Go's.
	isApple := strings.ToLower(pyvalue.Strip(entry.VendorProject)) == "apple"
	wanted := distinctive(entry.Product)
	if isApple {
		product := " " + strings.Join(wordList(entry.Product), " ") + " "
		for _, name := range appleMacProducts {
			if strings.Contains(product, " "+name+" ") {
				return []string{appleMatch}
			}
		}
	} else {
		for word := range distinctive(entry.VendorProject) {
			wanted[word] = true
		}
	}
	for _, item := range haystack {
		if (item.apple || !isApple) && shareAWord(wanted, item.words) && len(hits) < matchesPerEntry {
			hits = append(hits, item.label)
		}
	}
	return hits
}

// kevStudy returns the entries added since the last scan saw the catalog, newest first, with what each may concern, and
// the watermark for the next scan. dateAdded has no time of day, so the watermark is a date and the ids seen on or after
// it. The date never passes today, so an entry dated in the future cannot hide the entries added before it. With no
// catalog nothing is new and the last scan's watermark stands.
func kevStudy(kev feeds.KEV, previous *Previous, snap snapshot.Snapshot, now time.Time) ([]NewKEVEntry, *Watermark) {
	var mark *Watermark
	if previous != nil {
		mark = previous.KEVWatermark
	}
	if kev.Catalog == nil {
		return []NewKEVEntry{}, mark
	}
	entries := kev.Catalog.Entries
	var added []feeds.Entry
	if mark == nil {
		since := now.UTC().Add(-firstRunKEVDays * 24 * time.Hour).Format(time.DateOnly)
		for _, entry := range entries {
			if entry.DateAdded >= since {
				added = append(added, entry)
			}
		}
	} else {
		for _, entry := range entries {
			if entry.DateAdded >= mark.Date && !slices.Contains(mark.IDs, entry.CVEID) {
				added = append(added, entry)
			}
		}
	}
	date := slices.MaxFunc(entries, func(a, b feeds.Entry) int { return cmp.Compare(a.DateAdded, b.DateAdded) }).DateAdded
	date = min(date, now.UTC().Format(time.DateOnly))
	var ids []string
	if mark != nil && mark.Date >= date {
		date, ids = mark.Date, slices.Clone(mark.IDs)
	}
	for _, entry := range entries {
		if entry.DateAdded >= date {
			ids = append(ids, entry.CVEID)
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if ids == nil {
		ids = []string{}
	}
	slices.SortStableFunc(added, func(a, b feeds.Entry) int {
		return cmp.Or(cmp.Compare(b.DateAdded, a.DateAdded), cmp.Compare(b.CVEID, a.CVEID))
	})
	haystack := matchHaystack(snap)
	study := []NewKEVEntry{}
	for _, entry := range added {
		hits := matchedOn(entry, haystack)
		study = append(study, NewKEVEntry{CVEID: entry.CVEID, DateAdded: entry.DateAdded, VendorProject: entry.VendorProject,
			Product: entry.Product, VulnerabilityName: entry.VulnerabilityName, PossibleMatch: len(hits) > 0, MatchedOn: hits})
	}
	return study, &Watermark{Date: date, IDs: ids}
}
