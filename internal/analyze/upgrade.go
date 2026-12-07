// ABOUTME: How far upgrading a vulnerable formula to Homebrew's newer version goes for one advisory, and the fix the
// ABOUTME: finding offers: the upgrade, or why there is none.
package analyze

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"claude-bloodhounds/internal/snapshot"
)

// The keys a finding stores in formula.upgrade, and the words the report, the session note and the brief use for them.
const (
	reachesFix    = "reaches-fix"
	shortOfFix    = "short-of-fix"
	fixUnverified = "fix-unverified"
)

// UpgradeLabels gives each upgrade key its words, in the order counts of them are listed.
var UpgradeLabels = []struct{ Key, Label string }{
	{reachesFix, "fixed by the upgrade"},
	{shortOfFix, "not fixed by the upgrade"},
	{fixUnverified, "fix unverified"},
}

// UpgradeCounts says how many of a formula's advisories each upgrade label covers, as "2 fixed by the upgrade, 1 fix
// unverified".
func UpgradeCounts(group []Finding) string {
	var parts []string
	for _, label := range UpgradeLabels {
		count := 0
		for _, item := range group {
			if item.Formula.Upgrade != nil && *item.Formula.Upgrade == label.Key {
				count++
			}
		}
		if count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", count, label.Label))
		}
	}
	return strings.Join(parts, ", ")
}

func upgradeLabel(key string) string {
	for _, label := range UpgradeLabels {
		if label.Key == key {
			return label.Label
		}
	}
	panic("unknown upgrade key " + key)
}

// Which version brew vulns checked an advisory against: the installed one, Homebrew's current one because brew vulns
// could not tell the installed one (outdated_without_sbom), or none this run, for a carried advisory.
const (
	checkedAtInstalled = "installed"
	checkedAtCurrent   = "current"
	notRecheckedHere   = "not rechecked"
)

var plainVersion = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+)*)(?:_[0-9]+)?$`)

// versionKey is a plain dotted version's numbers, without a leading v, Homebrew's _N revision, leading zeros or trailing
// zero parts, kept as digit strings so no part can overflow; ok is false for any other form, such as a pre-release.
func versionKey(text string) (key []string, ok bool) {
	match := plainVersion.FindStringSubmatch(text)
	if match == nil {
		return nil, false
	}
	for _, part := range strings.Split(match[1], ".") {
		if trimmed := strings.TrimLeft(part, "0"); trimmed != "" {
			part = trimmed
		} else {
			part = "0"
		}
		key = append(key, part)
	}
	for len(key) > 1 && key[len(key)-1] == "0" {
		key = key[:len(key)-1]
	}
	return key, true
}

// compareKeys orders two version keys as Python orders tuples of integers.
func compareKeys(a, b []string) int {
	for i := range min(len(a), len(b)) {
		if len(a[i]) != len(b[i]) {
			return len(a[i]) - len(b[i])
		}
		if order := strings.Compare(a[i], b[i]); order != 0 {
			return order
		}
	}
	return len(a) - len(b)
}

// upgradeReach is the upgrade key for upgrading from installed to target, for an advisory fixed in fixedVersions.
//
// A fixed version at or below the installed one belongs to another release line, since brew vulns still finds the
// installed version affected. The upgrade reaches the fix when the target is at or past every other fixed version, and
// falls short when it is below all of them. Anything else is unverified: no fixed version, only fix commits, a version
// that does not compare, or a target between the fixes of several release lines.
func upgradeReach(installed, target string, fixedVersions []string) string {
	targetKey, ok := versionKey(target)
	if !ok || len(fixedVersions) == 0 {
		return fixUnverified
	}
	var keys [][]string
	for _, fixed := range fixedVersions {
		key, ok := versionKey(fixed)
		if !ok {
			return fixUnverified
		}
		keys = append(keys, key)
	}
	above := keys
	if installedKey, ok := versionKey(installed); ok {
		above = nil
		for _, key := range keys {
			if compareKeys(key, installedKey) > 0 {
				above = append(above, key)
			}
		}
	}
	if len(above) == 0 {
		return fixUnverified
	}
	highest, lowest := above[0], above[0]
	for _, key := range above[1:] {
		if compareKeys(key, highest) > 0 {
			highest = key
		}
		if compareKeys(key, lowest) < 0 {
			lowest = key
		}
	}
	switch {
	case compareKeys(targetKey, highest) >= 0:
		return reachesFix
	case compareKeys(targetKey, lowest) < 0:
		return shortOfFix
	}
	return fixUnverified
}

// namesFormula reports whether full, a formula's name as brew vulns and brew outdated give it, names the formula name:
// the same name, or the short name brew list gives a formula from a tap (terraform for hashicorp/tap/terraform).
func namesFormula(full, name string) bool {
	return full == name || full[strings.LastIndex(full, "/")+1:] == name
}

// versionsAgeLimit is how long after Homebrew last refreshed its list of versions the scan takes a formula brew outdated
// does not list to have no newer version: the wait Homebrew's automatic brew update has by default. The scan runs brew
// with its automatic update off, so brew outdated compares with the list as it was then.
const versionsAgeLimit = 24 * time.Hour

// UpdateFirst ends the fix of an advisory whose formula may have a newer version that Homebrew's list does not hold yet.
const UpdateFirst = "Run `brew update`, then scan again."

// versionsAge is how long before the scan Homebrew last refreshed its list of versions; known is false when the scan
// could not tell when that was.
func versionsAge(snap snapshot.Snapshot) (age time.Duration, known bool) {
	if snap.Brew.UpdatedAt == nil {
		return 0, false
	}
	moments := [2]time.Time{}
	for i, text := range [2]string{snap.TakenAt, *snap.Brew.UpdatedAt} {
		moment, err := snapshot.ParseTime(text)
		if err != nil {
			panic("the snapshot holds a moment the scan did not write: " + err.Error())
		}
		moments[i] = moment
	}
	return moments[0].Sub(moments[1]), true
}

// wholeDays writes a time as its whole days, as "1 day" or "21 days".
func wholeDays(age time.Duration) string {
	if days := int(age / (24 * time.Hour)); days != 1 {
		return fmt.Sprintf("%d days", days)
	}
	return "1 day"
}

// upgradeAdvice is upgradeOffer for an advisory fixed in fixedVersions, read as upgradeReach reads them.
func upgradeAdvice(snap snapshot.Snapshot, name, installed string, fixedVersions []string, checkedAt string) (string, *string, *string) {
	return upgradeOffer(snap, name, checkedAt, func(target string) string { return upgradeReach(installed, target, fixedVersions) })
}

// upgradeOffer is the fix for one advisory of a vulnerable formula, the version brew upgrade would bring, and the
// upgrade's key, which reach gives for the version brew upgrade would bring; the last two are nil when there is no
// upgrade to offer.
//
// Only a formula in brew outdated gets an upgrade: upgrading a current one changes nothing, and brew upgrade leaves a
// pinned one as it is. brew vulns and brew outdated both name a formula from a tap in full, so names match exactly. An
// advisory brew vulns found at Homebrew's current version affects the upgrade target itself, so the upgrade falls short
// of its fix whatever the fixed versions say. A carried advisory of a formula that is not outdated now may have been
// fixed by an upgrade since, so it asks for a recheck. The snapshot's list of outdated formulae is nil when brew outdated
// could not be read.
//
// A formula brew outdated does not list has no newer version only as far as Homebrew's list of versions goes. When
// Homebrew last refreshed the list longer ago than versionsAgeLimit, or at a moment the scan could not tell, the fix asks
// for brew update instead, for a carried advisory too: not outdated says as little of it then.
func upgradeOffer(snap snapshot.Snapshot, name, checkedAt string, reach func(target string) string) (string, *string, *string) {
	outdated := snap.Brew.Outdated
	if outdated == nil {
		return fmt.Sprintf("Homebrew's list of outdated formulae could not be read: run `brew outdated %s` "+
			"to see whether it has a newer version.", name), nil, nil
	}
	var entry *snapshot.Outdated
	for i := range outdated {
		if !outdated[i].Cask && outdated[i].Name == name {
			entry = &outdated[i]
			break
		}
	}
	switch {
	case entry == nil:
		age, known := versionsAge(snap)
		switch {
		case !known:
			return fmt.Sprintf("The scan could not tell when Homebrew last refreshed its list of versions, so it may have a "+
				"newer version of %s that this scan did not see. %s", name, UpdateFirst), nil, nil
		case age > versionsAgeLimit:
			return fmt.Sprintf("Homebrew last refreshed its list of versions %s ago, so it may have a newer version of %s that "+
				"this scan did not see. %s", wholeDays(age), name, UpdateFirst), nil, nil
		case checkedAt == notRecheckedHere:
			return fmt.Sprintf("Carried from an earlier scan; %[1]s is not outdated now, so recheck this advisory once brew vulns "+
				"checks %[1]s again.", name), nil, nil
		}
		return fmt.Sprintf("Homebrew has no newer version of %s yet. Remove it if you do not need it.", name), nil, nil
	case entry.Pinned:
		return fmt.Sprintf("%[1]s is pinned at %[2]s, so brew upgrade leaves it; Homebrew has %[3]s. Run `brew unpin %[1]s` "+
			"yourself if you mean to upgrade it.", name, entry.Installed, entry.Current), nil, nil
	}
	upgrade := shortOfFix
	if checkedAt != checkedAtCurrent {
		upgrade = reach(entry.Current)
	}
	current := entry.Current
	return fmt.Sprintf("brew upgrade %s (%s to %s): %s", name, entry.Installed, entry.Current, upgradeLabel(upgrade)),
		&current, &upgrade
}
