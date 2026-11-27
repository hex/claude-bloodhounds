// ABOUTME: Compares this scan with the last: carries findings of sections it could not read, marks each finding new,
// ABOUTME: unchanged or suppressed, and lists what was resolved.
package analyze

import (
	"maps"
	"slices"
	"strings"
	"time"

	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/suppress"
)

// Previous is what this scan reads of the last scan's findings.json. SnapshotTakenAt is nil when the file holds null.
type Previous struct {
	SnapshotTakenAt *string    `json:"snapshot_taken_at"`
	Findings        []Finding  `json:"findings"`
	KEVWatermark    *Watermark `json:"kev_watermark"`
}

// Resolved is a finding of the last scan that this scan no longer has.
type Resolved struct {
	Fingerprint string  `json:"fingerprint"`
	Title       string  `json:"title"`
	Severity    string  `json:"severity"`
	Formula     *string `json:"formula"`
}

// unknownSources are the parts of the snapshot this scan could not read; their earlier findings carry forward.
func unknownSources(snap snapshot.Snapshot) map[string]bool {
	unknown := map[string]bool{}
	if snap.PendingUpdates == nil {
		unknown["pending_updates"] = true
	}
	for section, states := range map[string]map[string]string{"posture": snap.Posture, "sharing": snap.Sharing} {
		for key, state := range states {
			if state == snapshot.Unknown {
				unknown[section+"."+key] = true
			}
		}
	}
	if snap.Listeners == nil {
		unknown["listeners"] = true
	}
	if snap.Brew.Present {
		if snap.Brew.Vulns == nil {
			unknown["brew.vulns"] = true
		}
		if snap.Brew.Outdated == nil {
			unknown["brew.outdated"] = true
		}
	}
	return unknown
}

// uncheckedFormula reports whether brew vulns left a formula unchecked this run, by its full name: it skipped it,
// checked it against Homebrew's current version because the installed one is unknown, or did not scan it. The first two
// lists name a formula in full; unscanned is keyed by the short name.
func uncheckedFormula(snap snapshot.Snapshot, name string) bool {
	if !snap.Brew.Present || snap.Brew.Vulns == nil {
		return false
	}
	vulns := snap.Brew.Vulns
	if slices.Contains(vulns.Skipped, name) || slices.Contains(vulns.OutdatedWithoutSBOM, name) {
		return true
	}
	_, unscanned := vulns.Unscanned[name[strings.LastIndex(name, "/")+1:]]
	return unscanned
}

func notRechecked(old Finding, unknown map[string]bool, snap snapshot.Snapshot) bool {
	return unknown[old.Source] || (old.Kind == "brew-vuln" && uncheckedFormula(snap, old.Formula.Name))
}

// SeverityRank is a severity's place in Severities, worst first; it panics on a severity no scan writes.
func SeverityRank(severity string) int {
	rank := slices.Index(Severities, severity)
	if rank < 0 {
		panic("unknown severity " + severity)
	}
	return rank
}

// buildFindings returns this scan's findings, the worst of any two with one fingerprint, then the last scan's findings
// of sections this scan could not read, carried with the time of the scan that last checked them.
func buildFindings(snap snapshot.Snapshot, fresh []Finding, previous *Previous) []Finding {
	var found []Finding
	at := map[string]int{}
	for _, item := range fresh {
		held, seen := at[item.Fingerprint]
		switch {
		case !seen:
			at[item.Fingerprint] = len(found)
			found = append(found, item)
		case SeverityRank(item.Severity) < SeverityRank(found[held].Severity):
			found[held] = item
		}
	}
	if previous == nil {
		return found
	}
	unknown := unknownSources(snap)
	for _, old := range previous.Findings {
		if _, seen := at[old.Fingerprint]; seen || !notRechecked(old, unknown, snap) {
			continue
		}
		carried := old
		if carried.CarriedFrom == nil || *carried.CarriedFrom == "" {
			carried.CarriedFrom = previous.SnapshotTakenAt
		}
		if old.Kind == "brew-vuln" {
			// The upgrade on offer is the one Homebrew has now, not the one it had at the last scan.
			fix, upgradeTo, upgrade := upgradeAdvice(snap.Brew.Outdated, old.Formula.Name, old.Formula.Version,
				old.Formula.FixedVersions, notRecheckedHere)
			formula := *old.Formula
			formula.UpgradeTo, formula.Upgrade = upgradeTo, upgrade
			carried.Fix, carried.Formula = fix, &formula
		}
		at[old.Fingerprint] = len(found)
		found = append(found, carried)
	}
	return found
}

// markStatus marks each finding new, unchanged or suppressed and returns the last scan's findings this scan no longer
// has, by fingerprint. A suppression hides a finding until it ends; then the finding is new again.
func markStatus(found []Finding, previous *Previous, suppressions map[string]suppress.Rule, now time.Time) []Resolved {
	before := map[string]Finding{}
	if previous != nil {
		for _, old := range previous.Findings {
			before[old.Fingerprint] = old
		}
	}
	current := map[string]bool{}
	for i := range found {
		item := &found[i]
		current[item.Fingerprint] = true
		rule, ruled := suppressions[item.Fingerprint]
		active := ruled && rule.Ends().After(now)
		item.Suppressed = nil
		old, seen := before[item.Fingerprint]
		switch {
		case active:
			item.Suppressed = &rule
			item.Status = "suppressed"
		case seen && old.Status != "suppressed":
			item.Status = "unchanged"
		default:
			item.Status = "new"
		}
	}
	resolved := []Resolved{}
	for _, fingerprint := range slices.Sorted(maps.Keys(before)) {
		if current[fingerprint] {
			continue
		}
		old := before[fingerprint]
		var formula *string
		if old.Formula != nil {
			name := old.Formula.Name
			formula = &name
		}
		resolved = append(resolved, Resolved{Fingerprint: fingerprint, Title: old.Title, Severity: old.Severity, Formula: formula})
	}
	return resolved
}
