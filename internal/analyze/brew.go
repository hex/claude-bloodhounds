// ABOUTME: Turns what Homebrew reported into findings: one per advisory brew vulns found, with the upgrade on offer, one
// ABOUTME: when brew vulns did not check every formula, one when Homebrew's update check is old or unknown, and one listing
// ABOUTME: the outdated formulae and casks.
package analyze

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"claude-bloodhounds/internal/snapshot"
)

// severityWithFix is the severity of an advisory that has a fix published, by brew vulns' rating. Without a fix it is
// low; in KEV it is critical.
var severityWithFix = map[string]string{"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "MODERATE": "medium", "LOW": "low"}

// unratedWithFix is the severity of an advisory with a fix published and a rating outside severityWithFix.
const unratedWithFix = "medium"

// brewFindings gives one finding per advisory of a vulnerable formula, then one when brew vulns left formulae unchecked,
// then one when Homebrew last checked for updates too long ago for its versions to count as current, then one when
// Homebrew has newer versions of any formula or cask. kevIDs are the CVE ids KEV lists and scores the
// EPSS scores by CVE id.
func brewFindings(snap snapshot.Snapshot, kevIDs map[string]bool, scores map[string]float64) []Finding {
	brew := snap.Brew
	if !brew.Present {
		return nil
	}
	var found []Finding
	if vulns := brew.Vulns; vulns != nil {
		for _, item := range vulns.Findings {
			checkedAt := checkedAtInstalled
			if slices.Contains(vulns.OutdatedWithoutSBOM, item.Formula) {
				checkedAt = checkedAtCurrent
			}
			for _, advisory := range item.Vulnerabilities {
				fix, upgradeTo, upgrade := upgradeAdvice(snap, item.Formula, item.Version, advisory.FixedVersions, checkedAt)
				found = append(found, brewVulnFinding(item, advisory, fix, upgradeTo, upgrade, kevIDs, scores))
			}
		}
		if !vulns.Complete || len(vulns.Skipped) > 0 || len(vulns.Unscanned) > 0 || len(vulns.OutdatedWithoutSBOM) > 0 {
			found = append(found, incompleteVulnsFinding(*vulns))
		}
	}
	if age, known := sinceUpdateCheck(snap); !known || age > updateCheckLimit {
		found = append(found, staleVersionsFinding(snap, age, known))
	}
	if len(brew.Outdated) > 0 {
		var formulae, casks []string
		for _, entry := range brew.Outdated {
			name := entry.Name
			if entry.Pinned {
				name += " (pinned)"
			}
			if entry.Cask {
				casks = append(casks, name)
			} else {
				formulae = append(formulae, name)
			}
		}
		found = append(found, newFinding("brew-outdated", "brew-outdated", "brew.outdated", "info",
			fmt.Sprintf("%d Homebrew formulae and %d casks are outdated", len(formulae), len(casks)),
			fmt.Sprintf("Formulae: %s. Casks: %s.", joinedOrNone(formulae), joinedOrNone(casks)),
			"Upgrade formulae by name with `brew upgrade <name>`; upgrade casks yourself with `brew upgrade --cask <name>`."))
	}
	return found
}

// joinedOrNone joins the items, or says none when the joined text is empty, as Python's ", ".join(items) or "none" does.
func joinedOrNone(items []string) string {
	if joined := strings.Join(items, ", "); joined != "" {
		return joined
	}
	return "none"
}

func incompleteVulnsFinding(vulns snapshot.Vulns) Finding {
	var names []string
	for _, name := range vulns.Skipped {
		names = append(names, name+" (skipped)")
	}
	for _, name := range slices.Sorted(maps.Keys(vulns.Unscanned)) {
		names = append(names, fmt.Sprintf("%s (%s)", name, vulns.Unscanned[name]))
	}
	for _, name := range vulns.OutdatedWithoutSBOM {
		names = append(names, name+" (installed version unknown)")
	}
	complete := "false"
	if vulns.Complete {
		complete = "true"
	}
	listed := strings.Join(names, ", ")
	if listed == "" {
		listed = "none listed"
	}
	return newFinding("coverage:brew-vulns-incomplete", "coverage", "coverage", "info",
		"brew vulns did not check every formula",
		fmt.Sprintf("complete=%s; %d not checked: %s.", complete, len(names), listed),
		"Formulae from untrusted taps are skipped until you run `brew trust` on them; the others lack data. "+
			"brew vulns checks an outdated formula whose installed version it cannot tell against Homebrew's "+
			"current version; upgrade it for an exact check.")
}

// staleVersionsFinding says once that Homebrew may have newer versions than the scan saw: its last update check was age
// before the scan, or at a moment the scan could not tell when known is false.
func staleVersionsFinding(snap snapshot.Snapshot, age time.Duration, known bool) Finding {
	evidence := "The scan could not tell when Homebrew last checked for updates."
	if known {
		evidence = fmt.Sprintf("Homebrew last checked for updates at %s, %s before this scan.", *snap.Brew.UpdatedAt, wholeDays(age))
	}
	return newFinding("coverage:brew-metadata-stale", "coverage", "coverage", "info",
		"Homebrew's list of versions may be out of date", evidence,
		"The scan never updates Homebrew, so it sees only the versions Homebrew knew of at its last check. "+UpdateFirst)
}

// fixWords says where an advisory is fixed: its fixed versions and upstream fix commits, or whether a fix is published.
func fixWords(advisory snapshot.Advisory) string {
	fixes := slices.Clone(advisory.FixedVersions)
	for _, commit := range advisory.FixCommits {
		fixes = append(fixes, "upstream fix commit "+commit[:12])
	}
	switch {
	case len(fixes) > 0:
		return "fixed in " + strings.Join(fixes, ", ")
	case advisory.FixPublished:
		return "a fix is published, in a form this report does not show"
	}
	return "no fixed version is published"
}

func brewVulnFinding(item snapshot.VulnFormula, advisory snapshot.Advisory, fix string, upgradeTo, upgrade *string,
	kevIDs map[string]bool, scores map[string]float64) Finding {
	inKEV := false
	var epss *float64
	for _, cve := range advisory.CVEs {
		inKEV = inKEV || kevIDs[cve]
		if score, known := scores[cve]; known && (epss == nil || score > *epss) {
			epss = &score
		}
	}
	severity := "low"
	switch {
	case inKEV:
		severity = "critical"
	case advisory.FixPublished:
		severity = unratedWithFix
		if rated, known := severityWithFix[advisory.Severity]; known {
			severity = rated
		}
	}
	evidence := fmt.Sprintf("brew vulns rates it %s; %s.", advisory.Severity, fixWords(advisory))
	if inKEV {
		evidence += " CISA lists it as exploited in the wild (KEV)."
	}
	found := newFinding(fmt.Sprintf("brew-vuln:%s:%s", item.Formula, advisory.ID), "brew-vuln", "brew.vulns", severity,
		fmt.Sprintf("%s %s: %s", item.Formula, item.Version, advisory.ID), evidence, fix)
	found.CVEs = slices.Clone(advisory.CVEs)
	found.KEV = inKEV
	found.EPSS = epss
	if advisory.Summary != "" {
		summary := advisory.Summary
		found.Advisory = &summary
	}
	found.Formula = &Formula{Name: item.Formula, Version: item.Version, FixedVersions: slices.Clone(advisory.FixedVersions),
		UpgradeTo: upgradeTo, Upgrade: upgrade}
	return found
}
