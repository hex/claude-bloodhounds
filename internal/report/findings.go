// ABOUTME: The report's finding sections: the new-findings table, each open or suppressed finding, the Homebrew
// ABOUTME: advisories grouped by formula, and what was resolved since the last scan.
package report

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/feeds"
)

// byFormula groups brew advisory findings by formula. Findings arrive ranked, so each group starts with its worst and
// the groups come in the order of their worst finding.
func byFormula(findings []analyze.Finding) [][]analyze.Finding {
	var groups [][]analyze.Finding
	at := map[string]int{}
	for _, item := range findings {
		index, seen := at[item.Formula.Name]
		if !seen {
			index = len(groups)
			at[item.Formula.Name] = index
			groups = append(groups, nil)
		}
		groups[index] = append(groups[index], item)
	}
	return groups
}

func severityCounts(group []analyze.Finding) string {
	var parts []string
	for _, severity := range analyze.Severities {
		count := 0
		for _, item := range group {
			if item.Severity == severity {
				count++
			}
		}
		if count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", count, severity))
		}
	}
	return strings.Join(parts, ", ")
}

// upgradeCounts says how many of a formula's advisories each upgrade label covers, as "2 fixed by the upgrade, 1 fix
// unverified".
func upgradeCounts(group []analyze.Finding) string {
	var parts []string
	for _, label := range analyze.UpgradeLabels {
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

func epssText(epss *float64) string {
	if epss == nil {
		return "unknown"
	}
	return strconv.FormatFloat(*epss, 'f', 3, 64)
}

func yes(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func statusText(item analyze.Finding) string {
	status := item.Status
	if item.Suppressed != nil {
		status += fmt.Sprintf(" until %s (%s)", item.Suppressed.Until, item.Suppressed.Reason)
	}
	if item.CarriedFrom != nil && *item.CarriedFrom != "" {
		status += "; not rechecked since the scan at " + *item.CarriedFrom
	}
	return status
}

func advisoryText(item analyze.Finding) string {
	advisoryID := after(item.Fingerprint, "brew-vuln:"+item.Formula.Name+":")
	lines := []string{
		fmt.Sprintf("%s: %s, %s, KEV %s, EPSS %s", advisoryID, item.Severity, statusText(item), yes(item.KEV), epssText(item.EPSS)),
		item.Evidence, "Fix: " + item.Fix, "Fingerprint: " + item.Fingerprint,
	}
	if len(item.ZeroWire) > 0 {
		var pages []string
		for _, slug := range item.ZeroWire {
			pages = append(pages, feeds.ZeroWirePage+slug)
		}
		lines = append(lines, "Zero Wire: "+strings.Join(pages, ", "))
	}
	if item.Advisory != nil && *item.Advisory != "" {
		lines = append(lines, "Summary: "+*item.Advisory)
	}
	return strings.Join(lines, "\n")
}

// formulaFix is a formula's fix in the advisories table: the upgrade with how far it goes for each advisory, or the
// advice the advisories share when Homebrew offers no upgrade.
func formulaFix(group []analyze.Finding) string {
	upgradeTo := group[0].Formula.UpgradeTo
	if upgradeTo == nil {
		return group[0].Fix
	}
	return fmt.Sprintf("brew upgrade %s to %s: %s", group[0].Formula.Name, *upgradeTo, upgradeCounts(group))
}

func homebrewAdvisories(findings []analyze.Finding) []string {
	groups := byFormula(findings)
	if len(groups) == 0 {
		return nil
	}
	lines := []string{"## Homebrew advisories", "",
		"One row per formula with open advisories. Each formula's advisories follow the table, quoted from OSV as data.", "",
		"| Formula | Version | Advisories | Highest EPSS | KEV | Fix |", "| --- | --- | --- | --- | --- | --- |"}
	for _, group := range groups {
		var highest *float64
		inKEV := false
		for _, item := range group {
			if item.EPSS != nil && (highest == nil || *item.EPSS > *highest) {
				highest = item.EPSS
			}
			inKEV = inKEV || item.KEV
		}
		lines = append(lines, fmt.Sprintf("| %s | %s | %s | %s | %s | %s |", group[0].Formula.Name, cell(group[0].Formula.Version),
			severityCounts(group), epssText(highest), yes(inKEV), cell(formulaFix(group))))
	}
	lines = append(lines, "")
	for _, group := range groups {
		lines = append(lines, fmt.Sprintf("### %s %s", group[0].Formula.Name, group[0].Formula.Version), "")
		var texts []string
		for _, item := range group {
			texts = append(texts, advisoryText(item))
		}
		lines = append(append(lines, fence(strings.Join(texts, "\n\n"))...), "")
	}
	return lines
}

func newRows(fresh []analyze.Finding) []string {
	var rows []string
	var advisories []analyze.Finding
	for _, item := range fresh {
		if item.Kind == "brew-vuln" {
			advisories = append(advisories, item)
			continue
		}
		rows = append(rows, fmt.Sprintf("| %s | %s | `%s` |", item.Severity, cell(item.Title), item.Fingerprint))
	}
	for _, group := range byFormula(advisories) {
		count := "1 new advisory"
		if len(group) > 1 {
			count = fmt.Sprintf("%d new advisories", len(group))
		}
		rows = append(rows, fmt.Sprintf("| %s | %s %s: %s | under Homebrew advisories |", group[0].Severity,
			group[0].Formula.Name, cell(group[0].Formula.Version), count))
	}
	return rows
}

func resolvedLines(resolved []analyze.Resolved) []string {
	var lines []string
	advisories := map[string][]string{}
	for _, r := range resolved {
		if r.Formula == nil || *r.Formula == "" {
			lines = append(lines, fmt.Sprintf("- %s (`%s`, was %s)", r.Title, r.Fingerprint, r.Severity))
			continue
		}
		advisories[*r.Formula] = append(advisories[*r.Formula], after(r.Fingerprint, "brew-vuln:"+*r.Formula+":"))
	}
	for _, name := range slices.Sorted(maps.Keys(advisories)) {
		ids := advisories[name]
		count := "1 advisory"
		if len(ids) > 1 {
			count = fmt.Sprintf("%d advisories", len(ids))
		}
		lines = append(lines, fmt.Sprintf("- %s: %s resolved (%s)", name, count, strings.Join(ids, ", ")))
	}
	if len(lines) == 0 {
		return []string{"None."}
	}
	return lines
}

func findingLines(item analyze.Finding) []string {
	lines := []string{"#### " + item.Title, "", fmt.Sprintf("- Fingerprint: `%s`", item.Fingerprint), "- Status: " + statusText(item)}
	if item.Kind == "brew-vuln" {
		lines = append(lines, fmt.Sprintf("- KEV: %s. EPSS: %s.", yes(item.KEV), epssText(item.EPSS)))
	}
	if item.Kind == "coverage" {
		lines = append(append(lines, "- Fix: "+item.Fix, "- Evidence, quoting command output:", ""), fence(item.Evidence)...)
	} else {
		lines = append(lines, "- Evidence: "+item.Evidence, "- Fix: "+item.Fix)
	}
	if item.Advisory != nil && *item.Advisory != "" {
		lines = append(append(lines, "- Advisory summary, quoted from OSV:", ""), fence(*item.Advisory)...)
	}
	return append(lines, "")
}
