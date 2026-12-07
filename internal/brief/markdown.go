// ABOUTME: Writes the brief as Markdown tables with links, for Claude to show as it is. Advisory text, KEV names and Zero
// ABOUTME: Wire titles stay out: it names findings by this plugin's own titles, vulnerabilities by id, briefings by slug.
package brief

import (
	"fmt"
	"strconv"
	"strings"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/report"
)

// link is label linked to url, or label alone when there is no url.
func link(label string, url *string) string {
	if url == nil || *url == "" {
		return report.Cell(label)
	}
	return fmt.Sprintf("[%s](%s)", report.Cell(label), *url)
}

func epssCell(top *TopEPSS) string {
	if top == nil {
		return "unknown"
	}
	text := strconv.FormatFloat(top.Score*100, 'f', 2, 64) + "%"
	if top.CVE != nil {
		text += ", " + link(*top.CVE, top.URL)
	}
	return text
}

func severitiesText(row HomebrewRow) string {
	var parts []string
	for _, count := range row.Severities {
		parts = append(parts, fmt.Sprintf("%d %s", count.Count, count.Severity))
	}
	return strings.Join(parts, ", ")
}

func plural(count int, one, many string) string {
	if count == 1 {
		return fmt.Sprintf("%d %s", count, one)
	}
	return fmt.Sprintf("%d %s", count, many)
}

func homebrewLines(b Brief) []string {
	lines := []string{"### Homebrew advisories", ""}
	var upgradable, unrefreshed, waiting, others []HomebrewRow
	for _, row := range b.Homebrew {
		switch {
		case row.UpgradeTo != nil && *row.UpgradeTo != "":
			upgradable = append(upgradable, row)
		case strings.HasSuffix(*row.Fix, analyze.UpdateFirst):
			unrefreshed = append(unrefreshed, row)
		case strings.HasPrefix(*row.Fix, noNewer):
			waiting = append(waiting, row)
		default:
			others = append(others, row)
		}
	}
	if len(upgradable) > 0 {
		lines = append(lines, "| Formula | Advisories | Top EPSS (one CVE) | In KEV | Upgrade |", "| --- | --- | --- | --- | --- |")
		for _, row := range upgradable {
			inKEV := "no"
			if row.KEV {
				inKEV = "yes"
			}
			lines = append(lines, fmt.Sprintf("| %s %s | %s | %s | %s | to %s: %s |", link(row.Formula, row.URL),
				report.Cell(row.Version), severitiesText(row), epssCell(row.TopEPSS), inKEV, report.Cell(*row.UpgradeTo),
				*row.Upgrade))
		}
		lines = append(lines, "")
	}
	named := func(rows []HomebrewRow) string {
		var names []string
		for _, row := range rows {
			names = append(names, fmt.Sprintf("%s %s (%s)", link(row.Formula, row.URL), report.Cell(row.Version),
				severitiesText(row)))
		}
		return strings.Join(names, ", ")
	}
	if len(unrefreshed) > 0 {
		lines = append(lines, fmt.Sprintf("Homebrew may have a newer version of these; run `brew update`, then scan again: %s.",
			named(unrefreshed)))
	}
	if len(waiting) > 0 {
		lines = append(lines, fmt.Sprintf("Homebrew has no newer version yet, so these stay open: %s.", named(waiting)))
	}
	for _, row := range others {
		lines = append(lines, fmt.Sprintf("- %s %s (%s): %s", link(row.Formula, row.URL), report.Cell(row.Version),
			severitiesText(row), report.Cell(*row.Fix)))
	}
	for _, shared := range b.Shared {
		names := strings.Join(shared.Formulae, " and ")
		if len(shared.CVEs) == 1 {
			lines = append(lines, fmt.Sprintf("%s is in %s: one vulnerability, listed once per formula.",
				link(shared.CVEs[0].CVE, shared.CVEs[0].URL), names))
		} else {
			lines = append(lines, fmt.Sprintf("%d CVEs are in %s: each is one vulnerability, listed once per formula.",
				len(shared.CVEs), names))
		}
	}
	if b.Outdated != nil && *b.Outdated != "" {
		lines = append(lines, report.Cell(*b.Outdated)+".")
	}
	return append(lines, "")
}

// checkLine is a check's verdict in words, its CVE id written as cve.
func checkLine(row CheckRow, cve string) string {
	return analyze.CheckLine(analyze.Check{Formula: row.Formula, Installed: row.Installed, CVE: row.CVE.CVE,
		Verdict: row.Verdict, FixedIn: row.FixedIn, Reason: row.Reason, RecordAgeHours: row.RecordAgeHours}, cve)
}

func newKEVLine(b Brief) string {
	matches := b.NewKEV.Matches
	switch {
	case b.NewKEV.Count == 0 && b.KEV == "unavailable":
		return "Unknown: the KEV catalog is unavailable."
	case b.NewKEV.Count == 0:
		return "None since the last scan."
	case len(matches) == 0:
		return fmt.Sprintf("%s since the last scan; none matches an app or formula here.",
			plural(b.NewKEV.Count, "entry", "entries"))
	}
	var named []string
	for _, m := range matches {
		named = append(named, fmt.Sprintf("%s (matched on %s)", link(m.CVE, m.URL), report.Cell(strings.Join(m.MatchedOn, ", "))))
	}
	return fmt.Sprintf("%s since the last scan; %s: %s.", plural(b.NewKEV.Count, "entry", "entries"),
		plural(len(matches), "possible match", "possible matches"), strings.Join(named, ", "))
}

// coverageLines is a section of coverage findings under heading, each its title and fix, or nothing when there are none.
func coverageLines(heading string, items []Coverage) []string {
	if len(items) == 0 {
		return nil
	}
	lines := []string{"### " + heading, ""}
	for _, item := range items {
		lines = append(lines, fmt.Sprintf("- %s %s", report.Cell(item.Title)+".", report.Cell(item.Fix)))
	}
	return append(lines, "")
}

// Markdown is the brief as Markdown, for Claude to show as it is.
func Markdown(b Brief) string {
	var open []string
	for _, severity := range analyze.Severities {
		if count := b.Counts.BySeverity(severity); count != 0 {
			open = append(open, fmt.Sprintf("%d %s", count, severity))
		}
	}
	openCounts := strings.Join(open, " · ")
	if openCounts == "" {
		openCounts = "nothing"
	}
	stale := ""
	if b.Stale {
		stale = " (stale: scan again)"
	}
	lines := []string{"## Security brief", "",
		fmt.Sprintf("**%s open** · %d new · %d resolved · scanned %d h ago%s", openCounts, b.Counts.New, b.Counts.Resolved,
			b.AgeHours, stale),
		fmt.Sprintf("KEV catalog %s · EPSS %s · Zero Wire %s", b.KEV, b.EPSS, b.ZeroWire.Status), ""}
	if len(b.Actions) > 0 {
		lines = append(lines, "### Fix first", "", "| Severity | Finding | Fix |", "| --- | --- | --- |")
		for _, item := range b.Actions {
			fix := report.Cell(item.Fix)
			if item.Link != nil {
				fix += " " + link(item.Link.Label, &item.Link.URL)
			}
			lines = append(lines, fmt.Sprintf("| %s | %s | %s |", item.Severity, report.Cell(item.Title), fix))
		}
		lines = append(lines, "")
	}
	if len(b.Homebrew) > 0 {
		lines = append(lines, homebrewLines(b)...)
	}
	lines = append(lines, "### New in KEV", "", newKEVLine(b), "", "### Zero Wire", "")
	briefings := b.ZeroWire.Briefings
	if b.ZeroWire.Status == "unavailable" {
		lines = append(lines, "Unknown: the Zero Wire feed is unavailable.")
	} else if len(briefings) == 0 {
		lines = append(lines, "No briefing concerns this Mac.")
	}
	for _, row := range briefings {
		var parts []string
		if len(row.FoundCVEs) > 0 {
			var found []string
			for _, c := range row.FoundCVEs {
				found = append(found, link(c.CVE, c.URL))
			}
			parts = append(parts, fmt.Sprintf("%s in %s", strings.Join(found, ", "),
				report.Cell(strings.Join(row.Formulae, " and "))))
		}
		for _, check := range row.Checks {
			parts = append(parts, report.Cell(checkLine(check, link(check.CVE.CVE, check.CVE.URL))))
		}
		if len(row.PossibleMatch) > 0 {
			parts = append(parts, fmt.Sprintf("possible match (matched on %s)",
				report.Cell(strings.Join(row.PossibleMatch, ", "))))
		}
		lines = append(lines, fmt.Sprintf("- %s: %s.", link(row.Slug, &row.URL), strings.Join(parts, "; ")))
	}
	lines = append(lines, "")
	lines = append(lines, coverageLines("Not checked", b.Unknown)...)
	lines = append(lines, coverageLines("Checked with gaps", b.Partial)...)
	var named []string
	for _, source := range b.Sources {
		named = append(named, link(source.Label, &source.URL))
	}
	lines = append(lines, "### Sources", "", strings.Join(named, " · ")+fmt.Sprintf(" · full report: `%s`", b.Report))
	return strings.Join(lines, "\n") + "\n"
}
