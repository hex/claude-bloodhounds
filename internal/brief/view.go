// ABOUTME: Builds the brief from a scan's findings: actions ranked KEV first, then by severity, network exposure first;
// ABOUTME: Homebrew advisories one row per formula; shared CVEs; Zero Wire briefings; new KEV entries that may match.
package brief

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/report"
	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/status"
	"claude-bloodhounds/internal/store"
)

func networkKind(kind string) bool {
	return kind == "sharing" || kind == "listener"
}

// upgrades reports whether the formula has an upgrade: an upgrade_to that is not empty, as Python's truth test reads it.
func upgrades(formula *analyze.Formula) bool {
	return formula.UpgradeTo != nil && *formula.UpgradeTo != ""
}

func orEmpty[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

func action(item analyze.Finding) Action {
	var link *Link
	if item.Kind == "os-update" {
		link = &Link{"Apple security releases", appleReleases}
	}
	return Action{Fingerprint: item.Fingerprint, Severity: item.Severity, Title: item.Title, Fix: item.Fix,
		IsNew: item.Status == "new", Network: networkKind(item.Kind), Link: link}
}

func topEPSS(group []analyze.Finding) *TopEPSS {
	var top *analyze.Finding
	for i, item := range group {
		if item.EPSS != nil && (top == nil || *item.EPSS > *top.EPSS) {
			top = &group[i]
		}
	}
	if top == nil {
		return nil
	}
	result := &TopEPSS{Score: *top.EPSS}
	for _, cve := range top.CVEs {
		if feeds.CVEID.MatchString(cve) {
			result.CVE, result.URL = &cve, CVEURL(cve)
			break
		}
	}
	return result
}

// homebrewRow is a formula's row; titles are each Zero Wire briefing's title by slug.
func homebrewRow(group []analyze.Finding, titles map[string]string) HomebrewRow {
	first := group[0].Formula
	var severities SeverityCounts
	for _, severity := range analyze.Severities {
		count := 0
		for _, item := range group {
			if item.Severity == severity {
				count++
			}
		}
		if count > 0 {
			severities = append(severities, SeverityCount{severity, count})
		}
	}
	var cves, slugs []string
	inKEV := false
	for _, item := range group {
		for _, cve := range item.CVEs {
			if !slices.Contains(cves, cve) {
				cves = append(cves, cve)
			}
		}
		for _, slug := range item.ZeroWire {
			if !slices.Contains(slugs, slug) {
				slugs = append(slugs, slug)
			}
		}
		inKEV = inKEV || item.KEV
	}
	briefings := []Link{}
	for _, slug := range slugs {
		title, known := titles[slug]
		if !known {
			panic("the finding names the Zero Wire briefing " + slug + ", which the findings do not hold")
		}
		briefings = append(briefings, Link{title, feeds.ZeroWirePage + slug})
	}
	row := HomebrewRow{Formula: first.Name, Version: first.Version, URL: FormulaURL(first.Name),
		Severities: orEmpty(severities), Worst: group[0].Severity, Advisories: len(group), CVEs: len(cves), KEV: inKEV,
		TopEPSS: topEPSS(group), UpgradeTo: first.UpgradeTo, Briefings: briefings}
	if upgrades(first) {
		counts := analyze.UpgradeCounts(group)
		row.Upgrade = &counts
	} else {
		fix := group[0].Fix
		row.Fix = &fix
	}
	return row
}

// sharedCVEs are the CVE ids more than one formula carries, by the formulae that share them, in the order of each set of
// formulae's first CVE id: each is one vulnerability, listed once per formula.
func sharedCVEs(groups [][]analyze.Finding) []Shared {
	owners := map[string][]string{}
	for _, group := range groups {
		var seen []string
		for _, item := range group {
			for _, cve := range item.CVEs {
				if !slices.Contains(seen, cve) {
					seen = append(seen, cve)
					owners[cve] = append(owners[cve], group[0].Formula.Name)
				}
			}
		}
	}
	shared := []Shared{}
	for _, cve := range slices.Sorted(maps.Keys(owners)) {
		names := owners[cve]
		if len(names) < 2 {
			continue
		}
		at := slices.IndexFunc(shared, func(s Shared) bool { return slices.Equal(s.Formulae, names) })
		if at < 0 {
			at = len(shared)
			shared = append(shared, Shared{Formulae: names, CVEs: []CVELink{}})
		}
		shared[at].CVEs = append(shared[at].CVEs, CVELink{cve, CVEURL(cve)})
	}
	return shared
}

func briefingRow(briefing analyze.Briefing, byFingerprint map[string]analyze.Finding) BriefingRow {
	var found, formulae []string
	for _, fingerprint := range briefing.Findings {
		item, known := byFingerprint[fingerprint]
		if !known {
			panic("the Zero Wire briefing " + briefing.Slug + " names the finding " + fingerprint + ", which the findings do not hold")
		}
		for _, cve := range item.CVEs {
			if slices.Contains(briefing.CVEs, cve) && !slices.Contains(found, cve) {
				found = append(found, cve)
			}
		}
		if item.Formula != nil && !slices.Contains(formulae, item.Formula.Name) {
			formulae = append(formulae, item.Formula.Name)
		}
	}
	slices.Sort(found)
	slices.Sort(formulae)
	foundCVEs := []CVELink{}
	for _, cve := range found {
		foundCVEs = append(foundCVEs, CVELink{cve, CVEURL(cve)})
	}
	checks := []CheckRow{}
	for _, check := range briefing.Checks {
		row := CheckRow{Formula: check.Formula, Installed: check.Installed, CVE: CVELink{check.CVE, CVEURL(check.CVE)},
			Verdict: check.Verdict, FixedIn: check.FixedIn, Reason: check.Reason, RecordAgeHours: check.RecordAgeHours}
		if check.Reason != nil {
			label := analyze.ReasonLabel(*check.Reason)
			row.ReasonLabel = &label
		}
		checks = append(checks, row)
	}
	return BriefingRow{Slug: briefing.Slug, Title: briefing.Title, URL: feeds.ZeroWirePage + briefing.Slug,
		LastReviewed: briefing.LastReviewed, FoundCVEs: foundCVEs, Formulae: orEmpty(formulae),
		MatchedOn: briefing.MatchedOn, Checks: checks, PossibleMatch: briefing.Unchecked()}
}

// Of is the brief of a scan's findings at now, the report path written with home as ~. doc must have passed Load's
// checks, or come from the analysis.
func Of(doc analyze.Doc, now time.Time, home string) Brief {
	var open []analyze.Finding
	for _, item := range doc.Findings {
		if !slices.Contains(analyze.Severities, item.Severity) {
			panic("the finding " + item.Fingerprint + " has the severity " + item.Severity + ", which no scan writes")
		}
		if item.Status != "suppressed" {
			open = append(open, item)
		}
	}
	slices.SortStableFunc(open, analyze.RankOrder)
	var actionable, advisories []analyze.Finding
	var outdated *string
	unknown, partial := []Coverage{}, []Coverage{}
	for _, item := range open {
		switch item.Kind {
		case "brew-vuln":
			advisories = append(advisories, item)
		case "brew-outdated":
			if outdated == nil {
				title := item.Title
				outdated = &title
			}
		case "coverage":
			if strings.HasPrefix(item.Fingerprint, analyze.PartialCoverage) {
				partial = append(partial, Coverage{item.Title, item.Fix})
			} else {
				unknown = append(unknown, Coverage{item.Title, item.Fix})
			}
		default:
			actionable = append(actionable, item)
		}
	}
	slices.SortStableFunc(actionable, func(a, b analyze.Finding) int {
		return cmp.Or(compareFalseFirst(!a.KEV, !b.KEV),
			cmp.Compare(analyze.SeverityRank(a.Severity), analyze.SeverityRank(b.Severity)),
			compareFalseFirst(!networkKind(a.Kind), !networkKind(b.Kind)),
			analyze.RankOrder(a, b))
	})
	actions := []Action{}
	for _, item := range actionable {
		actions = append(actions, action(item))
	}
	groups := report.ByFormula(advisories)
	titles := map[string]string{}
	for _, b := range doc.ZeroWire.Briefings {
		titles[b.Slug] = b.Title
	}
	homebrew := []HomebrewRow{}
	for _, group := range groups {
		homebrew = append(homebrew, homebrewRow(group, titles))
	}
	byFingerprint := map[string]analyze.Finding{}
	for _, item := range doc.Findings {
		byFingerprint[item.Fingerprint] = item
	}
	briefings := []BriefingRow{}
	for _, b := range doc.ZeroWire.Briefings {
		briefings = append(briefings, briefingRow(b, byFingerprint))
	}
	matches := []KEVMatch{}
	for _, entry := range doc.NewKEV {
		if entry.PossibleMatch {
			matches = append(matches, KEVMatch{CVE: entry.CVEID, URL: kevURL(entry.CVEID), Vendor: entry.VendorProject,
				Product: entry.Product, MatchedOn: entry.MatchedOn})
		}
	}
	generated, err := snapshot.ParseTime(doc.GeneratedAt)
	if err != nil {
		panic(fmt.Sprintf("the findings' generated_at %q passed its checks but does not parse: %v", doc.GeneratedAt, err))
	}
	// Whole seconds apart, as Unix times: now.Sub saturates at about 292 years, where Python's timedelta keeps the true age.
	age := pyvalue.FloorDivide(now.Unix()-generated.Unix(), 3600)
	return Brief{
		Version:     Version,
		GeneratedAt: doc.GeneratedAt,
		AgeHours:    age,
		Stale:       age >= status.StaleHours,
		Counts:      doc.Counts,
		KEV:         doc.KEV.Status,
		EPSS:        doc.EPSS.Status,
		ZeroWire:    ZeroWire{Status: doc.ZeroWire.Status, Briefings: briefings},
		Actions:     actions,
		Homebrew:    homebrew,
		Shared:      sharedCVEs(groups),
		Outdated:    outdated,
		NewKEV:      NewKEV{Count: len(doc.NewKEV), Matches: matches},
		Unknown:     unknown,
		Partial:     partial,
		Report:      store.HomeRelative(doc.ReportPath, home),
		Sources:     sources,
	}
}

// compareFalseFirst orders false before true, as Python orders its booleans.
func compareFalseFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case !a:
		return -1
	}
	return 1
}
