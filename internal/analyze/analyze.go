// ABOUTME: The analysis: findings ranked worst first, their status against the last scan, the counts, and the feeds'
// ABOUTME: state, as findings.json holds them. Pure: the scan passes in what it read and writes what comes back.
package analyze

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"time"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/suppress"
)

// Doc is findings.json.
type Doc struct {
	Schema          int           `json:"schema"`
	GeneratedAt     string        `json:"generated_at"`
	SnapshotTakenAt string        `json:"snapshot_taken_at"`
	ReportPath      string        `json:"report_path"`
	KEV             KEVState      `json:"kev"`
	EPSS            EPSSState     `json:"epss"`
	ZeroWire        ZeroWireState `json:"zero_wire"`
	OSV             OSVState      `json:"osv"`
	Counts          Counts        `json:"counts"`
	Findings        []Finding     `json:"findings"`
	Resolved        []Resolved    `json:"resolved"`
	NewKEV          []NewKEVEntry `json:"new_kev"`
	KEVWatermark    *Watermark    `json:"kev_watermark"`
}

// KEVState is how the KEV catalog stood for this scan. Entries is nil when there is no catalog.
type KEVState struct {
	Status    string   `json:"status"`
	FetchedAt *string  `json:"fetched_at"`
	AgeHours  *float64 `json:"age_hours"`
	Error     *string  `json:"error"`
	Entries   *int     `json:"entries"`
	LeftOut   []string `json:"left_out"`
}

// EPSSState is how the EPSS scores stood for this scan.
type EPSSState struct {
	Status    string  `json:"status"`
	FetchedAt *string `json:"fetched_at"`
	Error     *string `json:"error"`
}

// ZeroWireState is how the Zero Wire feed stood for this scan, and the briefings that concern this Mac. Entries is nil
// when there is no feed.
type ZeroWireState struct {
	Status    string     `json:"status"`
	FetchedAt *string    `json:"fetched_at"`
	AgeHours  *float64   `json:"age_hours"`
	Error     *string    `json:"error"`
	Entries   *int       `json:"entries"`
	Briefings []Briefing `json:"briefings"`
}

// Briefing is a Zero Wire briefing that shares a CVE id with a finding or whose tags name an app or formula here, and
// the check of each formula it names against each of its CVE ids. Checks is nil in a findings.json written before
// checks were made.
type Briefing struct {
	Slug         string   `json:"slug"`
	Title        string   `json:"title"`
	LastReviewed string   `json:"last_reviewed"`
	CVEs         []string `json:"cves"`
	Findings     []string `json:"findings"`
	MatchedOn    []string `json:"matched_on"`
	Checks       []Check  `json:"checks"`
}

// Unchecked are the apps and formulae the briefing's tags name that no check covers: a possible match.
func (b Briefing) Unchecked() []string {
	unchecked := []string{}
	for _, hit := range b.MatchedOn {
		if !slices.ContainsFunc(b.Checks, func(c Check) bool { return hit == "formula:"+c.Formula }) {
			unchecked = append(unchecked, hit)
		}
	}
	return unchecked
}

// OSVState is how the OSV lookups of the checks stood for this scan: fresh, stale when a cached record stood in for a
// failed fetch (FetchedAt is the oldest such record's), unavailable when a lookup had no usable answer (FetchedAt is the
// oldest record's that stood in for the other lookups, nil when none did), or not-needed. A fresh one has an error when
// osv.json was malformed and every record was fetched again. Status is empty in a findings.json written before checks
// were made.
type OSVState struct {
	Status    string   `json:"status"`
	FetchedAt *string  `json:"fetched_at"`
	AgeHours  *float64 `json:"age_hours"`
	Error     *string  `json:"error"`
}

// osvState is how the OSV lookups stood at now, with the age of the old records that stood in for failed fetches. Its
// error is the failed lookup's, or else why osv.json was malformed.
func osvState(osv feeds.OSV, now time.Time) OSVState {
	fetchedAt, why := osv.FetchedAt(), osv.FetchError()
	if osv.State() == feeds.Unavailable {
		fetchedAt = osv.StandIn
	}
	if why == nil {
		why = osv.CacheError
	}
	return OSVState{Status: osv.State(), FetchedAt: fetchedAt, AgeHours: hoursSince(now, fetchedAt), Error: why}
}

// NewKEVEntry is a KEV entry added since the last scan saw the catalog, and what on this Mac it may concern.
type NewKEVEntry struct {
	CVEID             string   `json:"cveID"`
	DateAdded         string   `json:"dateAdded"`
	VendorProject     string   `json:"vendorProject"`
	Product           string   `json:"product"`
	VulnerabilityName string   `json:"vulnerabilityName"`
	PossibleMatch     bool     `json:"possible_match"`
	MatchedOn         []string `json:"matched_on"`
}

// Watermark is the newest KEV date a scan saw, never after its day, and the ids it saw on or after that date.
type Watermark struct {
	Date string   `json:"date"`
	IDs  []string `json:"ids"`
}

// Counts are the open findings by severity, leaving out suppressed ones, and how many are new, suppressed and resolved.
type Counts struct {
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Info       int `json:"info"`
	New        int `json:"new"`
	Suppressed int `json:"suppressed"`
	Resolved   int `json:"resolved"`
}

// BySeverity is the count of open findings of one severity.
func (c Counts) BySeverity(severity string) int {
	switch severity {
	case "critical":
		return c.Critical
	case "high":
		return c.High
	case "medium":
		return c.Medium
	case "low":
		return c.Low
	case "info":
		return c.Info
	}
	panic("unknown severity " + severity)
}

func (c *Counts) add(severity string) {
	switch severity {
	case "critical":
		c.Critical++
	case "high":
		c.High++
	case "medium":
		c.Medium++
	case "low":
		c.Low++
	case "info":
		c.Info++
	default:
		panic("unknown severity " + severity)
	}
}

// RankOrder orders findings worst first: by severity, then KEV entries first, then higher EPSS, then fingerprint.
func RankOrder(a, b Finding) int {
	epss := func(f Finding) float64 {
		if f.EPSS == nil {
			return -1
		}
		return *f.EPSS
	}
	kev := func(f Finding) int {
		if f.KEV {
			return 0
		}
		return 1
	}
	return cmp.Or(
		cmp.Compare(SeverityRank(a.Severity), SeverityRank(b.Severity)),
		cmp.Compare(kev(a), kev(b)),
		cmp.Compare(epss(b), epss(a)),
		cmp.Compare(a.Fingerprint, b.Fingerprint),
	)
}

// hoursSince is the hours from stamp to now, rounded to one decimal on the float's binary value as Python's round does,
// or nil with no stamp.
func hoursSince(now time.Time, stamp *string) *float64 {
	if stamp == nil {
		return nil
	}
	then, err := snapshot.ParseTime(*stamp)
	if err != nil {
		panic(fmt.Sprintf("the feed's fetched_at %q passed its checks but does not parse: %v", *stamp, err))
	}
	hours, err := strconv.ParseFloat(strconv.FormatFloat(now.Sub(then).Seconds()/3600, 'f', 1, 64), 64)
	if err != nil {
		panic(err)
	}
	return &hours
}

// CVEsIn are the CVE ids of every advisory brew vulns found, whose EPSS scores the analysis needs.
func CVEsIn(snap snapshot.Snapshot) []string {
	if !snap.Brew.Present || snap.Brew.Vulns == nil {
		return nil
	}
	var cves []string
	for _, item := range snap.Brew.Vulns.Findings {
		for _, advisory := range item.Vulnerabilities {
			for _, cve := range advisory.CVEs {
				if !slices.Contains(cves, cve) {
					cves = append(cves, cve)
				}
			}
		}
	}
	return cves
}

// Analyze turns the snapshot and the feeds into findings.json, against the last scan's findings and the suppressions
// in force at now. osv holds the lookups ZeroWireLookups asked for. reportPath is where the scan writes report.md.
func Analyze(snap snapshot.Snapshot, kev feeds.KEV, epss feeds.EPSS, zeroWire feeds.ZeroWire, osv feeds.OSV,
	previous *Previous, suppressions map[string]suppress.Rule, now time.Time, reportPath string) Doc {
	// A left-out entry's id and date passed their checks; only its text is withheld, so its CVE still counts as in KEV.
	kevIDs := map[string]bool{}
	kevState := KEVState{Status: kev.State(), FetchedAt: kev.FetchedAt(), AgeHours: hoursSince(now, kev.FetchedAt()),
		Error: kev.FetchError(), LeftOut: []string{}}
	if catalog := kev.Catalog; catalog != nil {
		for _, entry := range catalog.Entries {
			kevIDs[entry.CVEID] = true
		}
		for _, cve := range catalog.LeftOut {
			kevIDs[cve] = true
		}
		entries := len(catalog.Entries)
		kevState.Entries, kevState.LeftOut = &entries, catalog.LeftOut
	}
	fresh := slices.Concat(osUpdateFindings(snap), postureFindingsOf(snap), sharingFindings(snap), listenerFindings(snap),
		brewFindings(snap, kevIDs, epss.Scores), coverageFindings(snap, kev.Status))
	found := buildFindings(snap, fresh, previous)
	// The checks read the advisories brew vulns found or that were carried, so they follow them.
	advised := func(formula, cve string) bool {
		return slices.ContainsFunc(found, func(item Finding) bool {
			return item.Kind == "brew-vuln" && namesFormula(item.Formula.Name, formula) && slices.Contains(item.CVEs, cve)
		})
	}
	checks := zeroWireChecks(zeroWire.Briefings, snap, osv, advised, now)
	// The upgrade on offer for a zero-wire finding promises no more than brew vulns' advisory for the same formula and CVE.
	judge := upgradeJudge{results: osv.Results, now: now, advisories: slices.Clone(found)}
	found = append(found, zeroWireFindings(zeroWire.Briefings, checks, snap, advised, kevIDs, judge)...)
	found = append(found, carryZeroWire(previous, found, checks, snap, judge)...)
	// A finding carried from an earlier scan keeps that scan's slugs: the join starts over with this feed.
	for i := range found {
		found[i].ZeroWire = []string{}
	}
	resolved := markStatus(found, previous, suppressions, now)
	slices.SortFunc(found, RankOrder)
	newKEV, watermark := kevStudy(kev, previous, snap, now)
	zeroWireState := ZeroWireState{Status: zeroWire.State(), FetchedAt: zeroWire.FetchedAt(),
		AgeHours: hoursSince(now, zeroWire.FetchedAt()), Error: zeroWire.FetchError(),
		Briefings: zeroWireStudy(zeroWire.Briefings, found, snap, checks)}
	if zeroWire.Briefings != nil {
		entries := len(zeroWire.Briefings)
		zeroWireState.Entries = &entries
	}
	var counts Counts
	for _, item := range found {
		if item.Status != "suppressed" {
			counts.add(item.Severity)
		}
		switch item.Status {
		case "new":
			counts.New++
		case "suppressed":
			counts.Suppressed++
		}
	}
	counts.Resolved = len(resolved)
	if found == nil {
		found = []Finding{}
	}
	return Doc{
		Schema:          snapshot.Schema,
		GeneratedAt:     now.UTC().Format(snapshot.TimeFormat),
		SnapshotTakenAt: snap.TakenAt,
		ReportPath:      reportPath,
		KEV:             kevState,
		EPSS:            EPSSState{Status: epss.State(), FetchedAt: epss.FetchedAt(), Error: epss.FetchError()},
		ZeroWire:        zeroWireState,
		OSV:             osvState(osv, now),
		Counts:          counts,
		Findings:        found,
		Resolved:        resolved,
		NewKEV:          newKEV,
		KEVWatermark:    watermark,
	}
}
