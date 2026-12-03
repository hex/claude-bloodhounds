// ABOUTME: Checks a formula a Zero Wire briefing names against OSV's Bitnami version ranges for one CVE: fixed, affected,
// ABOUTME: or unverified with a reason; an affected check is a finding, carried until a later check or upgrade settles it.
package analyze

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/snapshot"
)

// The verdicts a check gives.
const (
	verdictFixed      = "fixed"
	verdictAffected   = "affected"
	verdictUnverified = "unverified"
)

// The keys a check stores in reason when it is unverified.
const (
	reasonOSVUnavailable  = "osv-unavailable"
	reasonNoRecord        = "no-bitnami-record"
	reasonVersionUnknown  = "version-unknown"
	reasonSeveralVersions = "several-versions"
	reasonSamePatchLine   = "same-patch-line"
	reasonOverLimit       = "over-limit"
	reasonRecordUnusable  = "record-unusable"
)

// ReasonLabels gives each reason key the words the report, the brief and the pane use for it.
var ReasonLabels = []struct{ Key, Label string }{
	{reasonOSVUnavailable, "OSV gave no usable answer and no cached record stood in"},
	{reasonNoRecord, "OSV has no Bitnami record of this formula for the CVE"},
	{reasonVersionUnknown, "the installed version is unknown or not a plain dotted version"},
	{reasonSeveralVersions, "more than one version is installed"},
	{reasonSamePatchLine, "the installed version is on the patch line of a Bitnami build, which may hold the fix or not"},
	{reasonOverLimit, fmt.Sprintf("the scan looks up %d CVE ids at most", feeds.OSVMaxCVEs)},
	{reasonRecordUnusable, "OSV's Bitnami record is in a form this check does not read"},
}

// ReasonLabel is a reason key's words; it panics on a key no check writes.
func ReasonLabel(key string) string {
	for _, label := range ReasonLabels {
		if label.Key == key {
			return label.Label
		}
	}
	panic("unknown check reason " + key)
}

// Check is a formula here checked against one CVE of a briefing: its installed version (nil when unknown), the verdict,
// the fixed version that decided it when there is one, why it is unverified, and the age in hours at the scan of the
// oldest record behind a fixed or affected verdict when a cached record older than 20 hours stood in for a failed fetch.
type Check struct {
	Formula        string   `json:"formula"`
	Installed      *string  `json:"installed"`
	CVE            string   `json:"cve"`
	Verdict        string   `json:"verdict"`
	FixedIn        *string  `json:"fixed_in"`
	Reason         *string  `json:"reason"`
	RecordAgeHours *float64 `json:"record_age_hours"`
}

// CheckLine says a check's verdict in words, cve standing for its CVE id as the caller writes it (a link or the id):
// "fixed here per OSV's Bitnami record: ruby 4.0.10 is at or past 4.0.10 (CVE-2026-1)", "affected: node 26.12.0 is
// below 26.12.1 (...)" or "could not verify brotli (...): <the reason's label>". A verdict an old cached record gave
// ends with its age: "(CVE-2026-1), from a record cached 21.0 h before the scan".
func CheckLine(check Check, cve string) string {
	formula := check.Formula
	if check.Installed != nil {
		formula += " " + *check.Installed
	}
	about := "(" + cve + ")"
	if check.RecordAgeHours != nil {
		about += fmt.Sprintf(", from a record cached %s h before the scan", pyvalue.Float(*check.RecordAgeHours))
	}
	switch {
	case check.Verdict == verdictFixed && check.FixedIn != nil:
		return fmt.Sprintf("fixed here per OSV's Bitnami record: %s is at or past %s %s", formula, *check.FixedIn, about)
	case check.Verdict == verdictFixed:
		return fmt.Sprintf("fixed here per OSV's Bitnami record: %s is outside every affected range %s", formula, about)
	case check.Verdict == verdictAffected && check.FixedIn != nil:
		return fmt.Sprintf("affected: %s is below %s %s", formula, *check.FixedIn, about)
	case check.Verdict == verdictAffected:
		return fmt.Sprintf("affected: %s %s", formula, about)
	case check.Verdict == verdictUnverified:
		return fmt.Sprintf("could not verify %s (%s): %s", check.Formula, cve, ReasonLabel(*check.Reason))
	}
	panic("unknown check verdict " + check.Verdict)
}

// Verdicts are the verdicts a check gives, and IsReason tells whether a key is one a check gives as its reason.
var Verdicts = []string{verdictFixed, verdictAffected, verdictUnverified}

func IsReason(key string) bool {
	return slices.ContainsFunc(ReasonLabels, func(label struct{ Key, Label string }) bool { return label.Key == key })
}

// bitnamiNames are the Bitnami package names of formulae Bitnami spells differently, beside the formula's own name.
var bitnamiNames = map[string][]string{"openjdk": {"java", "jre"}}

// bitnamiCandidates are the Bitnami package names a formula may go by: its name without tap and @version, then any
// other spelling bitnamiNames gives.
func bitnamiCandidates(formula string) []string {
	name := formula[strings.LastIndex(formula, "/")+1:]
	name, _, _ = strings.Cut(name, "@")
	return append([]string{name}, bitnamiNames[name]...)
}

// packageRevision is a Bitnami version with a package revision after its last hyphen, as in 27.0.1-1.
var packageRevision = regexp.MustCompile(`^(.+)-[0-9]+$`)

// bound is a version in a Bitnami range: the text OSV gives, the version without a package revision, its key, and
// whether it had one. A bound with a revision is a Bitnami build of that version, which may or may not hold a fix the
// version itself lacks.
type bound struct {
	text    string
	version string
	key     []string
	revised bool
}

func parseBound(text string) (bound, bool) {
	version, revised := text, false
	if match := packageRevision.FindStringSubmatch(text); match != nil {
		version, revised = match[1], true
	}
	key, ok := versionKey(version)
	return bound{text, version, key, revised}, ok
}

// patchLine is a version key's first three parts, with zeros for any it lacks.
func patchLine(key []string) []string {
	line := slices.Clone(key)
	for len(line) < 3 {
		line = append(line, "0")
	}
	return line[:3]
}

// A three-way answer: whether an installed version meets a condition, or that it cannot be told.
type answer int

const (
	no answer = iota
	yes
	unknown
)

func both(a, b answer) answer {
	switch {
	case a == no || b == no:
		return no
	case a == unknown || b == unknown:
		return unknown
	}
	return yes
}

// order is where installed lies against b: -1 below, 0 at, 1 above, or ok false when installed shares the patch line
// of a revised bound.
func order(installed []string, b bound) (int, bool) {
	if !b.revised {
		return compareKeys(installed, b.key), true
	}
	side := compareKeys(patchLine(installed), patchLine(b.key))
	return side, side != 0
}

// holds answers whether installed is at or past b (atLeast) or, when not atLeast, below b or at it when inclusive.
func holds(installed []string, b bound, atLeast, inclusive bool) answer {
	side, known := order(installed, b)
	switch {
	case !known:
		return unknown
	case atLeast && side >= 0, !atLeast && (side < 0 || inclusive && side == 0):
		return yes
	}
	return no
}

// interval is an affected interval of a range: from its introduced version to its fixed version (excluded) or its
// last_affected version (included), or without end when to is nil.
type interval struct {
	from      bound
	to        *bound
	inclusive bool
}

func (i interval) contains(installed []string) answer {
	inside := holds(installed, i.from, true, false)
	if i.to == nil {
		return inside
	}
	return both(inside, holds(installed, *i.to, false, i.inclusive))
}

// intervals reads a range's events as intervals: each event one introduced, fixed or last_affected version that
// parses, in strictly rising order, every fixed or last_affected closing an introduced one. Anything else is false.
func intervals(events []map[string]string) ([]interval, bool) {
	var found []interval
	var previous []string
	open := false
	for _, event := range events {
		if len(event) != 1 {
			return nil, false
		}
		for kind, text := range event {
			b, ok := parseBound(text)
			if !ok || previous != nil && compareKeys(previous, b.key) >= 0 {
				return nil, false
			}
			previous = b.key
			switch {
			case kind == "introduced" && !open:
				found = append(found, interval{from: b})
				open = true
			case (kind == "fixed" || kind == "last_affected") && open:
				found[len(found)-1].to, found[len(found)-1].inclusive = &b, kind == "last_affected"
				open = false
			default:
				return nil, false
			}
		}
	}
	return found, len(found) > 0
}

// reading is what one Bitnami record says of an installed version: affected, fixed, on a revised bound's patch line,
// or unusable; with the fixed version that decides it, when one does.
type reading struct {
	says  string
	fixed *bound
}

// readRecord reads a record's ranges for the package name. It counts only when it is not withdrawn, lists no bare
// versions, and has at least one ECOSYSTEM or SEMVER range for name in the Bitnami ecosystem, every such range readable.
func readRecord(record *feeds.OSVRecord, name string, installed []string) reading {
	unusable := reading{says: reasonRecordUnusable}
	if record.Withdrawn != "" {
		return unusable
	}
	var all []interval
	for _, affected := range record.Affected {
		if affected.Package.Ecosystem != "Bitnami" || affected.Package.Name != name {
			continue
		}
		if len(affected.Versions) > 0 {
			return unusable
		}
		for _, r := range affected.Ranges {
			if r.Type != "ECOSYSTEM" && r.Type != "SEMVER" {
				continue
			}
			found, ok := intervals(r.Events)
			if !ok {
				return unusable
			}
			all = append(all, found...)
		}
	}
	if len(all) == 0 {
		return unusable
	}
	uncertain := false
	var passed *bound
	for _, i := range all {
		switch i.contains(installed) {
		case yes:
			var fixed *bound
			if i.to != nil && !i.inclusive {
				fixed = i.to
			}
			return reading{says: verdictAffected, fixed: fixed}
		case unknown:
			uncertain = true
		}
		if i.to != nil && !i.inclusive && holds(installed, *i.to, true, false) == yes &&
			(passed == nil || compareKeys(i.to.key, passed.key) > 0) {
			passed = i.to
		}
	}
	if uncertain {
		return reading{says: reasonSamePatchLine}
	}
	return reading{says: verdictFixed, fixed: passed}
}

// checkCVE checks the formula, installed as Homebrew lists it (nil when it does not), against cve with OSV's lookup
// results. advised is true when brew vulns has an open advisory of the formula for cve, which makes it affected.
// Otherwise it is affected when any Bitnami record holds the installed version, fixed when every name OSV answered for
// has a record that clears it, and unverified for anything less. A fixed or affected verdict from a cached record that
// stood in for a failed fetch carries that record's age at now.
func checkCVE(formula string, installed *snapshot.Installed, cve string, results map[feeds.OSVKey]feeds.OSVResult, advised bool,
	now time.Time) Check {
	check := Check{Formula: formula, CVE: cve}
	if installed != nil {
		check.Installed = installed.Version
	}
	unverified := func(reason string) Check {
		check.Verdict, check.Reason = verdictUnverified, &reason
		return check
	}
	if advised {
		check.Verdict = verdictAffected
		return check
	}
	if installed == nil || installed.Version == nil {
		return unverified(reasonVersionUnknown)
	}
	if installed.SeveralVersions {
		return unverified(reasonSeveralVersions)
	}
	key, ok := versionKey(*installed.Version)
	if !ok {
		return unverified(reasonVersionUnknown)
	}
	says := map[string]bool{}
	var clear *bound
	var oldest *float64
	for _, name := range bitnamiCandidates(formula) {
		result, looked := results[feeds.OSVKey{CVE: cve, Candidate: name}]
		if !looked {
			panic(fmt.Sprintf("OSV was not asked about %s for %s", cve, name))
		}
		if result.Outcome != feeds.OSVFound {
			says[result.Outcome] = true
			continue
		}
		read := readRecord(result.Record, name, key)
		age := hoursSince(now, result.StandIn)
		if read.says == verdictAffected {
			check.Verdict, check.FixedIn, check.RecordAgeHours = verdictAffected, boundText(read.fixed), age
			return check
		}
		says[read.says] = true
		if read.says == verdictFixed && read.fixed != nil && (clear == nil || compareKeys(read.fixed.key, clear.key) > 0) {
			clear = read.fixed
		}
		if read.says == verdictFixed && age != nil && (oldest == nil || *age > *oldest) {
			oldest = age
		}
	}
	for _, reason := range []struct{ said, reason string }{
		{reasonRecordUnusable, reasonRecordUnusable},
		{reasonSamePatchLine, reasonSamePatchLine},
		{feeds.OSVUnavailable, reasonOSVUnavailable},
		{feeds.OSVOverLimit, reasonOverLimit},
	} {
		if says[reason.said] {
			return unverified(reason.reason)
		}
	}
	if !says[verdictFixed] {
		return unverified(reasonNoRecord)
	}
	check.Verdict, check.FixedIn, check.RecordAgeHours = verdictFixed, boundText(clear), oldest
	return check
}

// boundText is a bound as OSV gives it, with any package revision, or nil with no bound.
func boundText(b *bound) *string {
	if b == nil {
		return nil
	}
	text := b.text
	return &text
}

// upgradeJudge labels the upgrade on offer for a scan's zero-wire findings: results and now are the scan's OSV lookups
// and time, and advisories are its findings so far, among them the brew vulns advisories it found or carried.
type upgradeJudge struct {
	results    map[feeds.OSVKey]feeds.OSVResult
	now        time.Time
	advisories []Finding
}

// reach is the upgrade key for upgrading formula to target against cve: what a check of target would say with the
// scan's OSV results, and never more than an open brew vulns advisory of the formula for cve says of the same upgrade.
// Fixed reaches the fix and affected falls short. Unverified, for any reason or because the scan did not look the CVE
// up, leaves the fix unverified.
func (j upgradeJudge) reach(formula, cve, target string) string {
	key := j.checked(formula, cve, target)
	for _, item := range j.advisories {
		if item.Kind == "brew-vuln" && namesFormula(item.Formula.Name, formula) && slices.Contains(item.CVEs, cve) &&
			item.Formula.Upgrade != nil && promise(*item.Formula.Upgrade) < promise(key) {
			key = *item.Formula.Upgrade
		}
	}
	return key
}

// checked is the upgrade key a check of target against cve gives with the scan's OSV results.
func (j upgradeJudge) checked(formula, cve, target string) string {
	for _, name := range bitnamiCandidates(formula) {
		if _, looked := j.results[feeds.OSVKey{CVE: cve, Candidate: name}]; !looked {
			return fixUnverified
		}
	}
	switch checkCVE(formula, &snapshot.Installed{Name: formula, Version: &target}, cve, j.results, false, j.now).Verdict {
	case verdictFixed:
		return reachesFix
	case verdictAffected:
		return shortOfFix
	}
	return fixUnverified
}

// promise ranks an upgrade key by how much it promises: short of the fix least, then unverified, then the fix.
func promise(key string) int {
	switch key {
	case shortOfFix:
		return 0
	case fixUnverified:
		return 1
	case reachesFix:
		return 2
	}
	panic("unknown upgrade key " + key)
}

// installedFormula is the formula Homebrew lists by name, nil when it lists none; cask is true when the name is a cask's.
func installedFormula(snap snapshot.Snapshot, name string) (installed *snapshot.Installed, cask bool) {
	for i, entry := range snap.Brew.Installed {
		switch {
		case entry.Name == name && !entry.Cask:
			return &snap.Brew.Installed[i], false
		case entry.Name == name:
			cask = true
		}
	}
	return nil, cask
}

// comparable reports whether an installed formula has one version a check can compare, so OSV is worth asking.
func comparable(installed *snapshot.Installed) bool {
	if installed == nil || installed.Version == nil || installed.SeveralVersions {
		return false
	}
	_, ok := versionKey(*installed.Version)
	return ok
}

// zeroWireFindings are the findings of the affected checks, one per formula and CVE id, leaving out a check that is
// affected because brew vulns has an open advisory for it: that advisory is the finding. KEV makes one critical, as it
// does an advisory. EPSS scores are fetched before the checks are made, so these findings have none. judge labels the
// upgrade on offer.
func zeroWireFindings(briefings []feeds.Briefing, checks map[string][]Check, snap snapshot.Snapshot,
	advised func(formula, cve string) bool, kevIDs map[string]bool, judge upgradeJudge) []Finding {
	var found []Finding
	seen := map[string]bool{}
	for _, briefing := range briefings {
		for _, check := range checks[briefing.Slug] {
			fingerprint := zeroWireFingerprint(check.CVE, check.Formula)
			if check.Verdict != verdictAffected || advised(check.Formula, check.CVE) || seen[fingerprint] {
				continue
			}
			seen[fingerprint] = true
			found = append(found, zeroWireFinding(check, snap, kevIDs[check.CVE], judge))
		}
	}
	return found
}

// outdatedName is the name brew outdated gives the formula brew list names name: in full for a formula from a tap. It is
// name itself when brew outdated does not list the formula.
func outdatedName(snap snapshot.Snapshot, name string) string {
	for _, entry := range snap.Brew.Outdated {
		if !entry.Cask && namesFormula(entry.Name, name) {
			return entry.Name
		}
	}
	return name
}

func zeroWireFingerprint(cve, formula string) string {
	return "zero-wire:" + cve + ":" + formula
}

func zeroWireFinding(check Check, snap snapshot.Snapshot, inKEV bool, judge upgradeJudge) Finding {
	version := *check.Installed
	fixed := []string{}
	evidence := fmt.Sprintf("OSV's Bitnami ranges for %s hold %s %s; ", check.CVE, check.Formula, version)
	if check.FixedIn != nil {
		fixed = append(fixed, *check.FixedIn)
		evidence += "fixed in " + *check.FixedIn
		if b, _ := parseBound(*check.FixedIn); b.revised {
			evidence += fmt.Sprintf(", a Bitnami build of %s, so %[1]s itself may or may not hold the fix", b.version)
		}
		evidence += "."
	} else {
		evidence += "no fixed version is listed."
	}
	severity := "high"
	if inKEV {
		severity = "critical"
		evidence += " CISA lists it as exploited in the wild (KEV)."
	}
	fix, upgradeTo, upgrade := upgradeOffer(snap.Brew.Outdated, outdatedName(snap, check.Formula), checkedAtInstalled,
		func(target string) string { return judge.reach(check.Formula, check.CVE, target) })
	found := newFinding(zeroWireFingerprint(check.CVE, check.Formula), "zero-wire", "zero-wire", severity,
		fmt.Sprintf("%s %s is affected by %s", check.Formula, version, check.CVE), evidence, fix)
	found.CVEs = []string{check.CVE}
	found.KEV = inKEV
	found.Formula = &Formula{Name: check.Formula, Version: version, FixedVersions: fixed, UpgradeTo: upgradeTo, Upgrade: upgrade}
	return found
}

// carryZeroWire returns the last scan's zero-wire findings this scan did not find again, carried with the time of the
// scan that last found them. Only proof settles one: a check of the formula against the CVE that says fixed, Homebrew
// gone, or brew list read without the formula. Anything else (OSV unreachable or over the limit, the briefing gone, brew
// list unread, an open brew vulns advisory, the version unknown or changed) leaves it open, whatever the version. judge
// labels the upgrade on offer.
func carryZeroWire(previous *Previous, have []Finding, checks map[string][]Check, snap snapshot.Snapshot,
	judge upgradeJudge) []Finding {
	if previous == nil {
		return nil
	}
	settled := map[string]bool{}
	for _, item := range have {
		settled[item.Fingerprint] = true
	}
	for _, list := range checks {
		for _, check := range list {
			if check.Verdict == verdictFixed {
				settled[zeroWireFingerprint(check.CVE, check.Formula)] = true
			}
		}
	}
	var carried []Finding
	for _, old := range previous.Findings {
		if old.Kind != "zero-wire" || settled[old.Fingerprint] || formulaGone(old.Formula.Name, snap) {
			continue
		}
		settled[old.Fingerprint] = true
		item := old
		if item.CarriedFrom == nil || *item.CarriedFrom == "" {
			item.CarriedFrom = previous.SnapshotTakenAt
		}
		formula := *old.Formula
		installed, _ := installedFormula(snap, formula.Name)
		if installed != nil && installed.Version != nil && *installed.Version != formula.Version {
			item.Fix = fmt.Sprintf("Carried from an earlier scan; %s is %s now, and this finding stays open until a check "+
				"finds that version fixed.", formula.Name, *installed.Version)
			formula.UpgradeTo, formula.Upgrade = nil, nil
		} else {
			// A finding names one CVE; one that names another count is judged against none, so its fix stays unverified.
			cve := ""
			if len(old.CVEs) == 1 {
				cve = old.CVEs[0]
			}
			item.Fix, formula.UpgradeTo, formula.Upgrade = upgradeOffer(snap.Brew.Outdated, outdatedName(snap, formula.Name),
				checkedAtInstalled, func(target string) string { return judge.reach(formula.Name, cve, target) })
		}
		item.Formula = &formula
		carried = append(carried, item)
	}
	return carried
}

// formulaGone reports whether Homebrew is gone, or brew list was read and lists no formula by the name.
func formulaGone(name string, snap snapshot.Snapshot) bool {
	if !snap.Brew.Present {
		return true
	}
	installed, _ := installedFormula(snap, name)
	return snap.Brew.Installed != nil && installed == nil
}
