// ABOUTME: Tests the version check of a Zero Wire match against OSV's Bitnami ranges: each boundary of a range, the
// ABOUTME: patch line a suffixed Bitnami bound covers, records a check cannot read, and every reason a check is unverified.
package analyze

import (
	"reflect"
	"strconv"
	"testing"
	"time"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/snapshot"
)

const testCVE = "CVE-2026-132825"

// checkedAt is when the checks run.
var checkedAt = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

// events is a SEMVER range's events from kind and version pairs.
func events(pairs ...string) []map[string]string {
	list := []map[string]string{}
	for i := 0; i < len(pairs); i += 2 {
		list = append(list, map[string]string{pairs[i]: pairs[i+1]})
	}
	return list
}

// record is a Bitnami record for name with one SEMVER range of the events.
func record(name string, list []map[string]string) *feeds.OSVRecord {
	return &feeds.OSVRecord{ID: "BIT-" + name + "-2026-132825", Aliases: []string{testCVE}, Affected: []feeds.OSVAffected{{
		Package: feeds.OSVPackage{Ecosystem: "Bitnami", Name: name}, Ranges: []feeds.OSVRange{{Type: "SEMVER", Events: list}}}}}
}

// found are the lookup results of testCVE: each name's record, or none.
func found(records map[string]*feeds.OSVRecord) map[feeds.OSVKey]feeds.OSVResult {
	results := map[feeds.OSVKey]feeds.OSVResult{}
	for name, r := range records {
		if r == nil {
			results[feeds.OSVKey{CVE: testCVE, Candidate: name}] = feeds.OSVResult{Outcome: feeds.OSVNoRecord}
		} else {
			results[feeds.OSVKey{CVE: testCVE, Candidate: name}] = feeds.OSVResult{Outcome: feeds.OSVFound, Record: r}
		}
	}
	return results
}

func installedAt(version string) *snapshot.Installed {
	return &snapshot.Installed{Name: "ruby", Version: &version}
}

func ptr(text string) *string { return &text }

var rubyRanges = record("ruby", events("introduced", "0", "fixed", "3.3.14", "introduced", "3.4.0", "fixed", "3.4.13",
	"introduced", "4.0.0", "fixed", "4.0.10"))

func TestAnInstalledVersionIsCheckedAgainstTheReleaseLineItIsOn(t *testing.T) {
	cases := []struct {
		installed string
		verdict   string
		fixedIn   *string
	}{
		{"4.0.10", "fixed", ptr("4.0.10")},
		{"4.0.9", "affected", ptr("4.0.10")},
		{"4.0.0", "affected", ptr("4.0.10")},
		{"4.0.10_1", "fixed", ptr("4.0.10")},
		{"3.4.12", "affected", ptr("3.4.13")},
		{"3.4.13", "fixed", ptr("3.4.13")},
		{"3.3.20", "fixed", ptr("3.3.14")},
		{"3.3.13", "affected", ptr("3.3.14")},
		{"5.0.0", "fixed", ptr("4.0.10")},
	}
	for _, c := range cases {
		got := checkCVE("ruby", installedAt(c.installed), testCVE, found(map[string]*feeds.OSVRecord{"ruby": rubyRanges}), false,
			checkedAt)

		want := Check{Formula: "ruby", Installed: ptr(c.installed), CVE: testCVE, Verdict: c.verdict, FixedIn: c.fixedIn}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ruby %s: check = %v, want %v", c.installed, describe(got), describe(want))
		}
	}
}

func TestLastAffectedIsInclusiveAndAnOpenRangeHasNoFix(t *testing.T) {
	cases := []struct {
		list      []map[string]string
		installed string
		verdict   string
	}{
		{events("introduced", "1.0", "last_affected", "1.2.3"), "1.2.3", "affected"},
		{events("introduced", "1.0", "last_affected", "1.2.3"), "1.2.4", "fixed"},
		{events("introduced", "1.0", "last_affected", "1.2.3"), "0.9", "fixed"},
		{events("introduced", "2.0"), "2.5", "affected"},
		{events("introduced", "2.0"), "1.9", "fixed"},
	}
	for _, c := range cases {
		got := checkCVE("ruby", installedAt(c.installed), testCVE, found(map[string]*feeds.OSVRecord{"ruby": record("ruby", c.list)}),
			false, checkedAt)

		want := Check{Formula: "ruby", Installed: ptr(c.installed), CVE: testCVE, Verdict: c.verdict}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%v at %s: check = %v, want %v", c.list, c.installed, describe(got), describe(want))
		}
	}
}

func TestASuffixedBitnamiBoundLeavesItsWholePatchLineUnverified(t *testing.T) {
	java := record("java", events("introduced", "0", "fixed", "8.0.513", "introduced", "17.0.0", "fixed", "17.0.21-1",
		"introduced", "27.0.0", "fixed", "27.0.1-1"))
	line := record("java", events("introduced", "0", "fixed", "4.0.0-1"))
	cases := []struct {
		r         *feeds.OSVRecord
		installed string
		verdict   string
		fixedIn   *string
		reason    *string
	}{
		{java, "27.0.1", "unverified", nil, ptr("same-patch-line")},
		{java, "27.0.1.2", "unverified", nil, ptr("same-patch-line")},
		{java, "27.0.0", "affected", ptr("27.0.1-1"), nil},
		{java, "27.0.2", "fixed", ptr("27.0.1-1"), nil},
		{java, "17.0.20", "affected", ptr("17.0.21-1"), nil},
		{java, "17.0.22", "fixed", ptr("17.0.21-1"), nil},
		{java, "8.0.513", "fixed", ptr("8.0.513"), nil},
		{line, "4.0", "unverified", nil, ptr("same-patch-line")},
		{line, "4.0.0.1", "unverified", nil, ptr("same-patch-line")},
		{line, "3.9", "affected", ptr("4.0.0-1"), nil},
		{line, "4.0.1", "fixed", ptr("4.0.0-1"), nil},
	}
	for _, c := range cases {
		installed := &snapshot.Installed{Name: "openjdk", Version: &c.installed}
		got := checkCVE("openjdk", installed, testCVE, found(map[string]*feeds.OSVRecord{"openjdk": nil, "java": c.r, "jre": nil}),
			false, checkedAt)

		want := Check{Formula: "openjdk", Installed: ptr(c.installed), CVE: testCVE, Verdict: c.verdict, FixedIn: c.fixedIn,
			Reason: c.reason}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: check = %v, want %v", c.installed, describe(got), describe(want))
		}
	}
}

func TestAnUpgradeOntoASuffixedBitnamiBoundsPatchLineLeavesTheFixUnverified(t *testing.T) {
	java := record("java", events("introduced", "0", "fixed", "27.0.1-1"))
	installed := snapshot.Installed{Name: "openjdk", Version: ptr("27.0.0")}
	results := found(map[string]*feeds.OSVRecord{"openjdk": nil, "java": java, "jre": nil})
	check := checkCVE("openjdk", &installed, testCVE, results, false, checkedAt)
	evidence := "OSV's Bitnami ranges for " + testCVE + " hold openjdk 27.0.0; fixed in 27.0.1-1, a Bitnami build of 27.0.1, " +
		"so 27.0.1 itself may or may not hold the fix."
	cases := []struct {
		current string
		upgrade string
		label   string
	}{
		{"27.0.1", "fix-unverified", "fix unverified"},
		{"27.0.1.2", "fix-unverified", "fix unverified"},
		{"27.0.2", "reaches-fix", "fixed by the upgrade"},
		{"27.0.0_1", "short-of-fix", "not fixed by the upgrade"},
	}
	text := func(value *string) string {
		if value == nil {
			return "nil"
		}
		return *value
	}
	for _, c := range cases {
		snap := snapshot.Snapshot{Brew: snapshot.Brew{Present: true, Installed: []snapshot.Installed{installed},
			Outdated: []snapshot.Outdated{{Name: "openjdk", Installed: "27.0.0", Current: c.current}}}}
		fix := "brew upgrade openjdk (27.0.0 to " + c.current + "): " + c.label

		finding := zeroWireFinding(check, snap, false, newUpgradeJudge(results, checkedAt, nil))
		carried := carryZeroWire(&Previous{SnapshotTakenAt: ptr("2026-11-19T09:00:00Z"), Findings: []Finding{finding}}, nil, nil,
			snap, newUpgradeJudge(results, checkedAt, nil))

		if finding.Fix != fix || text(finding.Formula.Upgrade) != c.upgrade || finding.Evidence != evidence {
			t.Errorf("to %s: finding = %q, %s, %q; want %q, %s, %q", c.current, finding.Fix, text(finding.Formula.Upgrade),
				finding.Evidence, fix, c.upgrade, evidence)
		}
		if len(carried) != 1 || carried[0].Fix != fix || text(carried[0].Formula.Upgrade) != c.upgrade {
			t.Errorf("to %s: carried = %v; want one with %q, %s", c.current, carried, fix, c.upgrade)
		}
	}
}

func TestAnUpgradeReadsAsACheckOfTheTargetVersionWould(t *testing.T) {
	installed := snapshot.Installed{Name: "ruby", Version: ptr("3.3.13")}
	results := found(map[string]*feeds.OSVRecord{"ruby": rubyRanges})
	check := checkCVE("ruby", &installed, testCVE, results, false, checkedAt)
	cases := []struct {
		current string
		upgrade string
		label   string
	}{
		{"3.3.14", "reaches-fix", "fixed by the upgrade"},
		{"3.4.5", "short-of-fix", "not fixed by the upgrade"},
		{"4.0.9", "short-of-fix", "not fixed by the upgrade"},
		{"4.0.10", "reaches-fix", "fixed by the upgrade"},
	}
	text := func(value *string) string {
		if value == nil {
			return "nil"
		}
		return *value
	}
	for _, c := range cases {
		snap := snapshot.Snapshot{Brew: snapshot.Brew{Present: true, Installed: []snapshot.Installed{installed},
			Outdated: []snapshot.Outdated{{Name: "ruby", Installed: "3.3.13", Current: c.current}}}}
		fix := "brew upgrade ruby (3.3.13 to " + c.current + "): " + c.label

		finding := zeroWireFinding(check, snap, false, newUpgradeJudge(results, checkedAt, nil))
		carried := carryZeroWire(&Previous{SnapshotTakenAt: ptr("2026-11-19T09:00:00Z"), Findings: []Finding{finding}}, nil, nil,
			snap, newUpgradeJudge(results, checkedAt, nil))

		if finding.Fix != fix || text(finding.Formula.Upgrade) != c.upgrade {
			t.Errorf("to %s: finding = %q, %s; want %q, %s", c.current, finding.Fix, text(finding.Formula.Upgrade), fix, c.upgrade)
		}
		if len(carried) != 1 || carried[0].Fix != fix || text(carried[0].Formula.Upgrade) != c.upgrade {
			t.Errorf("to %s: carried = %q, %s; want %q, %s", c.current, carried[0].Fix, text(carried[0].Formula.Upgrade), fix,
				c.upgrade)
		}
	}

	// A finding carried through a scan whose lookup failed, or that did not look the CVE up, has no check to go by.
	snap := snapshot.Snapshot{Brew: snapshot.Brew{Present: true, Installed: []snapshot.Installed{installed},
		Outdated: []snapshot.Outdated{{Name: "ruby", Installed: "3.3.13", Current: "4.0.10"}}}}
	finding := zeroWireFinding(check, snap, false, newUpgradeJudge(results, checkedAt, nil))
	unavailable := map[feeds.OSVKey]feeds.OSVResult{{CVE: testCVE, Candidate: "ruby"}: {Outcome: feeds.OSVUnavailable}}
	for name, lookups := range map[string]map[feeds.OSVKey]feeds.OSVResult{"unavailable": unavailable, "not looked up": {}} {
		carried := carryZeroWire(&Previous{SnapshotTakenAt: ptr("2026-11-19T09:00:00Z"), Findings: []Finding{finding}}, nil, nil,
			snap, newUpgradeJudge(lookups, checkedAt, nil))
		if want := "brew upgrade ruby (3.3.13 to 4.0.10): fix unverified"; len(carried) != 1 || carried[0].Fix != want ||
			text(carried[0].Formula.Upgrade) != "fix-unverified" {
			t.Errorf("%s: carried = %v; want one with %q, fix-unverified", name, carried, want)
		}
	}
}

func TestAnUpgradePromisesNoMoreThanTheLeastOfItsCheckAndEveryAdvisoryOfTheFormulaForTheCVE(t *testing.T) {
	results := found(map[string]*feeds.OSVRecord{"ruby": rubyRanges})
	advisory := func(formula, cve, upgrade string) Finding {
		return Finding{Fingerprint: "brew-vuln:" + formula + ":" + cve, Kind: "brew-vuln", CVEs: []string{cve},
			Formula: &Formula{Name: formula, Version: "3.3.13", Upgrade: &upgrade}}
	}
	cases := []struct {
		name       string
		results    map[feeds.OSVKey]feeds.OSVResult
		target     string
		advisories []Finding
		want       string
	}{
		{"a check short of the fix beside an advisory that reaches it", results, "4.0.9",
			[]Finding{advisory("ruby", testCVE, "reaches-fix")}, "short-of-fix"},
		{"a CVE not looked up beside an advisory short of the fix", map[feeds.OSVKey]feeds.OSVResult{}, "4.0.10",
			[]Finding{advisory("ruby", testCVE, "short-of-fix")}, "short-of-fix"},
		{"a CVE not looked up beside an advisory that reaches the fix", map[feeds.OSVKey]feeds.OSVResult{}, "4.0.10",
			[]Finding{advisory("ruby", testCVE, "reaches-fix")}, "fix-unverified"},
		{"a check that reaches the fix beside an unverified advisory, then one short of it", results, "4.0.10",
			[]Finding{advisory("ruby", testCVE, "fix-unverified"), advisory("ruby", testCVE, "short-of-fix")}, "short-of-fix"},
		{"a check that reaches the fix beside an advisory of the formula from a tap", results, "4.0.10",
			[]Finding{advisory("example/tap/ruby", testCVE, "short-of-fix")}, "short-of-fix"},
		{"an advisory of the formula for another CVE", results, "4.0.10",
			[]Finding{advisory("ruby", "CVE-2026-999", "short-of-fix")}, "reaches-fix"},
		{"an advisory of another formula for the CVE", results, "4.0.10",
			[]Finding{advisory("python", testCVE, "short-of-fix")}, "reaches-fix"},
		{"no advisory", results, "4.0.10", nil, "reaches-fix"},
	}
	for _, c := range cases {
		if got := newUpgradeJudge(c.results, checkedAt, c.advisories)("ruby", testCVE, c.target); got != c.want {
			t.Errorf("%s: upgrade to %s = %s, want %s", c.name, c.target, got, c.want)
		}
	}
}

func TestOpenJDKIsLookedUpAsJavaAndJRE(t *testing.T) {
	for formula, want := range map[string][]string{
		"openjdk@21": {"openjdk", "java", "jre"}, "openjdk": {"openjdk", "java", "jre"}, "ruby": {"ruby"},
		"hashicorp/tap/terraform": {"terraform"}, "node@22": {"node"},
	} {
		if got := bitnamiCandidates(formula); !reflect.DeepEqual(got, want) {
			t.Errorf("bitnamiCandidates(%s) = %q, want %q", formula, got, want)
		}
	}
}

func TestWithSeveralRecordsAnyAffectedWinsAndFixedNeedsEveryRecordToClearIt(t *testing.T) {
	clears := record("java", events("introduced", "0", "fixed", "21.0.5"))
	holds := record("jre", events("introduced", "0", "fixed", "21.0.9"))
	cases := []struct {
		name    string
		results map[feeds.OSVKey]feeds.OSVResult
		verdict string
		fixedIn *string
		reason  *string
	}{
		{"java clears, jre has no record", found(map[string]*feeds.OSVRecord{"openjdk": nil, "java": clears, "jre": nil}),
			"fixed", ptr("21.0.5"), nil},
		{"java clears, jre holds", found(map[string]*feeds.OSVRecord{"openjdk": nil, "java": clears, "jre": holds}),
			"affected", ptr("21.0.9"), nil},
		{"java clears, jre unavailable", map[feeds.OSVKey]feeds.OSVResult{
			{CVE: testCVE, Candidate: "openjdk"}: {Outcome: feeds.OSVNoRecord},
			{CVE: testCVE, Candidate: "java"}:    {Outcome: feeds.OSVFound, Record: clears},
			{CVE: testCVE, Candidate: "jre"}:     {Outcome: feeds.OSVUnavailable}}, "unverified", nil, ptr("osv-unavailable")},
		{"no record at all", found(map[string]*feeds.OSVRecord{"openjdk": nil, "java": nil, "jre": nil}),
			"unverified", nil, ptr("no-bitnami-record")},
	}
	for _, c := range cases {
		installed := &snapshot.Installed{Name: "openjdk@21", Version: ptr("21.0.7")}
		got := checkCVE("openjdk@21", installed, testCVE, c.results, false, checkedAt)

		want := Check{Formula: "openjdk@21", Installed: ptr("21.0.7"), CVE: testCVE, Verdict: c.verdict, FixedIn: c.fixedIn,
			Reason: c.reason}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: check = %v, want %v", c.name, describe(got), describe(want))
		}
	}
}

func TestARecordTheCheckCannotReadLeavesItUnverified(t *testing.T) {
	good := events("introduced", "0", "fixed", "4.0.10")
	withdrawn := record("ruby", good)
	withdrawn.Withdrawn = "2026-11-01T00:00:00Z"
	listed := record("ruby", good)
	listed.Affected[0].Versions = []string{"4.0.9"}
	gitOnly := record("ruby", good)
	gitOnly.Affected[0].Ranges[0].Type = "GIT"
	otherEcosystem := record("ruby", good)
	otherEcosystem.Affected[0].Package.Ecosystem = "RubyGems"
	noRanges := record("ruby", good)
	noRanges.Affected[0].Ranges = nil
	cases := map[string]*feeds.OSVRecord{
		"withdrawn":              withdrawn,
		"a versions list":        listed,
		"GIT ranges only":        gitOnly,
		"another ecosystem":      otherEcosystem,
		"another package":        record("ruby-min", good),
		"no ranges":              noRanges,
		"a limit event":          record("ruby", events("introduced", "0", "limit", "5.0")),
		"two kinds in one event": record("ruby", []map[string]string{{"introduced": "0", "fixed": "4.0.10"}}),
		"a pre-release":          record("ruby", events("introduced", "0", "fixed", "4.0.10-rc1")),
		"versions out of order":  record("ruby", events("introduced", "4.0.0", "fixed", "3.9")),
		"equal versions":         record("ruby", events("introduced", "4.0.0", "fixed", "4.0.0-1")),
		"a fix with no start":    record("ruby", events("fixed", "4.0.10")),
		"two starts in a row":    record("ruby", events("introduced", "0", "introduced", "1.0", "fixed", "4.0.10")),
		"an empty version":       record("ruby", events("introduced", "")),
		"an empty event":         record("ruby", []map[string]string{{}}),
		"a link as a version":    record("ruby", events("introduced", "0", "fixed", "[4.0.10](https://example.invalid) | x")),
	}
	for name, r := range cases {
		got := checkCVE("ruby", installedAt("4.0.11"), testCVE, found(map[string]*feeds.OSVRecord{"ruby": r}), false, checkedAt)

		want := Check{Formula: "ruby", Installed: ptr("4.0.11"), CVE: testCVE, Verdict: "unverified", Reason: ptr("record-unusable")}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: check = %v, want %v", name, describe(got), describe(want))
		}
	}
	withGit := record("ruby", good)
	withGit.Affected[0].Ranges = append(withGit.Affected[0].Ranges, feeds.OSVRange{Type: "GIT", Events: events("introduced", "abc")})
	got := checkCVE("ruby", installedAt("4.0.11"), testCVE, found(map[string]*feeds.OSVRecord{"ruby": withGit}), false, checkedAt)
	if want := (Check{Formula: "ruby", Installed: ptr("4.0.11"), CVE: testCVE, Verdict: "fixed", FixedIn: ptr("4.0.10")}); !reflect.DeepEqual(got, want) {
		t.Errorf("a GIT range beside a SEMVER one: check = %v, want %v", describe(got), describe(want))
	}
}

func TestAnInstalledVersionTheCheckCannotUseAndALookupWithNoAnswerAreUnverified(t *testing.T) {
	results := found(map[string]*feeds.OSVRecord{"ruby": rubyRanges})
	cases := []struct {
		name      string
		installed *snapshot.Installed
		results   map[feeds.OSVKey]feeds.OSVResult
		shown     *string
		reason    string
	}{
		{"not listed", nil, results, nil, "version-unknown"},
		{"no version", &snapshot.Installed{Name: "ruby"}, results, nil, "version-unknown"},
		{"a HEAD build", installedAt("HEAD-1a2b3c4"), results, ptr("HEAD-1a2b3c4"), "version-unknown"},
		{"several versions", &snapshot.Installed{Name: "ruby", Version: ptr("4.0.10"), SeveralVersions: true}, results,
			ptr("4.0.10"), "several-versions"},
		{"over the limit", installedAt("4.0.10"), map[feeds.OSVKey]feeds.OSVResult{{CVE: testCVE, Candidate: "ruby"}: {
			Outcome: feeds.OSVOverLimit}}, ptr("4.0.10"), "over-limit"},
		{"unavailable", installedAt("4.0.10"), map[feeds.OSVKey]feeds.OSVResult{{CVE: testCVE, Candidate: "ruby"}: {
			Outcome: feeds.OSVUnavailable}}, ptr("4.0.10"), "osv-unavailable"},
	}
	for _, c := range cases {
		got := checkCVE("ruby", c.installed, testCVE, c.results, false, checkedAt)

		want := Check{Formula: "ruby", Installed: c.shown, CVE: testCVE, Verdict: "unverified", Reason: &c.reason}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: check = %v, want %v", c.name, describe(got), describe(want))
		}
	}
}

func TestAVerdictFromOldCachedRecordsStatesTheOldestRecordsAge(t *testing.T) {
	thirty, forty := ptr("2026-11-19T03:00:00Z"), ptr("2026-11-18T17:00:00Z")
	standing := func(r *feeds.OSVRecord, fetched *string) feeds.OSVResult {
		return feeds.OSVResult{Outcome: feeds.OSVFound, Record: r, StandIn: fetched}
	}
	java := record("java", events("introduced", "0", "fixed", "21.0.5"))
	jre := record("jre", events("introduced", "0", "fixed", "21.0.6"))
	openjdk := func(javaFetched, jreFetched *string) map[feeds.OSVKey]feeds.OSVResult {
		return map[feeds.OSVKey]feeds.OSVResult{
			{CVE: testCVE, Candidate: "openjdk"}: {Outcome: feeds.OSVNoRecord},
			{CVE: testCVE, Candidate: "java"}:    standing(java, javaFetched),
			{CVE: testCVE, Candidate: "jre"}:     standing(jre, jreFetched),
		}
	}
	age := func(hours float64) *float64 { return &hours }
	cases := []struct {
		name string
		got  Check
		want Check
	}{
		{"affected from a record cached 30 h before",
			checkCVE("ruby", installedAt("4.0.9"), testCVE, map[feeds.OSVKey]feeds.OSVResult{
				{CVE: testCVE, Candidate: "ruby"}: standing(rubyRanges, thirty)}, false, checkedAt),
			Check{Formula: "ruby", Installed: ptr("4.0.9"), CVE: testCVE, Verdict: "affected", FixedIn: ptr("4.0.10"),
				RecordAgeHours: age(30)}},
		{"fixed by java cached 30 h and jre cached 40 h before",
			checkCVE("openjdk", &snapshot.Installed{Name: "openjdk", Version: ptr("21.0.7")}, testCVE, openjdk(thirty, forty),
				false, checkedAt),
			Check{Formula: "openjdk", Installed: ptr("21.0.7"), CVE: testCVE, Verdict: "fixed", FixedIn: ptr("21.0.6"),
				RecordAgeHours: age(40)}},
		{"fixed by java cached 40 h and jre cached 30 h before",
			checkCVE("openjdk", &snapshot.Installed{Name: "openjdk", Version: ptr("21.0.7")}, testCVE, openjdk(forty, thirty),
				false, checkedAt),
			Check{Formula: "openjdk", Installed: ptr("21.0.7"), CVE: testCVE, Verdict: "fixed", FixedIn: ptr("21.0.6"),
				RecordAgeHours: age(40)}},
	}
	for _, c := range cases {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: check = %v, want %v", c.name, describe(c.got), describe(c.want))
		}
	}
}

func TestAnOpenBrewVulnsAdvisoryMakesTheCheckAffected(t *testing.T) {
	got := checkCVE("ruby", installedAt("4.0.10"), testCVE, found(map[string]*feeds.OSVRecord{"ruby": rubyRanges}), true,
		checkedAt)

	want := Check{Formula: "ruby", Installed: ptr("4.0.10"), CVE: testCVE, Verdict: "affected"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("check = %v, want %v", describe(got), describe(want))
	}
}

func TestEachReasonHasALabel(t *testing.T) {
	for _, key := range []string{"osv-unavailable", "no-bitnami-record", "version-unknown", "several-versions",
		"same-patch-line", "over-limit", "record-unusable"} {
		if ReasonLabel(key) == "" {
			t.Errorf("ReasonLabel(%s) is empty", key)
		}
	}
}

// describe writes a check with its pointers' text, for a failure message.
func describe(c Check) map[string]string {
	text := func(p *string) string {
		if p == nil {
			return "<nil>"
		}
		return *p
	}
	age := "<nil>"
	if c.RecordAgeHours != nil {
		age = strconv.FormatFloat(*c.RecordAgeHours, 'f', 1, 64)
	}
	return map[string]string{"formula": c.Formula, "installed": text(c.Installed), "cve": c.CVE, "verdict": c.Verdict,
		"fixed_in": text(c.FixedIn), "reason": text(c.Reason), "record_age_hours": age}
}
