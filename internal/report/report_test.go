// ABOUTME: Tests the summary line the scan skill reads, with a stale catalog's age as Python writes a float.
// ABOUTME: The expected strings are written out, not computed.
package report

import (
	"reflect"
	"slices"
	"testing"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/snapshot"
)

func TestTheSummaryLineGivesAStaleCatalogsAgeAsPythonWritesAFloat(t *testing.T) {
	age := 20.0
	doc := analyze.Doc{
		ReportPath: "/var/data/report.md",
		KEV:        analyze.KEVState{Status: "stale", AgeHours: &age},
		Counts:     analyze.Counts{Critical: 1, High: 2, Medium: 3, Low: 4, Info: 5, New: 6, Suppressed: 7, Resolved: 8},
		NewKEV:     []analyze.NewKEVEntry{{CVEID: "CVE-2099-0001"}, {CVEID: "CVE-2099-0002"}},
	}

	got := SummaryLine(doc, "/var/data/elsewhere")

	want := "bloodhounds: open findings 1 critical, 2 high, 3 medium, 4 low, 5 info; 6 new, 8 resolved, 7 suppressed. " +
		"KEV stale (20.0 h old), 2 new KEV entries. Report: /var/data/report.md"
	if got != want {
		t.Errorf("SummaryLine =\n%s\nwant\n%s", got, want)
	}
}

func TestCoverageSaysHowOSVStoodOnlyWhenTheScanCheckedZeroWireMatches(t *testing.T) {
	unchecked := analyze.Doc{KEV: analyze.KEVState{Status: "unavailable"}, EPSS: analyze.EPSSState{Status: "fresh"},
		ZeroWire: analyze.ZeroWireState{Status: "unavailable"}}
	checked := unchecked
	checked.OSV = analyze.OSVState{Status: "not-needed"}

	before, after := coverage(unchecked, snapshot.Snapshot{}), coverage(checked, snapshot.Snapshot{})

	head := []string{"## Coverage", "",
		"- KEV catalog: unavailable. The fetch failed and there is no cache. KEV status is unknown: no finding below can " +
			"be marked as exploited in the wild.",
		"- EPSS: fresh.",
		"- Zero Wire: unavailable. The fetch failed and there is no cache."}
	osv := "- OSV: not needed; no Zero Wire briefing names a formula installed here at one plain version."
	if want := slices.Concat(head, []string{osv}, before[len(head):]); !reflect.DeepEqual(after, want) {
		t.Errorf("coverage = %q, want %q", after, want)
	}
	if !reflect.DeepEqual(before[:len(head)], head) || slices.Contains(before, osv) {
		t.Errorf("coverage of a findings.json written before checks = %q, want no OSV line", before)
	}
}
