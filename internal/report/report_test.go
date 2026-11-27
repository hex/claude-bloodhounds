// ABOUTME: Tests the summary line the scan skill reads and the numbers the report writes as Python wrote them.
// ABOUTME: Float text follows Python's repr; the expected strings are written out, not computed.
package report

import (
	"testing"

	"claude-bloodhounds/internal/analyze"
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

func TestFloatsAreWrittenAsPythonsRepr(t *testing.T) {
	cases := []struct {
		in   float64
		want string
	}{
		{20, "20.0"}, {0, "0.0"}, {0.1, "0.1"}, {123.4, "123.4"}, {1e-05, "1e-05"}, {0.0001, "0.0001"},
		{1e16, "1e+16"}, {1.5e16, "1.5e+16"}, {9999999999999998, "9999999999999998.0"},
	}
	for _, c := range cases {
		if got := pythonFloat(c.in); got != c.want {
			t.Errorf("pythonFloat(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestAPathUnderHomeIsWrittenWithATilde(t *testing.T) {
	cases := []struct{ path, home, want string }{
		{"/Users/alice/data/report.md", "/Users/alice", "~/data/report.md"},
		{"/Users/alice/data/report.md", "/Users/alice/", "~/data/report.md"},
		{"/Users/alicia/data/report.md", "/Users/alice", "/Users/alicia/data/report.md"},
		{"/data/report.md", "/", "/data/report.md"},
	}
	for _, c := range cases {
		if got := homeRelative(c.path, c.home); got != c.want {
			t.Errorf("homeRelative(%q, %q) = %q, want %q", c.path, c.home, got, c.want)
		}
	}
}
