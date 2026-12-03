// ABOUTME: Tests that findings.json holds the keys analyze.py wrote, at every level, so a reader of the Python's file
// ABOUTME: reads the Go's. The expected keys are those of analyze.py's analyze(), finding() and mark_status().

//go:build darwin

package scan

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"claude-bloodhounds/internal/fakemac"
)

// keyPaths adds to paths each key under value, as its path from the top with [] for a list's items.
func keyPaths(prefix string, value any, paths map[string]bool) {
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			paths[prefix+"."+key] = true
			keyPaths(prefix+"."+key, item, paths)
		}
	case []any:
		for _, item := range v {
			keyPaths(prefix+"[]", item, paths)
		}
	}
}

func TestFindingsJSONHoldsTheKeysThePythonWrote(t *testing.T) {
	t.Parallel()
	c := newZeroWireStudyCase(t)
	c.fixtures.KEV(kevEntry("CVE-2099-0711", "Examplesoft", "Examplelib", "2026-11-19"))
	c.fixtures.EPSS(map[string]float64{"CVE-2099-0711": 0.5})
	paths := map[string]bool{}
	c.scan(now)
	keyPaths("", c.findingsJSON(), paths)

	// The second scan suppresses one advisory and no longer finds the other, so it has a suppression and a resolved one.
	suppressions := `{"brew-vuln:examplelib:CVE-2099-0711": {"reason": "Synthetic reason.", "until": "2026-12-31T00:00:00Z"}}`
	if err := os.WriteFile(filepath.Join(c.data, "suppressions.json"), []byte(suppressions), 0o600); err != nil {
		t.Fatal(err)
	}
	c.mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
		fakemac.Formula("examplelib", "1.0.0", fakemac.Vuln("CVE-2099-0711", "HIGH", "1.0.1")),
	}})
	c.scan(now.Add(time.Hour))
	second := c.findingsJSON()
	keyPaths("", second, paths)
	if len(second["resolved"].([]any)) == 0 || c.findingIn(second, "brew-vuln:examplelib:CVE-2099-0711")["suppressed"] == nil {
		t.Fatalf("the second scan has no resolved finding or no suppressed one: %v", second)
	}

	var got []string
	for path := range paths {
		got = append(got, path)
	}
	slices.Sort(got)
	want := []string{
		".counts", ".counts.critical", ".counts.high", ".counts.info", ".counts.low", ".counts.medium", ".counts.new",
		".counts.resolved", ".counts.suppressed",
		".epss", ".epss.error", ".epss.fetched_at", ".epss.status",
		".findings", ".findings[].advisory", ".findings[].carried_from", ".findings[].cves", ".findings[].epss",
		".findings[].evidence", ".findings[].fingerprint", ".findings[].fix", ".findings[].formula",
		".findings[].formula.fixed_versions", ".findings[].formula.name", ".findings[].formula.upgrade",
		".findings[].formula.upgrade_to", ".findings[].formula.version", ".findings[].kev", ".findings[].kind",
		".findings[].severity", ".findings[].source", ".findings[].status", ".findings[].suppressed",
		".findings[].suppressed.reason", ".findings[].suppressed.until", ".findings[].title", ".findings[].zero_wire",
		".generated_at",
		".kev", ".kev.age_hours", ".kev.entries", ".kev.error", ".kev.fetched_at", ".kev.left_out", ".kev.status",
		".kev_watermark", ".kev_watermark.date", ".kev_watermark.ids",
		".new_kev", ".new_kev[].cveID", ".new_kev[].dateAdded", ".new_kev[].matched_on", ".new_kev[].possible_match",
		".new_kev[].product", ".new_kev[].vendorProject", ".new_kev[].vulnerabilityName",
		".osv", ".osv.age_hours", ".osv.error", ".osv.fetched_at", ".osv.status",
		".report_path",
		".resolved", ".resolved[].fingerprint", ".resolved[].formula", ".resolved[].severity", ".resolved[].title",
		".schema", ".snapshot_taken_at",
		".zero_wire", ".zero_wire.age_hours", ".zero_wire.briefings", ".zero_wire.briefings[].checks",
		".zero_wire.briefings[].checks[].cve", ".zero_wire.briefings[].checks[].fixed_in",
		".zero_wire.briefings[].checks[].formula", ".zero_wire.briefings[].checks[].installed",
		".zero_wire.briefings[].checks[].reason", ".zero_wire.briefings[].checks[].record_age_hours",
		".zero_wire.briefings[].checks[].verdict", ".zero_wire.briefings[].cves",
		".zero_wire.briefings[].findings", ".zero_wire.briefings[].last_reviewed", ".zero_wire.briefings[].matched_on",
		".zero_wire.briefings[].slug", ".zero_wire.briefings[].title", ".zero_wire.entries", ".zero_wire.error",
		".zero_wire.fetched_at", ".zero_wire.status",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findings.json keys =\n%q\nwant\n%q", got, want)
	}
}
