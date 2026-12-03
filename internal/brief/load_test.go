// ABOUTME: Tests the brief's refusal of a findings.json it cannot read: each field it reads absent or null, a field of
// ABOUTME: another type, a severity it cannot rank, and briefings and findings that name what the file does not hold.
package brief

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// readable is a findings.json the brief reads: one open Homebrew advisory that a Zero Wire briefing names, and a new KEV
// entry that may match.
const readable = `{"schema": 3, "generated_at": "2026-11-20T09:00:00Z", "snapshot_taken_at": "2026-11-20T09:00:00Z",
	"report_path": "/data/report.md", "kev": {"status": "fresh"}, "epss": {"status": "fresh"},
	"zero_wire": {"status": "fresh", "briefings": [{"slug": "examplelib-flaw", "title": "Examplelib flaw",
		"last_reviewed": "2026-11-19", "cves": ["CVE-2099-0711"], "findings": ["brew-vuln:examplelib:CVE-2099-0711"],
		"matched_on": []}]},
	"counts": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0, "new": 1, "suppressed": 0, "resolved": 0},
	"findings": [{"fingerprint": "brew-vuln:examplelib:CVE-2099-0711", "kind": "brew-vuln", "source": "brew.vulns",
		"severity": "high", "title": "examplelib 1.0.0: CVE-2099-0711", "evidence": "", "fix": "brew upgrade examplelib",
		"cves": ["CVE-2099-0711"], "kev": false, "epss": null, "advisory": null, "carried_from": null,
		"formula": {"name": "examplelib", "version": "1.0.0", "fixed_versions": [], "upgrade_to": null, "upgrade": null},
		"zero_wire": ["examplelib-flaw"], "suppressed": null, "status": "new"}],
	"resolved": [], "new_kev": [{"cveID": "CVE-2099-0501", "dateAdded": "2026-11-19", "vendorProject": "Examplesoft",
		"product": "examplelib", "vulnerabilityName": "Synthetic", "possible_match": true, "matched_on": ["formula:examplelib"]}],
	"kev_watermark": null}`

// edited is readable with change made to its parsed fields.
func edited(t *testing.T, change func(doc map[string]any)) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(readable), &doc); err != nil {
		t.Fatal(err)
	}
	change(doc)
	text, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func finding(doc map[string]any) map[string]any {
	return doc["findings"].([]any)[0].(map[string]any)
}

func TestAFindingsFileTheBriefCannotReadIsRefused(t *testing.T) {
	cases := []struct {
		name   string
		change func(doc map[string]any)
		want   string
	}{
		{"a null title", func(doc map[string]any) { finding(doc)["title"] = nil }, "has no findings[0].title"},
		{"a null fix", func(doc map[string]any) { finding(doc)["fix"] = nil }, "has no findings[0].fix"},
		{"a null KEV status", func(doc map[string]any) { doc["kev"].(map[string]any)["status"] = nil }, "has no kev.status"},
		{"no EPSS status", func(doc map[string]any) { delete(doc["epss"].(map[string]any), "status") }, "has no epss.status"},
		{"a null Zero Wire status", func(doc map[string]any) { doc["zero_wire"].(map[string]any)["status"] = nil },
			"has no zero_wire.status"},
		{"no epss", func(doc map[string]any) { delete(finding(doc), "epss") }, "has no findings[0].epss"},
		{"no counts.suppressed", func(doc map[string]any) { delete(doc["counts"].(map[string]any), "suppressed") },
			"has no counts.suppressed"},
		{"a null report path", func(doc map[string]any) { doc["report_path"] = nil }, "has no report_path"},
		{"a match with a null id", func(doc map[string]any) { doc["new_kev"].([]any)[0].(map[string]any)["cveID"] = nil },
			"has no new_kev[0].cveID"},
		{"a match with no vendor", func(doc map[string]any) { delete(doc["new_kev"].([]any)[0].(map[string]any), "vendorProject") },
			"has no new_kev[0].vendorProject"},
		{"a match with a null product", func(doc map[string]any) { doc["new_kev"].([]any)[0].(map[string]any)["product"] = nil },
			"has no new_kev[0].product"},
		{"a match with no matched_on", func(doc map[string]any) { delete(doc["new_kev"].([]any)[0].(map[string]any), "matched_on") },
			"has no new_kev[0].matched_on"},
		{"a briefing with no title", func(doc map[string]any) {
			delete(doc["zero_wire"].(map[string]any)["briefings"].([]any)[0].(map[string]any), "title")
		}, "has no zero_wire.briefings[0].title"},
		{"a count in text", func(doc map[string]any) { doc["counts"].(map[string]any)["high"] = "1" },
			"holds a field the brief cannot read: json: cannot unmarshal string into Go struct field Doc.counts.high of type int"},
		{"an unknown severity", func(doc map[string]any) { finding(doc)["severity"] = "severe" },
			`holds the finding brew-vuln:examplelib:CVE-2099-0711 of unknown severity "severe"`},
		{"an advisory with no formula", func(doc map[string]any) { finding(doc)["formula"] = nil },
			"holds the Homebrew advisory finding brew-vuln:examplelib:CVE-2099-0711 with no formula"},
		{"a finding naming a briefing not there", func(doc map[string]any) { finding(doc)["zero_wire"] = []any{"other-flaw"} },
			"holds the finding brew-vuln:examplelib:CVE-2099-0711, which names the Zero Wire briefing other-flaw that the " +
				"file does not hold"},
		{"a briefing naming a finding not there", func(doc map[string]any) { finding(doc)["fingerprint"] = "posture:sip:off" },
			"holds the Zero Wire briefing examplelib-flaw, which names the finding brew-vuln:examplelib:CVE-2099-0711 that " +
				"the file does not hold"},
		{"a check with a verdict no scan writes", func(doc map[string]any) {
			briefingOf(doc)["checks"] = []any{map[string]any{"formula": "examplelib", "cve": "CVE-2099-0711", "verdict": "safe",
				"record_age_hours": nil}}
		}, `holds a check of the Zero Wire briefing examplelib-flaw with the verdict "safe", which no scan writes`},
		{"an unverified check with an unknown reason", func(doc map[string]any) {
			briefingOf(doc)["checks"] = []any{map[string]any{"formula": "examplelib", "cve": "CVE-2099-0711",
				"verdict": "unverified", "reason": "busy", "record_age_hours": nil}}
		}, "holds an unverified check of the Zero Wire briefing examplelib-flaw with no reason a scan writes"},
		{"a fixed check with a reason", func(doc map[string]any) {
			briefingOf(doc)["checks"] = []any{map[string]any{"formula": "examplelib", "cve": "CVE-2099-0711",
				"verdict": "fixed", "reason": "busy", "record_age_hours": nil}}
		}, "holds a fixed check of the Zero Wire briefing examplelib-flaw with a reason, which only an unverified check has"},
		{"a check with no verdict", func(doc map[string]any) {
			briefingOf(doc)["checks"] = []any{map[string]any{"formula": "examplelib", "cve": "CVE-2099-0711"}}
		}, "has no zero_wire.briefings[0].checks[0].verdict"},
		{"a check with no record age", func(doc map[string]any) {
			briefingOf(doc)["checks"] = []any{map[string]any{"formula": "examplelib", "cve": "CVE-2099-0711", "verdict": "fixed"}}
		}, "has no zero_wire.briefings[0].checks[0].record_age_hours"},
		{"a scan time that is no time", func(doc map[string]any) { doc["generated_at"] = "yesterday" },
			`has a generated_at that is no time: "yesterday" is not of the form %Y-%m-%dT%H:%M:%SZ`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "findings.json")
			if err := os.WriteFile(path, []byte(edited(t, c.change)), 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := Load(path)

			if want := "bloodhounds: " + path + " " + c.want; err == nil || err.Error() != want {
				t.Errorf("Load = %v, want %s", err, want)
			}
		})
	}
}

// briefingOf is the first Zero Wire briefing of a parsed findings.json.
func briefingOf(doc map[string]any) map[string]any {
	return doc["zero_wire"].(map[string]any)["briefings"].([]any)[0].(map[string]any)
}

func TestTheFindingsFileTheCasesEditIsRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings.json")
	if err := os.WriteFile(path, []byte(readable), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Errorf("Load = %v, want no error", err)
	}
}
