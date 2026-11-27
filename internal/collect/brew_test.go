// ABOUTME: Tests that brew vulns' JSON with a field of another shape than brew prints leaves all of brew.vulns unknown,
// ABOUTME: where collect.py iterated the field or wrote its str(): an intended difference real brew output never reaches.
package collect

import (
	"fmt"
	"testing"
)

func TestBrewVulnsFieldsOfAnotherShapeAreRefused(t *testing.T) {
	advisory := func(fields string) string {
		return `[{"formula": "examplelib", "version": "1.0.0", "vulnerabilities": [{"id": "CVE-2099-0701", "severity": "HIGH", ` +
			fields + `}]}]`
	}
	cases := []struct {
		findings, unscanned, want string
	}{
		{`{}`, `{}`, "findings of the top level is object, not an array"},
		{`[{"formula": "examplelib", "version": "1.0.0", "vulnerabilities": {}}]`, `{}`,
			"vulnerabilities of findings[0] is object, not an array"},
		{advisory(`"aliases": "CVE-2099-0702"`), `{}`, "aliases of CVE-2099-0701 is string, not an array"},
		{advisory(`"fixed_versions": {"version": "1.0.1"}`), `{}`, "fixed_versions of CVE-2099-0701 is object, not an array"},
		{advisory(`"summary": ["Synthetic advisory."]`), `{}`,
			"the summary of CVE-2099-0701 is an array, not text, a number, a boolean or null"},
		{`[]`, `{"tap-formula": {"why": "untrusted_tap"}}`,
			"the reason unscanned_formulae gives for tap-formula is an object, not text, a number, a boolean or null"},
	}
	for _, c := range cases {
		doc, err := jsonObject(fmt.Sprintf(`{"findings": %s, "skipped_formulae": [], "checked": 3, "complete": true, `+
			`"outdated_without_sbom": [], "unscanned_formulae": %s}`, c.findings, c.unscanned))
		if err != nil {
			t.Fatal(err)
		}
		vulns, err := parseVulns(doc, &errorList{})
		if vulns != nil || err == nil || err.Error() != c.want {
			t.Errorf("parseVulns(findings %s, unscanned %s) = %+v, %v; want nil, %q", c.findings, c.unscanned, vulns, err, c.want)
		}
	}
}
