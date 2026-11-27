// ABOUTME: Tests which EPSS scores are read as Python's float() reads them, as numbers from 0 to 1, and each refusal of an
// ABOUTME: EPSS answer or cache. Expected values are Python's results, written out, except where a test says Go differs.
package feeds

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

func TestAnEPSSScoreIsANumberFrom0To1AsPythonsFloatReadsIt(t *testing.T) {
	accepted := []struct {
		value any
		want  float64
	}{
		{json.Number("0"), 0}, {json.Number("1"), 1}, {json.Number("0.25"), 0.25}, {json.Number("1e-400"), 0},
		{"0.000430000", 0.00043}, {" 0.25\n", 0.25}, {"\u00a00.5\u3000", 0.5}, {"2_5e-2", 0.25}, {".5", 0.5}, {"1.", 1},
		{"+0.5", 0.5}, {"1E-400", 0},
	}
	for _, c := range accepted {
		if got, err := epssScore(c.value); err != nil || got != c.want {
			t.Errorf("epssScore(%#v) = %v, %v; want %v", c.value, got, err, c.want)
		}
	}
	// A JSON integer zero is Python's int 0, whose float has no sign.
	if got, err := epssScore(json.Number("-0")); err != nil || got != 0 || math.Signbit(got) {
		t.Errorf("epssScore(-0) = %v, %v; want 0 with no sign", got, err)
	}
	refusedValues := []any{true, false, nil, []any{}, map[string]any{}, json.Number("1.5"), json.Number("-0.1"),
		json.Number("1" + strings.Repeat("0", 400)), json.Number("1e400"), "NaN", "nan", "inf", "-Infinity", "1.5", "",
		"0x0.8p0", "1__0", "_1", "1_", "0._5", "0.5 0"}
	for _, value := range refusedValues {
		if got, err := epssScore(value); err == nil || err.Error() != "an EPSS row has an epss that is not a number from 0 to 1" {
			t.Errorf("epssScore(%#v) = %v, %v; want the error", value, got, err)
		}
	}
}

// Python's float() strips only the C locale's whitespace around ASCII text, so it refused U+001C to U+001F there, and it
// read any script's decimal digits (from memory of CPython). Go strips what str.strip() strips and reads ASCII digits
// only; FIRST sends neither.
func TestAnEPSSScoreGoReadsOtherwiseThanPythonsFloat(t *testing.T) {
	for _, value := range []string{"\x1c0.5", "0.5\x1f"} {
		if got, err := epssScore(value); err != nil || got != 0.5 {
			t.Errorf("epssScore(%q) = %v, %v; want 0.5", value, got, err)
		}
	}
	for _, value := range []string{"\u0660.\u0665", "\uff10.\uff15"} {
		if got, err := epssScore(value); err == nil || err.Error() != "an EPSS row has an epss that is not a number from 0 to 1" {
			t.Errorf("epssScore(%q) = %v, %v; want the error", value, got, err)
		}
	}
}

func TestEachMalformedEPSSAnswerIsRefusedWithItsReason(t *testing.T) {
	cases := []struct {
		doc  any
		want string
	}{
		{[]any{}, "the EPSS answer has no data list"},
		{map[string]any{"data": "none"}, "the EPSS answer has no data list"},
		{map[string]any{"data": []any{"a row"}}, "an EPSS row lacks a cve or an epss"},
		{map[string]any{"data": []any{map[string]any{"epss": "0.5"}}}, "an EPSS row lacks a cve or an epss"},
		{map[string]any{"data": []any{map[string]any{"cve": "CVE-2099-0001"}}}, "an EPSS row lacks a cve or an epss"},
		{map[string]any{"data": []any{map[string]any{"cve": "CVE-2099-001", "epss": "0.5"}}}, "an EPSS row has an invalid cve"},
		{map[string]any{"data": []any{map[string]any{"cve": "CVE-2099-0001\n", "epss": "0.5"}}}, "an EPSS row has an invalid cve"},
		{map[string]any{"data": []any{map[string]any{"cve": nil, "epss": "0.5"}}}, "an EPSS row has an invalid cve"},
		{map[string]any{"data": []any{map[string]any{"cve": "CVE-2099-0001", "epss": nil}}},
			"an EPSS row has an epss that is not a number from 0 to 1"},
	}
	for _, c := range cases {
		_, err := parseEPSS(c.doc)

		var refusal *feedError
		if !errors.As(err, &refusal) || err.Error() != c.want {
			t.Errorf("parseEPSS(%v) = %v, want a *feedError %q", c.doc, err, c.want)
		}
	}
}

// Python checked epss.json's rows in the file's order and reported the first bad one; Go checks them in the order of
// their CVE ids, so with two bad rows it can name the other. The program writes no bad row.
func TestAnEPSSCacheIsCheckedInTheOrderOfItsCVEIds(t *testing.T) {
	_, err := epssCache(map[string]any{"scores": map[string]any{"zzz": json.Number("0.1"), "CVE-2024-0001": "x"}})

	if want := "an EPSS row has an epss that is not a number from 0 to 1"; err == nil || err.Error() != want {
		t.Errorf("epssCache = %v, want %q", err, want)
	}
}
