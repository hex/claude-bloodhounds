// ABOUTME: Tests which EPSS scores are read as Python's float() reads them, as numbers from 0 to 1, and which dates a KEV
// ABOUTME: entry may carry. Expected values are Python's results, written out.
package feeds

import (
	"encoding/json"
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

func TestAKEVDateIsARealDateInASCIIDigits(t *testing.T) {
	for text, want := range map[string]bool{
		"2026-11-01": true, "2024-02-29": true, "0001-01-01": true, "2026-02-29": false, "9999-99-99": false,
		"0000-01-01": false, "2026-11-01\n": false, "2026-1-01": false, "2026-11-00": false,
	} {
		if got := isDate(text); got != want {
			t.Errorf("isDate(%q) = %v, want %v", text, got, want)
		}
	}
}
