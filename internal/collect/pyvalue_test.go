// ABOUTME: Tests Python's str() and int() of JSON values, which collect.py applies to brew vulns' checked, advisory
// ABOUTME: summaries and unscanned reasons. Expected values are Python's results, written out, bar integers past 4300 digits.
package collect

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONValuesReadAsPythonsStrAndIntReadThem(t *testing.T) {
	str := []struct {
		value any
		want  string
	}{
		{nil, "None"}, {true, "True"}, {false, "False"}, {"untrusted_tap", "untrusted_tap"}, {json.Number("5"), "5"},
		{json.Number("-0"), "0"}, {json.Number("123456789012345678901234567890"), "123456789012345678901234567890"},
		{json.Number("1E2"), "100.0"}, {json.Number("0.1"), "0.1"}, {json.Number("1e-05"), "1e-05"},
		{json.Number("1e400"), "inf"}, {json.Number("-1e400"), "-inf"},
	}
	for _, c := range str {
		if got, err := pythonStr(c.value); err != nil || got != c.want {
			t.Errorf("str(%s) = %q, %v; want %q", jsonText(c.value), got, err, c.want)
		}
	}
	for _, value := range []any{[]any{"a"}, map[string]any{"a": "b"}} {
		if got, err := pythonStr(value); err == nil {
			t.Errorf("str(%s) = %q, want an error", jsonText(value), got)
		}
	}

	integer := []struct {
		value any
		want  string
	}{
		{true, "1"}, {false, "0"}, {json.Number("3"), "3"}, {json.Number("-0"), "0"},
		{json.Number("18446744073709551617"), "18446744073709551617"}, {json.Number("2.9"), "2"}, {json.Number("-2.9"), "-2"},
		{json.Number("1e30"), "1000000000000000019884624838656"}, {json.Number("-0.5"), "0"}, {" 1_000\n", "1000"},
		{"+7", "7"}, {"-007", "-7"}, {"\u0663", "3"}, {"\U0001d7d7", "9"},
	}
	for _, c := range integer {
		if got, err := pythonInt(c.value); err != nil || got != c.want {
			t.Errorf("int(%s) = %q, %v; want %q", jsonText(c.value), got, err, c.want)
		}
	}
	for _, value := range []any{nil, []any{}, map[string]any{}, "", "1.5", "1__0", "_1", "1_", "- 1", "0x10", json.Number("1e400")} {
		if got, err := pythonInt(value); err == nil {
			t.Errorf("int(%s) = %q, want an error", jsonText(value), got)
		}
	}
}

// Python 3.11 and later refuse int() of text past 4300 digits, and their json module refuses such an integer literal; Go
// reads both, an intended difference brew vulns' checked count never reaches.
func TestAnIntegerPast4300DigitsIsRead(t *testing.T) {
	digits := strings.Repeat("7", 4301)
	for _, value := range []any{digits, json.Number(digits)} {
		if got, err := pythonInt(value); err != nil || got != digits {
			t.Errorf("int() of a %s of 4301 digits = %d digits, %v; want the same 4301 digits", jsonKind(value), len(got), err)
		}
	}
}
