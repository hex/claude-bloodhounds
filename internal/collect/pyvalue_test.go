// ABOUTME: Tests Python's bool(), str() and int() of JSON values, which collect.py applies to brew vulns' complete,
// ABOUTME: checked, advisory summaries and unscanned reasons. Expected values are Python's results, written out.
package collect

import (
	"encoding/json"
	"testing"
)

func TestJSONValuesReadAsPythonsBoolStrAndIntReadThem(t *testing.T) {
	truth := []struct {
		value any
		want  bool
	}{
		{nil, false}, {false, false}, {true, true}, {"", false}, {"0", true}, {json.Number("0"), false},
		{json.Number("-0"), false}, {json.Number("0.0"), false}, {json.Number("1e-400"), false}, {json.Number("0.5"), true},
		{json.Number("1e400"), true}, {json.Number("-3"), true}, {[]any{}, false}, {[]any{nil}, true},
		{map[string]any{}, false}, {map[string]any{"a": nil}, true},
	}
	for _, c := range truth {
		if got := pythonTruth(c.value); got != c.want {
			t.Errorf("bool(%s) = %v, want %v", jsonText(c.value), got, c.want)
		}
	}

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
