// ABOUTME: Tests Python's str() of JSON values, its float repr and its whitespace, as the scan writes and strips them.
// ABOUTME: Expected values are Python's results, written out.
package pyvalue

import (
	"encoding/json"
	"testing"
)

func TestJSONValuesReadAsPythonsStrReadsThem(t *testing.T) {
	cases := []struct {
		value any
		want  string
	}{
		{nil, "None"}, {true, "True"}, {false, "False"}, {"untrusted_tap", "untrusted_tap"}, {json.Number("5"), "5"},
		{json.Number("-0"), "0"}, {json.Number("123456789012345678901234567890"), "123456789012345678901234567890"},
		{json.Number("1E2"), "100.0"}, {json.Number("0.1"), "0.1"}, {json.Number("1e-05"), "1e-05"},
		{json.Number("1e400"), "inf"}, {json.Number("-1e400"), "-inf"},
	}
	for _, c := range cases {
		if got, err := Str(c.value); err != nil || got != c.want {
			t.Errorf("str(%#v) = %q, %v; want %q", c.value, got, err, c.want)
		}
	}
	refusals := []struct {
		value any
		want  string
	}{
		{[]any{"a"}, "is an array, not text, a number, a boolean or null"},
		{map[string]any{"a": "b"}, "is an object, not text, a number, a boolean or null"},
	}
	for _, c := range refusals {
		if got, err := Str(c.value); err == nil || err.Error() != c.want {
			t.Errorf("str(%#v) = %q, %v; want the error %q", c.value, got, err, c.want)
		}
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
		if got := Float(c.in); got != c.want {
			t.Errorf("Float(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestStripRemovesWhatPythonsStripRemoves(t *testing.T) {
	if got, want := Strip("\x1f\u00a0\u2000 lsof 4.91\n\u3000"), "lsof 4.91"; got != want {
		t.Errorf("Strip = %q, want %q", got, want)
	}
	if got, want := Strip("\u200b lsof \u200b"), "\u200b lsof \u200b"; got != want {
		t.Errorf("Strip = %q, want %q: U+200B is not whitespace to Python", got, want)
	}
}
