// ABOUTME: Tests that the collectors split, strip, trim and match text as the Python collectors did beyond ASCII:
// ABOUTME: by characters, at Python's line breaks and whitespace, and with Unicode word characters.
package collect

import (
	"reflect"
	"strings"
	"testing"
)

func TestAnErrorQuotesTheLast300CharactersNotBytes(t *testing.T) {
	if got, want := tail(strings.Repeat("é", 301), 300), "..."+strings.Repeat("é", 300); got != want {
		t.Errorf("tail of 301 é = %d bytes, want %d", len(got), len(want))
	}
	if got := tail(strings.Repeat("é", 300), 300); got != strings.Repeat("é", 300) {
		t.Errorf("tail of 300 é = %q, want them unchanged", got)
	}
	if got := tail("\x1f\u00a0 lsof 4.91\n\u3000", 300); got != "lsof 4.91" {
		t.Errorf("tail = %q, want %q", got, "lsof 4.91")
	}
}

func TestLinesSplitWherePythonsSplitlinesSplits(t *testing.T) {
	got := splitLines("a\r\nb\u0085c\u2028d\x1ce\x1ff\rg\vh\n")
	want := []string{"a", "b", "c", "d", "e\x1ff", "g", "h"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("splitLines = %q, want %q", got, want)
	}
	if got := splitLines(""); len(got) != 0 {
		t.Errorf("splitLines(\"\") = %q, want no lines", got)
	}
}

func TestPatternsMatchWordsAndSpacesBeyondASCIIAsPythonDid(t *testing.T) {
	match := swVersField.FindStringSubmatch("Prodüct:\u00a0Mac\u00a0OS\u00a0\n")
	if want := []string{"Prodüct:\u00a0Mac\u00a0OS\u00a0\n", "Prodüct", "Mac\u00a0OS"}; !reflect.DeepEqual(match, want) {
		t.Errorf("sw_vers field = %q, want %q", match, want)
	}
	on := posturePatterns["filevault"][0].pattern
	for text, want := range map[string]bool{
		"FileVault is On.":     true,
		"FileVault is On":      true,
		"FileVault is Onñ.":    false,
		"FileVault is On_off.": false,
		"x\nFileVault is On\n": true,
	} {
		if got := on.MatchString(text); got != want {
			t.Errorf("FileVault on matches %q = %v, want %v", text, got, want)
		}
	}
}
