// ABOUTME: Checks the ASCII shell-quoting contract for the idle scan's removal arguments.
// ABOUTME: Safe characters stay bare, while shell expansion and embedded quotes are escaped.

package schedule

import "testing"

func TestShellQuoteMatchesShlex(t *testing.T) {
	for _, test := range []struct{ word, want string }{
		{"AZaz09", "AZaz09"},
		{"/Users/example-1/agent.plist", "/Users/example-1/agent.plist"},
		{"~/agent", "'~/agent'"},
		{"a'b", `'a'"'"'b'`},
		{"", "''"},
	} {
		if got := shellQuote(test.word); got != test.want {
			t.Errorf("shellQuote(%q) = %q, want %q", test.word, got, test.want)
		}
	}
	for _, safe := range "@%+=:,./-_" {
		word := string(safe)
		if got := shellQuote(word); got != word {
			t.Errorf("shellQuote(%q) = %q, want %q", word, got, word)
		}
	}
}
