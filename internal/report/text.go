// ABOUTME: How the report writes quoted text: fences no quoted text can close, table cells, and the part of a
// ABOUTME: fingerprint after its prefix.
package report

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

var backticks = regexp.MustCompile("`+")

// fence puts text in a code fence longer than any run of backticks inside it, so the text cannot close it.
func fence(text string) []string {
	longest := 0
	for _, run := range backticks.FindAllString(text, -1) {
		longest = max(longest, len(run))
	}
	ticks := strings.Repeat("`", max(3, longest+1))
	return []string{ticks + "text", text, ticks}
}

// Cell is text fit for a Markdown table cell: its pipes escaped and its newlines made spaces.
func Cell(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "|", "\\|"), "\n", " ")
}

// after is text without its first len(prefix) characters, as Python's text[len(prefix):] gives it: by characters, and
// empty when text is shorter.
func after(text, prefix string) string {
	characters := []rune(text)
	skip := utf8.RuneCountInString(prefix)
	if skip >= len(characters) {
		return ""
	}
	return string(characters[skip:])
}
