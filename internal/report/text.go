// ABOUTME: How the report writes quoted text: fences and code spans no quoted text can close, table cells, and the part
// ABOUTME: of a fingerprint after its prefix.
package report

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

var backticks = regexp.MustCompile("`+")

// longestBackticks is the length of the longest run of backticks in text, 0 when it has none.
func longestBackticks(text string) int {
	longest := 0
	for _, run := range backticks.FindAllString(text, -1) {
		longest = max(longest, len(run))
	}
	return longest
}

// fence puts text in a code fence longer than any run of backticks inside it, so the text cannot close it.
func fence(text string) []string {
	ticks := strings.Repeat("`", max(3, longestBackticks(text)+1))
	return []string{ticks + "text", text, ticks}
}

// codeSpan puts text in a code span whose backticks outnumber any run of backticks inside it, so the text cannot close
// it. Text holding a backtick gets a space inside each end, which Markdown drops, so a backtick at an end stays text.
func codeSpan(text string) string {
	longest := longestBackticks(text)
	if longest == 0 {
		return "`" + text + "`"
	}
	ticks := strings.Repeat("`", longest+1)
	return ticks + " " + text + " " + ticks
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
