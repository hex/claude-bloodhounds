// ABOUTME: Python's text rules the collectors' parsing follows: str.strip, str.splitlines and the Unicode \w, \s, \b.
// ABOUTME: Go's own rules differ beyond ASCII, and command output can hold any character.
package collect

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// isPythonSpace reports whether Python's str.isspace() holds for r: Unicode's White_Space characters and the four ASCII
// separators U+001C to U+001F, which Go's unicode.IsSpace leaves out.
func isPythonSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, ' ', 0x85, 0xa0, 0x1680,
		0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

func strip(text string) string {
	return strings.TrimFunc(text, isPythonSpace)
}

// splitLines splits text as Python's str.splitlines() does: at \n, \r, \r\n, \v, \f, U+001C to U+001E, U+0085, U+2028
// and U+2029, with no empty line after a final break.
func splitLines(text string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		switch r {
		case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			lines = append(lines, text[start:i])
			if r == '\r' && strings.HasPrefix(text[i+size:], "\n") {
				size++
			}
			start = i + size
		}
		i += size
	}
	if start < len(text) {
		lines = append(lines, text[start:])
	}
	return lines
}

// tail is the stripped text, or "..." and its last limit characters when it is longer.
func tail(text string, limit int) string {
	text = strip(text)
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	return "..." + string(runes[len(runes)-limit:])
}

// errOrOut is a command's stderr, or its stdout when stderr is empty, as Python's "err or out" picks.
func errOrOut(stderr, stdout string) string {
	if stderr != "" {
		return stderr
	}
	return stdout
}

// pythonPattern compiles a Python regular expression written with \w, \s, \S and a final \b after a word character,
// replacing each with its Unicode meaning in Python. A \b here only ever follows a word character, so it matches where a
// non-word character or the end of the text follows.
func pythonPattern(pattern string) *regexp.Regexp {
	const word = `\p{L}\p{N}_`
	const space = `\t\n\v\f\r\x{1c}-\x{1f} \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`
	replacer := strings.NewReplacer(
		`\w`, "["+word+"]",
		`\s`, "["+space+"]",
		`\S`, "[^"+space+"]",
		`\b`, "(?:[^"+word+"]|\\z)",
	)
	return regexp.MustCompile(replacer.Replace(pattern))
}
