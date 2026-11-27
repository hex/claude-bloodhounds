// ABOUTME: Decodes a command's output as UTF-8 the way Python's bytes.decode("utf-8", "replace") does.
// ABOUTME: Each maximal invalid subsequence becomes one U+FFFD, where Go's own decoding replaces byte by byte.
package run

import (
	"strings"
	"unicode/utf8"
)

// decode returns text as UTF-8, replacing each maximal subpart of an ill-formed sequence (Unicode 15, section 3.9,
// "U+FFFD Substitution of Maximal Subparts") with one U+FFFD.
func decode(text []byte) string {
	if utf8.Valid(text) {
		return string(text)
	}
	var out strings.Builder
	for len(text) > 0 {
		r, size := utf8.DecodeRune(text)
		if r != utf8.RuneError || size > 1 {
			out.Write(text[:size])
			text = text[size:]
			continue
		}
		out.WriteRune(utf8.RuneError)
		text = text[maximalSubpart(text):]
	}
	return out.String()
}

// maximalSubpart returns how many bytes at the start of text form the longest prefix of a well-formed sequence, at
// least 1: a valid lead byte and the continuation bytes that may follow it, stopping at the first that may not.
func maximalSubpart(text []byte) int {
	lead := text[0]
	var length int
	low, high := byte(0x80), byte(0xbf)
	switch {
	case lead >= 0xc2 && lead <= 0xdf:
		length = 2
	case lead == 0xe0:
		length, low = 3, 0xa0
	case lead == 0xed:
		length, high = 3, 0x9f
	case lead >= 0xe1 && lead <= 0xef:
		length = 3
	case lead == 0xf0:
		length, low = 4, 0x90
	case lead == 0xf4:
		length, high = 4, 0x8f
	case lead >= 0xf1 && lead <= 0xf3:
		length = 4
	default:
		return 1
	}
	taken := 1
	for taken < length && taken < len(text) {
		next := text[taken]
		if next < low || next > high {
			break
		}
		low, high = 0x80, 0xbf
		taken++
	}
	return taken
}
