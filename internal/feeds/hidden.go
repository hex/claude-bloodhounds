// ABOUTME: The hidden-character check for text from feeds, commands and app bundles, before the report quotes it.
// ABOUTME: Text that could break a line or hide other text in a terminal is rejected, never cleaned.
package feeds

import "unicode"

// invisible are characters outside the hidden categories that still draw a blank: a combining grapheme joiner, Hangul
// fillers, Khmer inherent vowels, the Braille blank, the ideographic space and the object replacement character.
var invisible = map[rune]bool{
	0x034f: true, 0x115f: true, 0x1160: true, 0x17b4: true, 0x17b5: true, 0x2800: true, 0x3000: true, 0x3164: true,
	0xfffc: true, 0xffa0: true,
}

// HidesCharacters reports whether text holds a character HiddenCharacter reports.
func HidesCharacters(text string) bool {
	for _, r := range text {
		if HiddenCharacter(r) {
			return true
		}
	}
	return false
}

// HiddenCharacter reports whether r is a control or format character (a line break, a direction change, a zero-width
// or tag character), a surrogate, a private-use or unassigned character, a line or paragraph separator, a variation
// selector, one of the invisible characters, or U+FFFD, which Go's decoders put where input was not UTF-8.
func HiddenCharacter(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Cs, unicode.Co, unicode.Cn, unicode.Zl, unicode.Zp) ||
		invisible[r] ||
		r >= 0xfe00 && r <= 0xfe0f ||
		r >= 0xe0100 && r <= 0xe01ef ||
		r == unicode.ReplacementChar
}
