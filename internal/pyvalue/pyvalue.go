// ABOUTME: Python's rules for text and numbers that several packages follow: str.isspace and str.strip, a float's repr,
// ABOUTME: int() of text, and str() of a decoded JSON value that is not an array or an object.
package pyvalue

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode"
)

// IsSpace reports whether Python's str.isspace() holds for r, which is where str.strip() strips and str.split() splits:
// Unicode's White_Space characters and the four ASCII separators U+001C to U+001F, which Go's unicode.IsSpace leaves out.
func IsSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, ' ', 0x85, 0xa0, 0x1680,
		0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// Strip is text without the whitespace around it, as Python's str.strip() leaves it.
func Strip(text string) string {
	return strings.TrimFunc(text, IsSpace)
}

// FloorDivide is a // b rounded toward minus infinity, as Python's // rounds, for b > 0.
func FloorDivide(a, b int64) int64 {
	quotient := a / b
	if a%b < 0 {
		quotient--
	}
	return quotient
}

// Float writes x as Python's repr does: the shortest digits that read back as x, with ".0" on a whole number, exponent
// form below 1e-4 or from 1e16 up, and nan, inf and -inf for the values that are not finite.
func Float(x float64) string {
	switch {
	case math.IsNaN(x):
		return "nan"
	case math.IsInf(x, 1):
		return "inf"
	case math.IsInf(x, -1):
		return "-inf"
	}
	if magnitude := math.Abs(x); magnitude != 0 && (magnitude < 1e-4 || magnitude >= 1e16) {
		return strconv.FormatFloat(x, 'e', -1, 64)
	}
	text := strconv.FormatFloat(x, 'f', -1, 64)
	if !strings.Contains(text, ".") {
		text += ".0"
	}
	return text
}

// IsInteger reports whether a JSON number is an integer literal, which Python's json reads as an int.
func IsInteger(number json.Number) bool {
	return !strings.ContainsAny(string(number), ".eE")
}

// FloatOf is a JSON number as Python's float() reads it: past the largest float it is an infinity, and below the
// smallest it is zero.
func FloatOf(number json.Number) float64 {
	// A number the decoder accepted always parses; out of range it comes back as an infinity or zero with a range
	// error, the values Python gives it.
	value, err := strconv.ParseFloat(string(number), 64)
	var numberErr *strconv.NumError
	if err != nil && !(errors.As(err, &numberErr) && numberErr.Err == strconv.ErrRange) {
		panic(fmt.Sprintf("parse the JSON number %s: %v", number, err))
	}
	return value
}

// Str is Python's str() of a decoded JSON value that is not an array or an object; for those, whose Python text no
// caller writes, it is an error. A JSON integer literal is Python's int, any other number Python's float.
func Str(value any) (string, error) {
	switch v := value.(type) {
	case nil:
		return "None", nil
	case bool:
		if v {
			return "True", nil
		}
		return "False", nil
	case json.Number:
		if IsInteger(v) {
			var integer big.Int
			if _, ok := integer.SetString(string(v), 10); !ok {
				panic(fmt.Sprintf("the JSON integer %s does not parse", v))
			}
			return integer.String(), nil
		}
		return Float(FloatOf(v)), nil
	case string:
		return v, nil
	case []any:
		return "", errors.New("is an array, not text, a number, a boolean or null")
	case map[string]any:
		return "", errors.New("is an object, not text, a number, a boolean or null")
	}
	panic(fmt.Sprintf("a decoded JSON value of Go type %T", value))
}

// IntText reads text as Python's int() does in base 10: whitespace around it, a sign, and decimal digits of any script
// with single underscores between them.
func IntText(text string) (string, error) {
	refused := fmt.Errorf("is the text %q, not an integer", text)
	digits := Strip(text)
	sign := ""
	if strings.HasPrefix(digits, "-") || strings.HasPrefix(digits, "+") {
		sign, digits = digits[:1], digits[1:]
	}
	var ascii strings.Builder
	afterDigit := false
	for _, r := range digits {
		switch {
		case unicode.IsDigit(r):
			ascii.WriteByte(byte('0' + digitValue(r)))
			afterDigit = true
		case r == '_' && afterDigit:
			afterDigit = false
		default:
			return "", refused
		}
	}
	if !afterDigit {
		return "", refused
	}
	var integer big.Int
	if _, ok := integer.SetString(sign+ascii.String(), 10); !ok {
		panic(fmt.Sprintf("the digits %s%s do not parse", sign, ascii.String()))
	}
	return integer.String(), nil
}

// digitValue is a decimal digit's value. Unicode keeps each script's digits 0 to 9 in one contiguous run, so a digit's
// value is its distance from the start of the runs it sits in, modulo 10.
func digitValue(r rune) int {
	start := r
	for unicode.IsDigit(start - 1) {
		start--
	}
	return int(r-start) % 10
}
