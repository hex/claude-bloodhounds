// ABOUTME: Python's int() of a decoded JSON value, for the brew fields collect.py passes through it, and the JSON helpers
// ABOUTME: brew's parsers share. A JSON integer literal is Python's int, any other number Python's float.
package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strings"
	"unicode"

	"claude-bloodhounds/internal/pyvalue"
)

// decodeJSON reads text as Python's json.loads reads one document: a single value with only whitespace around it.
// Numbers stay decimal text, so an integer of any size keeps its digits.
func decodeJSON(text string) (any, error) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var doc any
	if err := decoder.Decode(&doc); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("text follows the JSON value")
	}
	return doc, nil
}

// jsonKind names a decoded JSON value's type as JSON does.
func jsonKind(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case json.Number:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	panic(fmt.Sprintf("a decoded JSON value of Go type %T", value))
}

// jsonText writes a decoded JSON value back as JSON, for an error that quotes it.
func jsonText(value any) string {
	var text strings.Builder
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		panic(fmt.Sprintf("encode a decoded JSON value: %v", err))
	}
	return strings.TrimSuffix(text.String(), "\n")
}

// pythonInt is Python's int() of the value as decimal digits: a boolean is 0 or 1, a float is cut toward zero, and text
// reads as int() reads it. A value int() refuses, and an infinity, which it cannot convert, are errors. Digits past the
// 4300 that Python 3.11 refuses are read.
func pythonInt(value any) (string, error) {
	switch v := value.(type) {
	case bool:
		if v {
			return "1", nil
		}
		return "0", nil
	case json.Number:
		if pyvalue.IsInteger(v) {
			return pyvalue.Str(v)
		}
		f := pyvalue.FloatOf(v)
		if math.IsInf(f, 0) {
			return "", fmt.Errorf("is %s, which is infinite as a float", v)
		}
		whole, _ := big.NewFloat(f).Int(nil)
		return whole.String(), nil
	case string:
		return intText(v)
	}
	return "", fmt.Errorf("is %s, not a number", jsonText(value))
}

// intText reads text as Python's int() does in base 10: whitespace around it, a sign, and decimal digits of any script
// with single underscores between them.
func intText(text string) (string, error) {
	refused := fmt.Errorf("is the text %q, not an integer", text)
	digits := pyvalue.Strip(text)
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
