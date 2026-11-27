// ABOUTME: Python's bool(), str() and int() of a decoded JSON value, for the brew fields collect.py passes through them.
// ABOUTME: Numbers arrive as json.Number text: an integer literal is Python's int, any other number Python's float.
package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode"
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

// isInteger reports whether a JSON number is an integer literal, which Python's json reads as an int.
func isInteger(number json.Number) bool {
	return !strings.ContainsAny(string(number), ".eE")
}

// floatOf is a JSON number as Python's float() reads it: past the largest float it is an infinity, and below the smallest
// it is zero.
func floatOf(number json.Number) float64 {
	// A number the decoder accepted always parses; out of range it comes back as an infinity or zero with a range
	// error, the values Python gives it.
	value, err := strconv.ParseFloat(string(number), 64)
	var numberErr *strconv.NumError
	if err != nil && !(errors.As(err, &numberErr) && numberErr.Err == strconv.ErrRange) {
		panic(fmt.Sprintf("parse the JSON number %s: %v", number, err))
	}
	return value
}

// pythonTruth is Python's bool() of the value: false for null, false, zero, the empty string, array and object.
func pythonTruth(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case json.Number:
		if isInteger(v) {
			return strings.Trim(string(v), "-0") != ""
		}
		return floatOf(v) != 0
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	}
	panic(fmt.Sprintf("a decoded JSON value of Go type %T", value))
}

// pythonStr is Python's str() of a value that is not an array or an object; for those, whose Python text this scan
// does not write, it is an error.
func pythonStr(value any) (string, error) {
	switch v := value.(type) {
	case nil:
		return "None", nil
	case bool:
		if v {
			return "True", nil
		}
		return "False", nil
	case json.Number:
		if isInteger(v) {
			var integer big.Int
			if _, ok := integer.SetString(string(v), 10); !ok {
				panic(fmt.Sprintf("the JSON integer %s does not parse", v))
			}
			return integer.String(), nil
		}
		switch f := floatOf(v); {
		case math.IsInf(f, 1):
			return "inf", nil
		case math.IsInf(f, -1):
			return "-inf", nil
		default:
			return pythonFloat(f), nil
		}
	case string:
		return v, nil
	}
	return "", fmt.Errorf("is an %s, not text, a number, a boolean or null", jsonKind(value))
}

// pythonInt is Python's int() of the value as decimal digits: a boolean is 0 or 1, a float is cut toward zero, and text
// reads as int() reads it. A value int() refuses, and an infinity, which it cannot convert, are errors.
func pythonInt(value any) (string, error) {
	switch v := value.(type) {
	case bool:
		if v {
			return "1", nil
		}
		return "0", nil
	case json.Number:
		if isInteger(v) {
			return pythonStr(v)
		}
		f := floatOf(v)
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
	digits := strip(text)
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
