// ABOUTME: Python's bool() of a value as Python's json or plistlib decodes it, for the hook input, brew's JSON and the
// ABOUTME: Info.plist values the Python tested for truth with "if value" and "a or b".
package pytruth

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
)

// Container is a value whose elements are counted but not decoded, such as a property list's data, array or dictionary.
// Type names its type, for messages.
type Container struct {
	Type   string
	Length int
}

// Object is a value of a type with neither a length nor a truth test of its own, such as a date, which Python's bool()
// reads as true. Type names its type, for messages.
type Object struct {
	Type string
}

// Of is Python's bool() of value: false for None, False, the empty string, a zero of any number and an empty container,
// and true for everything else, NaN among them. value is nil, a bool, a string, a json.Number, a *big.Int, a float64, a
// []any, a map[string]any, a Container or an Object; a value of any other type is a bug.
func Of(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case json.Number:
		// A number the JSON decoder accepted always parses. Past the largest float it comes back as an infinity and below
		// the smallest as zero, with a range error, which are the values Python's float() gives it; an integer is zero
		// exactly when its float is.
		number, err := strconv.ParseFloat(string(v), 64)
		var numberErr *strconv.NumError
		if err != nil && !(errors.As(err, &numberErr) && numberErr.Err == strconv.ErrRange) {
			panic(fmt.Sprintf("parse the JSON number %s: %v", v, err))
		}
		return number != 0
	case *big.Int:
		return v.Sign() != 0
	case float64:
		return v != 0
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	case Container:
		return v.Length > 0
	case Object:
		return true
	}
	panic(fmt.Sprintf("Python's truth of a value of Go type %T", value))
}
