// ABOUTME: Finds a field in a state file's decoded JSON by its path of keys and indexes, telling an absent field from a
// ABOUTME: null one, and names a field that is absent or null in the error a command refuses the file with.
package store

import (
	"fmt"
	"strings"
)

// Lookup follows steps, keys of objects and indexes of arrays, from root, and reports whether the last step is there,
// null included. A step through anything else, null among them, is not there.
func Lookup(root any, steps ...any) (any, bool) {
	value := root
	for _, step := range steps {
		switch key := step.(type) {
		case string:
			object, isObject := value.(map[string]any)
			if !isObject {
				return nil, false
			}
			var present bool
			if value, present = object[key]; !present {
				return nil, false
			}
		case int:
			array, isArray := value.([]any)
			if !isArray || key >= len(array) {
				return nil, false
			}
			value = array[key]
		default:
			panic(fmt.Sprintf("a lookup step of Go type %T", step))
		}
	}
	return value, true
}

// Missing is the error for a field of the file at path, named by its steps, that is absent or null where a command needs
// a value: "<path> has no findings[2].title".
func Missing(path string, steps ...any) *DataError {
	var where strings.Builder
	for _, step := range steps {
		switch v := step.(type) {
		case string:
			if where.Len() > 0 {
				where.WriteString(".")
			}
			where.WriteString(v)
		case int:
			fmt.Fprintf(&where, "[%d]", v)
		default:
			panic(fmt.Sprintf("a field step of Go type %T", step))
		}
	}
	return &DataError{Message: fmt.Sprintf("bloodhounds: %s has no %s", path, where.String())}
}
