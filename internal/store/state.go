// ABOUTME: Reads findings.json and snapshot.json, refusing a file of another schema, and writes a path for text sent to
// ABOUTME: Claude with the home folder as ~.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/snapshot"
)

// SchemaError is findings.json or snapshot.json written in another shape than snapshot.Schema; the command exits 1, as
// for any *DataError, which it unwraps to.
type SchemaError struct {
	Path string
}

func (e *SchemaError) Error() string { return "bloodhounds: " + SchemaRefusal(e.Path) }

func (e *SchemaError) Unwrap() error { return &DataError{Message: e.Error()} }

// SchemaRefusal says that the file shown is of another schema and what to do about it.
func SchemaRefusal(shown string) string {
	return fmt.Sprintf("%s is not a schema %d file, the only kind this version of claude-bloodhounds reads. Delete it and "+
		"scan again.", shown, snapshot.Schema)
}

// State is a state file's text and its top-level fields, with numbers kept as their JSON text.
type State struct {
	Text   []byte
	Fields map[string]any
}

// ReadState reads findings.json or snapshot.json, or returns nil when it does not exist. A file that is not UTF-8 or
// not JSON is a *DataError; one that is not an object, or whose schema is not snapshot.Schema (a number equal to it,
// as Python's == compares), is a *SchemaError.
func ReadState(path string) (*State, error) {
	text, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := UndecodableByte(text); err != nil {
		return nil, &DataError{Message: fmt.Sprintf("bloodhounds: %s is not valid JSON: %v", path, err)}
	}
	var whole any
	if err := json.Unmarshal(text, &whole); err != nil {
		return nil, &DataError{Message: fmt.Sprintf("bloodhounds: %s is not valid JSON: %v", path, err)}
	}
	if _, isObject := whole.(map[string]any); !isObject {
		return nil, &SchemaError{Path: path}
	}
	decoder := json.NewDecoder(strings.NewReader(string(text)))
	decoder.UseNumber()
	var fields map[string]any
	if err := decoder.Decode(&fields); err != nil {
		panic(fmt.Sprintf("%s decoded as a JSON object once and not again: %v", path, err))
	}
	schema, isNumber := fields["schema"].(json.Number)
	if !isNumber || pyvalue.FloatOf(schema) != snapshot.Schema {
		return nil, &SchemaError{Path: path}
	}
	return &State{Text: text, Fields: fields}, nil
}

// UndecodableByte names the first byte of text that is not UTF-8, and its position, or is nil when text is UTF-8. Python
// read the state files as strict UTF-8 and refused such a byte, where Go's JSON decoder would read it as U+FFFD.
func UndecodableByte(text []byte) error {
	for position := 0; position < len(text); {
		r, size := utf8.DecodeRune(text[position:])
		if r == utf8.RuneError && size == 1 {
			return fmt.Errorf("cannot decode byte %#x in position %d as UTF-8", text[position], position)
		}
		position += size
	}
	return nil
}

// HomeRelative writes path with the home folder as ~, so text sent to Claude does not carry the user name.
func HomeRelative(path, home string) string {
	home = strings.TrimRight(home, "/")
	if home != "" && strings.HasPrefix(path, home+"/") {
		return "~" + path[len(home):]
	}
	return path
}
