// ABOUTME: Reads the last scan's findings.json for the note, refusing a field Python's status read that is absent, or
// ABOUTME: null where the note needs a value, instead of reading it as empty or zero. kev, which Python never read, may be.
package status

import (
	"encoding/json"
	"fmt"
	"strings"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/pytruth"
	"claude-bloodhounds/internal/store"
)

// noteDoc is the part of findings.json the note reads.
type noteDoc struct {
	GeneratedAt string                  `json:"generated_at"`
	KEV         struct{ Status string } `json:"kev"`
	Counts      analyze.Counts          `json:"counts"`
	Findings    []analyze.Finding       `json:"findings"`
	NewKEV      []struct {
		CVEID string `json:"cveID"`
	} `json:"new_kev"`
}

// lastScan is findings.json as the note reads it: its fields decoded, the file's own fields beside them to tell an
// absent or null field from an empty one, and each new KEV entry's possible_match, which the note tests for truth as
// Python's "if" does.
type lastScan struct {
	path          string
	fields        map[string]any
	doc           noteDoc
	possibleMatch []any
}

// readScan decodes the state findings.json holds and checks the fields the note reads before it knows whether it has
// anything to say. A field of another type than the scan writes, or one of these absent or null, is a *store.DataError.
func readScan(path string, state *store.State) (lastScan, error) {
	scan := lastScan{path: path, fields: state.Fields}
	if err := json.Unmarshal(state.Text, &scan.doc); err != nil {
		return lastScan{}, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds a field the session note cannot read: %v",
			path, err)}
	}
	if err := scan.need("generated_at"); err != nil {
		return lastScan{}, err
	}
	if err := scan.need("findings"); err != nil {
		return lastScan{}, err
	}
	for i := range scan.doc.Findings {
		if err := scan.need("findings", i, "status"); err != nil {
			return lastScan{}, err
		}
	}
	if err := scan.need("new_kev"); err != nil {
		return lastScan{}, err
	}
	for i := range scan.doc.NewKEV {
		value, present := lookup(scan.fields, "new_kev", i, "possible_match")
		if !present {
			return lastScan{}, scan.missing("new_kev", i, "possible_match")
		}
		scan.possibleMatch = append(scan.possibleMatch, value)
	}
	return scan, nil
}

// checkNoteFields checks the fields the note reads once it has something to say: the counts, the ids of the new KEV
// entries that may match, and the fields of each new finding that name it. Python read the id of every possible match
// and wrote the first five, so an id past those may be null.
func (s lastScan) checkNoteFields() error {
	for _, key := range append(append([]string{}, analyze.Severities...), "suppressed") {
		if err := s.need("counts", key); err != nil {
			return err
		}
	}
	matched := 0
	for i := range s.doc.NewKEV {
		if !pytruth.Of(s.possibleMatch[i]) {
			continue
		}
		id, present := lookup(s.fields, "new_kev", i, "cveID")
		if !present || (id == nil && matched < listedKEVMatches) {
			return s.missing("new_kev", i, "cveID")
		}
		matched++
	}
	for i, item := range s.doc.Findings {
		if item.Status != "new" {
			continue
		}
		for _, key := range []string{"severity", "kind"} {
			if err := s.need("findings", i, key); err != nil {
				return err
			}
		}
		switch item.Kind {
		case "brew-vuln":
			if err := s.need("findings", i, "formula", "name"); err != nil {
				return err
			}
			if _, present := lookup(s.fields, "findings", i, "formula", "upgrade"); !present {
				return s.missing("findings", i, "formula", "upgrade")
			}
		case "listener":
			if err := s.need("findings", i, "fingerprint"); err != nil {
				return err
			}
			if strings.Count(item.Fingerprint, ":") < 2 {
				return &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds the listener finding %s, whose "+
					"fingerprint has no port", s.path, item.Fingerprint)}
			}
		default:
			if err := s.need("findings", i, "fingerprint"); err != nil {
				return err
			}
		}
	}
	return nil
}

// need refuses a field that is absent or null.
func (s lastScan) need(steps ...any) error {
	if value, present := lookup(s.fields, steps...); !present || value == nil {
		return s.missing(steps...)
	}
	return nil
}

func (s lastScan) missing(steps ...any) error {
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
		}
	}
	return &store.DataError{Message: fmt.Sprintf("bloodhounds: %s has no %s", s.path, where.String())}
}

// lookup follows steps, keys of objects and indexes of arrays, from root, and reports whether the last step is there,
// null included. A step through anything else, null among them, is not there.
func lookup(root any, steps ...any) (any, bool) {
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
