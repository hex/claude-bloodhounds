// ABOUTME: Suppressions: findings the person chose to hide until a date, read from suppressions.json.
// ABOUTME: A malformed file stops the command that reads it, with an error naming the file and the bad entry.
package suppress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/store"
)

// Rule hides one finding until a moment, for a reason the person gave.
type Rule struct {
	Reason string `json:"reason"`
	Until  string `json:"until"`
}

// Ends is the moment the rule stops hiding its finding. Load has checked Until, so it parses.
func (r Rule) Ends() time.Time {
	until, err := time.Parse(snapshot.TimeFormat, r.Until)
	if err != nil {
		panic(fmt.Sprintf("the suppression rule's until %q passed Load but does not parse: %v", r.Until, err))
	}
	return until
}

// Load reads the rules in the data folder's suppressions.json by fingerprint; with no file there are none. A file that is
// not JSON, not an object, or holds an entry without a reason in text and an until of the form 2026-11-20T09:00:00Z is
// a *store.DataError naming the file and the first bad entry.
func Load(dataDir string) (map[string]Rule, error) {
	path := filepath.Join(dataDir, "suppressions.json")
	text, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Rule{}, nil
	}
	if err != nil {
		return nil, err
	}
	notJSON := func(err error) error {
		return &store.DataError{Message: fmt.Sprintf("bloodhounds: %s is not valid JSON: %v", path, err)}
	}
	var whole any
	if err := json.Unmarshal(text, &whole); err != nil {
		return nil, notJSON(err)
	}
	if _, ok := whole.(map[string]any); !ok {
		return nil, &store.DataError{Message: fmt.Sprintf(
			"bloodhounds: %s must hold an object of fingerprint: {reason, until}", path)}
	}
	fingerprints, entries, err := objectInOrder(text)
	if err != nil {
		return nil, notJSON(err)
	}
	rules := map[string]Rule{}
	for _, fingerprint := range fingerprints {
		rule, problem := parseRule(entries[fingerprint])
		if problem != "" {
			return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s has a bad entry for %s: %s", path, fingerprint, problem)}
		}
		rules[fingerprint] = rule
	}
	return rules, nil
}

// parseRule checks one entry as the Python scan did, until first and then reason, and says what is wrong, or "".
func parseRule(entry any) (Rule, string) {
	fields, ok := entry.(map[string]any)
	if !ok {
		return Rule{}, "it is not an object"
	}
	until, present := fields["until"]
	if !present {
		return Rule{}, "it has no until"
	}
	untilText, isText := until.(string)
	if !isText {
		return Rule{}, "until is not text"
	}
	if _, err := time.Parse(snapshot.TimeFormat, untilText); err != nil {
		return Rule{}, fmt.Sprintf("until %q is not a time of the form 2026-11-20T09:00:00Z", untilText)
	}
	reason, present := fields["reason"]
	if !present {
		return Rule{}, "it has no reason"
	}
	reasonText, isText := reason.(string)
	if !isText {
		return Rule{}, "reason is not text"
	}
	return Rule{Reason: reasonText, Until: untilText}, ""
}

// objectInOrder returns the keys of the JSON object in text in the order they first appear, which is the order Python
// read them in, and each key's last value, which is the value Python kept.
func objectInOrder(text []byte) ([]string, map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(text))
	if _, err := decoder.Token(); err != nil {
		return nil, nil, err
	}
	var keys []string
	values := map[string]any{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, nil, err
		}
		key := token.(string)
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil, nil, err
		}
		if _, seen := values[key]; !seen {
			keys = append(keys, key)
		}
		values[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, nil, fmt.Errorf("more than one value")
	}
	return keys, values, nil
}
