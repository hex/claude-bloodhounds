// ABOUTME: Suppressions: findings the person chose to hide until a date, in suppressions.json, which the suppress command
// ABOUTME: alone writes. A malformed file stops the command that reads it, with an error naming the file and the bad entry.
package suppress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strconv"
	"time"

	"claude-bloodhounds/internal/pyvalue"

	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/store"
)

// MaxDays is the longest a rule may hide its finding.
const MaxDays = 365

// Rule hides one finding until a moment, for a reason the person gave.
type Rule struct {
	Reason string `json:"reason"`
	Until  string `json:"until"`
}

// Ends is the moment the rule stops hiding its finding. Load has checked Until, so it parses.
func (r Rule) Ends() time.Time {
	until, err := snapshot.ParseTime(r.Until)
	if err != nil {
		panic(fmt.Sprintf("the suppression rule's until %q passed Load but does not parse: %v", r.Until, err))
	}
	return until
}

// Load reads the rules in the data folder's suppressions.json by fingerprint; with no file there are none. A file that is
// not UTF-8, not JSON, holds half of a UTF-16 surrogate pair as a \u escape, is not an object, or holds an entry without
// a reason in text and an until of the form 2026-11-20T09:00:00Z is a *store.DataError naming the file and what is wrong.
func Load(dataDir string) (map[string]Rule, error) {
	rules, _, err := load(dataDir)
	return rules, err
}

// load reads the rules as Load does, and beside them each fingerprint's entry as the file holds it, numbers kept as
// their JSON text, so a rewrite keeps what the file held.
func load(dataDir string) (map[string]Rule, map[string]any, error) {
	path := store.Join(dataDir, "suppressions.json")
	text, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Rule{}, map[string]any{}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	notJSON := func(err error) error {
		return &store.DataError{Message: fmt.Sprintf("bloodhounds: %s is not valid JSON: %v", path, err)}
	}
	if err := store.UndecodableByte(text); err != nil {
		return nil, nil, notJSON(err)
	}
	var whole any
	if err := json.Unmarshal(text, &whole); err != nil {
		return nil, nil, notJSON(err)
	}
	if escape, position, found := halfSurrogate(text); found {
		return nil, nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds %s at position %d, half of a UTF-16 "+
			"surrogate pair, which claude-bloodhounds cannot keep", path, escape, position)}
	}
	if _, ok := whole.(map[string]any); !ok {
		return nil, nil, &store.DataError{Message: fmt.Sprintf(
			"bloodhounds: %s must hold an object of fingerprint: {reason, until}", path)}
	}
	fingerprints, entries, err := objectInOrder(text)
	if err != nil {
		return nil, nil, notJSON(err)
	}
	rules := map[string]Rule{}
	for _, fingerprint := range fingerprints {
		rule, problem := parseRule(entries[fingerprint])
		if problem != "" {
			return nil, nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s has a bad entry for %s: %s", path, fingerprint, problem)}
		}
		rules[fingerprint] = rule
	}
	return rules, entries, nil
}

// halfSurrogate finds the first \u escape in a string of the JSON text that is half of a UTF-16 surrogate pair without
// its other half, and returns it and its position. Python kept such a half and wrote it back; Go's decoder reads it as
// U+FFFD. The text must be valid JSON.
func halfSurrogate(text []byte) (string, int, bool) {
	unit := func(at int) uint64 {
		value, err := strconv.ParseUint(string(text[at+2:at+6]), 16, 16)
		if err != nil {
			panic(fmt.Sprintf("the JSON text has the escape %q, which is not \\u and four hex digits: %v", text[at:at+6], err))
		}
		return value
	}
	inString := false
	for i := 0; i < len(text); i++ {
		switch {
		case !inString:
			inString = text[i] == '"'
		case text[i] == '"':
			inString = false
		case text[i] == '\\' && text[i+1] != 'u':
			i++
		case text[i] == '\\':
			first := unit(i)
			paired := first >= 0xd800 && first < 0xdc00 && i+12 <= len(text) && text[i+6] == '\\' && text[i+7] == 'u' &&
				unit(i+6) >= 0xdc00 && unit(i+6) < 0xe000
			switch {
			case paired:
				i += 11
			case first >= 0xd800 && first < 0xe000:
				return string(text[i : i+6]), i, true
			default:
				i += 5
			}
		}
	}
	return "", 0, false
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
	if _, err := snapshot.ParseTime(untilText); err != nil {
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
// read them in, and each key's last value, which is the value Python kept, with numbers as their JSON text.
func objectInOrder(text []byte) ([]string, map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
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

// Add hides the finding fingerprint names for days from now, for reason, and returns the moment the rule ends. The last
// scan's findings.json must hold that finding, the reason must say something and days must be from 1 to MaxDays; each
// is a *store.UsageError otherwise, checked in that order. It reads and rewrites suppressions.json under the suppress
// lock, waiting for another suppress to finish, so two at once both keep their rules. A rule already there for the
// fingerprint is replaced; the other entries are written back as the file held them.
func Add(dataDir, fingerprint, reason string, days *big.Int, now time.Time) (string, error) {
	known, err := lastScanFingerprints(store.Join(dataDir, "findings.json"))
	if err != nil {
		return "", err
	}
	if !known[fingerprint] {
		return "", &store.UsageError{Message: fmt.Sprintf(
			"bloodhounds: the last scan has no finding %s; copy the fingerprint from report.md", quoted(fingerprint))}
	}
	reason = pyvalue.Strip(reason)
	if reason == "" {
		return "", &store.UsageError{Message: "bloodhounds: --reason must say why"}
	}
	if days.Cmp(big.NewInt(1)) < 0 || days.Cmp(big.NewInt(MaxDays)) > 0 {
		return "", &store.UsageError{Message: fmt.Sprintf("bloodhounds: --days must be between 1 and %d", MaxDays)}
	}
	until := now.Add(time.Duration(days.Int64()) * 24 * time.Hour).UTC().Format(snapshot.TimeFormat)
	err = store.SuppressLock(dataDir, func() error {
		_, entries, err := load(dataDir)
		if err != nil {
			return err
		}
		entries[fingerprint] = map[string]any{"reason": reason, "until": until}
		return store.WriteJSON(store.Join(dataDir, "suppressions.json"), entries)
	})
	if err != nil {
		return "", err
	}
	return until, nil
}

// lastScanFingerprints are the fingerprints of the findings in findings.json, none when there is no file. A file of
// another schema is a *store.SchemaError. Findings that are not a list, or a finding that is not an object with a
// fingerprint, are a *store.DataError; a fingerprint that is not text names no finding.
func lastScanFingerprints(path string) (map[string]bool, error) {
	known := map[string]bool{}
	state, err := store.ReadState(path)
	if state == nil || err != nil {
		return known, err
	}
	findings, isList := state.Fields["findings"].([]any)
	if !isList {
		return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds no list of findings", path)}
	}
	for i, item := range findings {
		fields, isObject := item.(map[string]any)
		value, present := fields["fingerprint"]
		if !isObject || !present {
			return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s has no findings[%d].fingerprint", path, i)}
		}
		switch fingerprint := value.(type) {
		case string:
			known[fingerprint] = true
		case []any, map[string]any:
			return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s has findings[%d].fingerprint that is "+
				"a list or an object", path, i)}
		}
	}
	return known, nil
}

// quoted writes a fingerprint in a message as Python's repr does for printable ASCII without a quote or a backslash, in
// single quotes; any other fingerprint in Go's double-quoted form.
func quoted(text string) string {
	for _, r := range text {
		if r < 0x20 || r > 0x7e || r == '\'' || r == '"' || r == '\\' {
			return strconv.Quote(text)
		}
	}
	return "'" + text + "'"
}
