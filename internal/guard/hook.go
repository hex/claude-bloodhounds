// ABOUTME: Reads the PreToolUse hook's JSON and prints a deny decision when a Bash command names a guarded action.
// ABOUTME: Every other tool call, and every other command, passes with no output.
package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"claude-bloodhounds/internal/pytruth"
	"claude-bloodhounds/internal/store"
)

type decision struct {
	HookSpecificOutput hookOutput `json:"hookSpecificOutput"`
}

type hookOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

// Hook reads one hook event from stdin and writes a deny decision to stdout when the event is a Bash call whose command
// the guard denies, or input that is not UTF-8. It returns the exit code: 0 whether it denies or not, and 1 when stdin
// cannot be read, when the input is not JSON or not a JSON object, when a Bash call's tool_input is true in Python's sense
// but not an object, or when the decision cannot be written to stdout.
func Hook(stdin io.Reader, stdout, stderr io.Writer) int {
	input, err := io.ReadAll(stdin)
	if err != nil {
		fmt.Fprintf(stderr, "bloodhounds guard: cannot read the hook input: %v\n", err)
		return 1
	}
	// Exit 1 is a hook error, which lets the command run, and Go's decoder would read the byte as U+FFFD and judge text
	// the shell does not run; so the guard denies what it cannot read. The hook matches only Bash calls.
	if err := store.UndecodableByte(input); err != nil {
		return deny("its hook input is not UTF-8 ("+err.Error()+"), so the guard cannot read the command", stdout, stderr)
	}
	var event json.RawMessage
	if err := json.Unmarshal(input, &event); err != nil {
		fmt.Fprintf(stderr, "bloodhounds guard: the hook input is not JSON: %v\n", err)
		return 1
	}
	fields, ok := objectFields(event)
	if !ok {
		fmt.Fprintf(stderr, "bloodhounds guard: the hook input is a JSON %s, not an object\n", kind(event))
		return 1
	}
	if name, ok := stringValue(fields["tool_name"]); !ok || name != "Bash" {
		return 0
	}
	toolInput := fields["tool_input"]
	if toolInput == nil || !pytruth.Of(decoded(toolInput)) {
		return 0
	}
	inputFields, ok := objectFields(toolInput)
	if !ok {
		fmt.Fprintf(stderr, "bloodhounds guard: tool_input is a JSON %s, not an object\n", kind(toolInput))
		return 1
	}
	command, ok := stringValue(inputFields["command"])
	if !ok {
		return 0
	}
	what, denied := Verdict(command)
	if !denied {
		return 0
	}
	return deny("it names an action that "+what, stdout, stderr)
}

// deny writes the decision that denies the command because of why, and returns the exit code: 0, or 1 when the decision
// cannot be written to stdout.
func deny(why string, stdout, stderr io.Writer) int {
	out, err := json.Marshal(decision{hookOutput{
		HookEventName:      "PreToolUse",
		PermissionDecision: "deny",
		PermissionDecisionReason: "claude-bloodhounds blocked this command because " + why +
			". If the user intends it, they can run the command themselves in a terminal.",
	}})
	if err != nil {
		panic(fmt.Sprintf("marshal the deny decision for reason %q: %v", why, err))
	}
	if _, err := stdout.Write(append(out, '\n')); err != nil {
		fmt.Fprintf(stderr, "bloodhounds guard: cannot write the decision: %v\n", err)
		return 1
	}
	return 0
}

// kind names the JSON type of a valid JSON value: object, array, string, boolean, null or number.
func kind(value json.RawMessage) string {
	trimmed := bytes.TrimLeft(value, " \t\r\n")
	if len(trimmed) == 0 {
		panic("kind of an empty JSON value")
	}
	switch trimmed[0] {
	case '{':
		return "object"
	case '[':
		return "array"
	case '"':
		return "string"
	case 't', 'f':
		return "boolean"
	case 'n':
		return "null"
	}
	return "number"
}

// objectFields returns the members of a valid JSON object, the last of each repeated key winning as in Python's json;
// ok is false for any other JSON type.
func objectFields(value json.RawMessage) (fields map[string]json.RawMessage, ok bool) {
	if kind(value) != "object" {
		return nil, false
	}
	if err := json.Unmarshal(value, &fields); err != nil {
		panic(fmt.Sprintf("decode a JSON object already checked as valid: %v", err))
	}
	return fields, true
}

// stringValue decodes a member that holds a JSON string; ok is false when the member is missing or of another type.
func stringValue(value json.RawMessage) (text string, ok bool) {
	if value == nil || kind(value) != "string" {
		return "", false
	}
	if err := json.Unmarshal(value, &text); err != nil {
		panic(fmt.Sprintf("decode a JSON string already checked as valid: %v", err))
	}
	return text, true
}

// decoded is a valid JSON value as Python's json gives it, with each number kept as its text.
func decoded(value json.RawMessage) any {
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	var result any
	if err := decoder.Decode(&result); err != nil {
		panic(fmt.Sprintf("decode a JSON value already checked as valid: %v", err))
	}
	return result
}
