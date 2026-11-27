// ABOUTME: Tests Hook's exit code and output for the hook inputs the command-line tests in cmd/bloodhounds do not reach:
// ABOUTME: a tool_input of true, input that is not UTF-8, the exact bytes of a decision, and one that cannot be written.
package guard

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

type outcome struct {
	code           int
	stdout, stderr string
}

func hook(input string) outcome {
	var stdout, stderr strings.Builder
	code := Hook(strings.NewReader(input), &stdout, &stderr)
	return outcome{code, stdout.String(), stderr.String()}
}

// Python reads a false tool_input as {}, and calls .get on a true one that is not a dict, which raises and exits 1.
func TestABooleanToolInputPassesWhenFalseAndFailsWhenTrue(t *testing.T) {
	cases := []struct {
		input string
		want  outcome
	}{
		{`{"tool_name": "Bash", "tool_input": false}`, outcome{0, "", ""}},
		{`{"tool_name": "Bash", "tool_input": true}`, outcome{1, "", "bloodhounds guard: tool_input is a JSON boolean, not an object\n"}},
	}
	for _, c := range cases {
		t.Run(c.input, func(t *testing.T) {
			if got := hook(c.input); got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestADecisionIsOneLineOfJSON(t *testing.T) {
	want := outcome{0, `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",` +
		`"permissionDecisionReason":"claude-bloodhounds blocked this command because it names an action that ` +
		`disables System Integrity Protection. If the user intends it, they can run the command themselves in a ` +
		`terminal."}}` + "\n", ""}
	if got := hook(`{"tool_name": "Bash", "tool_input": {"command": "csrutil disable"}}`); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// Python refused such input with exit 1, a hook error that lets the command run; the guard denies it, whatever the
// command, so a stray byte cannot carry a guarded command past it.
func TestHookInputThatIsNotUTF8IsDenied(t *testing.T) {
	denial := func(position int) outcome {
		return outcome{0, `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",` +
			`"permissionDecisionReason":"claude-bloodhounds blocked this command because its hook input is not UTF-8 ` +
			fmt.Sprintf("(cannot decode byte 0xff in position %d as UTF-8), so the guard cannot read the command. ", position) +
			`If the user intends it, they can run the command themselves in a terminal."}}` + "\n", ""}
	}
	// The command starts at position 49 of the input.
	cases := []struct {
		name, command string
		want          outcome
	}{
		{"a guarded command", "csrutil disable \xff", denial(65)},
		{"any other command", "ls \xff", denial(52)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hook(`{"tool_name": "Bash", "tool_input": {"command": "` + c.command + `"}}`); got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("stdout is closed") }

func TestADecisionThatCannotBeWrittenFails(t *testing.T) {
	var stderr strings.Builder
	code := Hook(strings.NewReader(`{"tool_name": "Bash", "tool_input": {"command": "csrutil disable"}}`), failingWriter{}, &stderr)
	want := outcome{1, "", "bloodhounds guard: cannot write the decision: stdout is closed\n"}
	if got := (outcome{code, "", stderr.String()}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
