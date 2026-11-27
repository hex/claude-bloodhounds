// ABOUTME: Tests Hook's exit code and output for the hook inputs the command-line tests in cmd/bloodhounds do not reach:
// ABOUTME: a tool_input of true, the exact bytes of a decision, and a decision that cannot be written.
package guard

import (
	"errors"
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

// Python reads the hook's stdin as text in the locale's encoding, UTF-8 where Claude Code runs, and refuses a byte that
// is not UTF-8 there, as input that is not JSON; Go's decoder would read it as U+FFFD and judge the command.
func TestHookInputThatIsNotUTF8IsRefused(t *testing.T) {
	want := outcome{1, "", "bloodhounds guard: the hook input is not JSON: cannot decode byte 0xff in position 65 as UTF-8\n"}
	if got := hook(`{"tool_name": "Bash", "tool_input": {"command": "csrutil disable ` + "\xff\"}}"); got != want {
		t.Errorf("got %+v, want %+v", got, want)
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
