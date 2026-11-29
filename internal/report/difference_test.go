// ABOUTME: Finds the first line at which a rendered report.md differs from the Python's, for the re-render check, and
// ABOUTME: tests that a line one text lacks always counts as a difference.
package report

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// lineDifference is the first line, counted from 1, at which two texts differ, each text's line there (quoted, or "no
// line" where that text has none), and how many lines each has.
type lineDifference struct {
	line                       int
	rendered, python           string
	renderedLines, pythonLines int
}

// firstDifference is where rendered and python first differ, or nil when they are equal.
func firstDifference(rendered, python string) *lineDifference {
	renderedLines, pythonLines := strings.Split(rendered, "\n"), strings.Split(python, "\n")
	for i := range max(len(renderedLines), len(pythonLines)) {
		if i >= len(renderedLines) || i >= len(pythonLines) || renderedLines[i] != pythonLines[i] {
			return &lineDifference{i + 1, quotedLine(renderedLines, i), quotedLine(pythonLines, i), len(renderedLines),
				len(pythonLines)}
		}
	}
	return nil
}

func quotedLine(lines []string, i int) string {
	if i < len(lines) {
		return strconv.Quote(lines[i])
	}
	return "no line"
}

func TestALineOneReportLacksIsADifference(t *testing.T) {
	cases := []struct {
		name             string
		rendered, python string
		want             *lineDifference
	}{
		{"equal", "# Report\n\nbody\n", "# Report\n\nbody\n", nil},
		{"a changed line", "# Report\nbody\n", "# Report\nbodies\n", &lineDifference{2, `"body"`, `"bodies"`, 3, 3}},
		{"a line the rendered report lacks", "# Report\n", "# Report\n\nno line", &lineDifference{3, "no line", `"no line"`, 2, 3}},
		{"a line the Python's report lacks", "# Report\n\n<no line>", "# Report\n", &lineDifference{3, `"<no line>"`, "no line", 3, 2}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := firstDifference(c.rendered, c.python); !reflect.DeepEqual(got, c.want) {
				t.Errorf("firstDifference = %+v, want %+v", got, c.want)
			}
		})
	}
}
