// ABOUTME: Ported from tests/test_band.py: the band and the pane read the command's output in TypeScript, so their copies
// ABOUTME: of the schema, the brief's version and the stale age in report.ts must match the program's.
package brief

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/status"
)

var bandReport = filepath.Join("..", "..", "mods", "bloodhounds-band", "hooks", "report.ts")

// bandConstant is the value report.ts gives the constant name, which it must declare exactly once, as a line of its own.
func bandConstant(t *testing.T, name string) string {
	t.Helper()
	text, err := os.ReadFile(bandReport)
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(fmt.Sprintf(`(?m)^export const %s = (\p{Nd}+)$`, name)).FindAllSubmatch(text, -1)
	if len(found) != 1 {
		t.Fatalf("%s declares %s %d times, not once", bandReport, name, len(found))
	}
	value, err := pyvalue.IntText(string(found[0][1]))
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestTheBandReadsTheSchemaTheCommandWrites(t *testing.T) {
	if got, want := bandConstant(t, "SCHEMA"), fmt.Sprint(snapshot.Schema); got != want {
		t.Errorf("report.ts SCHEMA = %s, the program writes schema %s", got, want)
	}
}

func TestThePaneReadsTheBriefVersionTheCommandPrints(t *testing.T) {
	if got, want := bandConstant(t, "BRIEF_VERSION"), fmt.Sprint(Version); got != want {
		t.Errorf("report.ts BRIEF_VERSION = %s, the program prints version %s", got, want)
	}
}

func TestTheBandCallsAScanStaleWhenTheSessionStartNoteDoes(t *testing.T) {
	if got, want := bandConstant(t, "STALE_HOURS"), fmt.Sprint(status.StaleHours); got != want {
		t.Errorf("report.ts STALE_HOURS = %s, the note calls a scan stale at %s h", got, want)
	}
}
