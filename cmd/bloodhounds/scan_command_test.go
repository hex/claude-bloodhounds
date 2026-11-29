// ABOUTME: Tests that run sends the scan command to the scan, which checks the data folder before anything else.
// ABOUTME: With no data folder set it refuses at once, so the test runs no command of this Mac and fetches no feed.
package main

import (
	"bytes"
	"testing"
)

func TestScanWithNoDataFolderExits2NamingTheVariables(t *testing.T) {
	var stdout, stderr bytes.Buffer

	code := run([]string{"scan"}, map[string]string{}, &bytes.Buffer{}, &stdout, &stderr)

	want := "bloodhounds: no data folder. Set BLOODHOUNDS_DATA_DIR, or run it from Claude Code, which sets CLAUDE_PLUGIN_DATA.\n"
	if code != 2 || stdout.String() != "" || stderr.String() != want {
		t.Errorf("run scan = %d, stdout %q, stderr %q; want 2, \"\", %q", code, stdout.String(), stderr.String(), want)
	}
}
