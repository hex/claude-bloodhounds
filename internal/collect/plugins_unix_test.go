// ABOUTME: Tests that a plugin file that is a named pipe reads as unreadable at once, so no plugin can stall the scan by
// ABOUTME: putting a pipe where Claude Code expects a JSON file. Pipes are a Unix file kind, so this test is Unix only.

//go:build unix

package collect

import (
	"fmt"
	"slices"
	"syscall"
	"testing"
)

func TestAPipeInPlaceOfAPluginFileIsUnreadableAndDoesNotBlock(t *testing.T) {
	h := newPluginHome(t)
	writeInstalled(h, "piped@example-market")
	h.file(".claude/plugins/cache/piped@example-market/hooks/hooks.json", fmt.Sprintf(`{"hooks": %s}`, hooksJSON))
	if err := syscall.Mkfifo(h.path(".claude/plugins/cache/piped@example-market/.mcp.json"), 0o600); err != nil {
		t.Fatal(err)
	}

	plugin := byID(t, h.inventory())["piped@example-market"]

	if !slices.Equal(plugin.Runs, []string{"hooks"}) || orNone(plugin.UnknownBecause) != ".mcp.json unreadable" {
		t.Errorf("piped@example-market runs %q, unknown because %q; want [hooks], unknown because .mcp.json unreadable",
			plugin.Runs, orNone(plugin.UnknownBecause))
	}
}
