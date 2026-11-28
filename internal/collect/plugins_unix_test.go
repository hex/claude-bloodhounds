// ABOUTME: Tests that a plugin file that is a named pipe reads as unreadable and is never opened, so no plugin can stall the scan by
// ABOUTME: putting a pipe where Claude Code expects a JSON file. Pipes are a Unix file kind, so this test is Unix only.

//go:build unix

package collect

import (
	"fmt"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"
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

func TestAPipeInPlaceOfAPluginFileIsNeverOpened(t *testing.T) {
	h := newPluginHome(t)
	writeInstalled(h, "piped@example-market")
	pipe := h.path(".claude/plugins/cache/piped@example-market/.mcp.json")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	// A writer's open of a pipe returns once a reader opens it, so it returns during the scan only if the scan opens it.
	writerOpened := make(chan *os.File, 1)
	go func() {
		writer, err := os.OpenFile(pipe, os.O_WRONLY, 0)
		if err != nil {
			t.Errorf("cannot open the pipe to write: %v", err)
		}
		writerOpened <- writer
	}()
	t.Cleanup(func() {
		reader, err := os.OpenFile(pipe, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Errorf("cannot open the pipe to release its writer: %v", err)
			return
		}
		if writer := <-writerOpened; writer != nil {
			writer.Close()
		}
		reader.Close()
	})
	time.Sleep(50 * time.Millisecond)

	plugin := byID(t, h.inventory())["piped@example-market"]

	select {
	case writer := <-writerOpened:
		writerOpened <- writer
		t.Errorf("the scan opened the pipe at .mcp.json")
	case <-time.After(200 * time.Millisecond):
	}
	if orNone(plugin.UnknownBecause) != ".mcp.json unreadable" {
		t.Errorf("piped@example-market is unknown because %q, want .mcp.json unreadable", orNone(plugin.UnknownBecause))
	}
}
