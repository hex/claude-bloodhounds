// ABOUTME: The scan command: scans this Mac into the data folder and prints the one-line summary the scan skill reads.
// ABOUTME: run calls it with this Mac's commands, the clock and the real feeds; tests pass a fake Mac and a transport.

//go:build darwin

package main

import (
	"fmt"
	"io"
	"time"

	"claude-bloodhounds/internal/collect"
	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/report"
	"claude-bloodhounds/internal/scan"
	"claude-bloodhounds/internal/store"
)

func scanThisMac(args []string, env map[string]string, stdout, stderr io.Writer) int {
	now := utcNow()
	// The Applications folder in the home folder is one of the sources, as are Claude Code's plugins, whose records
	// CLAUDE_CODE_PLUGIN_CACHE_DIR moves.
	home, err := homeFolder(env)
	if err != nil {
		return failure(err, stderr)
	}
	sources := collect.DefaultSources(home, env["CLAUDE_CODE_PLUGIN_CACHE_DIR"])
	return scanCommand(args, env, stdout, stderr, sources, now, feeds.DefaultEndpoints())
}

// scanCommand scans through sources at now, fetching the feeds at endpoints, and prints the summary line.
func scanCommand(args []string, env map[string]string, stdout, stderr io.Writer, sources collect.Sources, now time.Time,
	endpoints feeds.Endpoints) int {
	args, option, ok := dataDirOption(args)
	if !ok || len(args) > 0 {
		return failure(&store.UsageError{Message: usage}, stderr)
	}
	dataDir, err := store.DataDir(env, option)
	if err != nil {
		return failure(err, stderr)
	}
	home, err := homeFolder(env)
	if err != nil {
		return failure(err, stderr)
	}
	doc, err := scan.Run(dataDir, sources, now, endpoints)
	if err != nil {
		return failure(err, stderr)
	}
	fmt.Fprintln(stdout, report.SummaryLine(doc, home))
	return 0
}
