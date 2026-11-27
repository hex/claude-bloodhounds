// ABOUTME: The scan command: scans this Mac into the data folder and prints the one-line summary the scan skill reads.
// ABOUTME: run calls it with this Mac's commands, the clock and the real feeds; tests pass a fake Mac and a transport.

//go:build darwin

package main

import (
	"fmt"
	"io"
	"os/user"
	"strings"
	"time"

	"claude-bloodhounds/internal/collect"
	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/report"
	"claude-bloodhounds/internal/scan"
	"claude-bloodhounds/internal/store"
)

func scanThisMac(args []string, env map[string]string, stdout, stderr io.Writer) int {
	now := time.Now().UTC().Truncate(time.Second)
	// The Applications folder in the home folder is one of the sources.
	home, err := homeFolder(env)
	if err != nil {
		return failure(err, stderr)
	}
	return scanCommand(args, env, stdout, stderr, collect.DefaultSources(home), now, feeds.DefaultEndpoints())
}

// scanCommand scans through sources at now, fetching the feeds at endpoints, and prints the summary line.
func scanCommand(args []string, env map[string]string, stdout, stderr io.Writer, sources collect.Sources, now time.Time,
	endpoints feeds.Endpoints) int {
	if len(args) > 0 {
		return failure(&store.UsageError{Message: usage}, stderr)
	}
	dataDir, err := store.DataDir(env)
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

// homeFolder is the home folder as Python's os.path.expanduser("~") finds it: HOME when it is set, even empty, else the
// user database's entry, without a trailing slash, or "/" when nothing is left.
func homeFolder(env map[string]string) (string, error) {
	home, set := env["HOME"]
	if !set {
		account, err := user.Current()
		if err != nil {
			return "", fmt.Errorf("cannot find the home folder: HOME is not set and the user database gave: %w", err)
		}
		home = account.HomeDir
	}
	if home = strings.TrimRight(home, "/"); home == "" {
		return "/", nil
	}
	return home, nil
}
