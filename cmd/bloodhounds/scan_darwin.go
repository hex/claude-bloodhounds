// ABOUTME: The scan command: scans this Mac into the data folder and prints the one-line summary the scan skill reads.
// ABOUTME: run calls it with this Mac's commands, the clock and the real feeds; tests pass a fake Mac and a transport.

//go:build darwin

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"claude-bloodhounds/internal/collect"
	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/report"
	"claude-bloodhounds/internal/scan"
	"claude-bloodhounds/internal/schedule"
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
	if slices.Contains(args, "--scheduled") {
		executable, err := os.Executable()
		if err != nil {
			return failure(&store.UsageError{Message: fmt.Sprintf("claude-bloodhounds: cannot identify the daily scan executable: %v", err)}, stderr)
		}
		return scanScheduled(args, executable, sources.Launchctl.Argv[0], home, os.Getuid(),
			stdout, stderr, sources, now, feeds.DefaultEndpoints())
	}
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
	return scanData(dataDir, home, stdout, stderr, sources, now, endpoints)
}

// scanScheduled checks the runtime copy and install record before creating or securing the explicit data folder.
func scanScheduled(args []string, executable, launchctlPath, home string, uid int, stdout, stderr io.Writer,
	sources collect.Sources, now time.Time, endpoints feeds.Endpoints) int {
	option, record, ok := scheduledOptions(args)
	if !ok {
		return failure(&store.UsageError{Message: usage}, stderr)
	}
	copyPath := schedule.RuntimePath(home)
	runtimeFolder, folderErr := filepath.EvalSymlinks(filepath.Dir(copyPath))
	resolved, execErr := filepath.EvalSymlinks(executable)
	// Resolve the directory and the executable, but do not let a link in place of the copy authorize another binary.
	if folderErr != nil || execErr != nil || resolved != filepath.Join(runtimeFolder, filepath.Base(copyPath)) {
		return failure(&store.UsageError{Message: "claude-bloodhounds: scan --scheduled must run from " + copyPath + "."}, stderr)
	}
	if state, reason := schedule.CheckInstall(home, record); state != schedule.Listed {
		fmt.Fprintln(stderr, schedule.IdleMessage(home, uid, reason))
		return 0
	}
	dataDir, err := store.DataDir(nil, option)
	if err != nil {
		return failure(err, stderr)
	}
	sources.Launchctl.Argv = []string{launchctlPath}
	return scanData(dataDir, home, stdout, stderr, sources, now, endpoints)
}

// scheduledOptions reads all scheduled flags in one pass so a missing value cannot absorb a later flag.
func scheduledOptions(args []string) (dataDir string, record schedule.InstallRecord, ok bool) {
	scheduled := false
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--scheduled" && !scheduled {
			scheduled = true
			continue
		}
		name, value, joined := strings.Cut(arg, "=")
		var field *string
		switch name {
		case "--data-dir":
			field = &dataDir
		case "--installed-as":
			field = &record.Path
		case "--plugin-id":
			field = &record.PluginID
		default:
			return "", schedule.InstallRecord{}, false
		}
		if !joined {
			if len(args) == 0 || strings.HasPrefix(args[0], "-") {
				return "", schedule.InstallRecord{}, false
			}
			value, args = args[0], args[1:]
		}
		if value == "" || *field != "" {
			return "", schedule.InstallRecord{}, false
		}
		*field = value
	}
	return dataDir, record, scheduled && dataDir != "" && filepath.IsAbs(record.Path)
}

func scanData(dataDir, home string, stdout, stderr io.Writer, sources collect.Sources, now time.Time,
	endpoints feeds.Endpoints) int {
	doc, err := scan.Run(dataDir, sources, now, endpoints)
	if err != nil {
		return failure(err, stderr)
	}
	fmt.Fprintln(stdout, report.SummaryLine(doc, home))
	return 0
}
