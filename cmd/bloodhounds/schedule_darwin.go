// ABOUTME: Connects the schedule CLI to the macOS scheduler with this process's paths.
// ABOUTME: Parsing and output stay in the CLI while the Manager owns the agent and runtime lock.

package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"claude-bloodhounds/internal/schedule"
	"claude-bloodhounds/internal/store"
)

// Standalone status tests link in a fake executable so a regression cannot call launchd.
var scheduleLaunchctlPath = "/bin/launchctl"

func localSchedule(env map[string]string) (schedule.Manager, error) {
	home, err := homeFolder(env)
	if err != nil {
		return schedule.Manager{}, err
	}
	executable, err := os.Executable()
	if err != nil {
		return schedule.Manager{}, err
	}
	return schedule.Manager{Executable: executable, Launchctl: scheduleLaunchctlPath, Home: home, Label: schedule.Label, UID: os.Getuid(), Sleep: time.Sleep}, nil
}

func scheduleCommand(args []string, env map[string]string, stdout, stderr io.Writer) int {
	m, err := localSchedule(env)
	if err != nil {
		return failure(err, stderr)
	}
	return scheduleAction(args, env, stdout, stderr, m)
}

func scheduleAction(args []string, env map[string]string, stdout, stderr io.Writer, m schedule.Manager) int {
	args, option, ok := dataDirOption(args)
	if !ok || len(args) == 0 {
		return failure(&store.UsageError{Message: usage}, stderr)
	}
	action, root := args[0], ""
	switch action {
	case "install":
		switch {
		case len(args) == 3 && args[1] == "--plugin-root" && !strings.HasPrefix(args[2], "-"):
			root = args[2]
		case len(args) == 2 && strings.HasPrefix(args[1], "--plugin-root="):
			root, _ = strings.CutPrefix(args[1], "--plugin-root=")
		}
		if root == "" {
			return failure(&store.UsageError{Message: usage}, stderr)
		}
	case "status", "uninstall":
		if len(args) != 1 {
			return failure(&store.UsageError{Message: usage}, stderr)
		}
	default:
		return failure(&store.UsageError{Message: usage}, stderr)
	}
	data := store.ConfiguredDataDir(env, option)
	var err error
	if action != "uninstall" {
		data, err = store.DataDir(env, option)
		if err != nil {
			return failure(err, stderr)
		}
	}
	var message string
	switch action {
	case "install":
		message, err = m.Install(data, root)
	case "status":
		message, err = m.Status(data, env["CLAUDE_PLUGIN_ROOT"])
	case "uninstall":
		message, err = m.Uninstall(data)
	}
	if message != "" {
		fmt.Fprintln(stdout, "bloodhounds: "+message)
	}
	if err != nil {
		return failure(err, stderr)
	}
	return 0
}
