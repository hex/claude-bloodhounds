// ABOUTME: This Mac's commands for the collectors, with the arguments and timeouts they run with, and its architecture.
// ABOUTME: Tests keep every argument list and timeout and replace only each command's path.

//go:build darwin

package collect

import (
	"fmt"
	"syscall"
	"time"

	"claude-bloodhounds/internal/run"
	"claude-bloodhounds/internal/store"
)

// ardFlag exists while Remote Management is on: launchd keeps its agent alive only while this file exists.
const ardFlag = "/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd"

const firewallTool = "/usr/libexec/ApplicationFirewall/socketfilterfw"

func tool(timeout time.Duration, argv ...string) run.Tool {
	return run.Tool{Argv: argv, Timeout: timeout}
}

// DefaultSources are the commands a scan runs on this Mac, the Applications folders it lists, the system's and the one
// in home, and the home folder and plugins root the plugins collector reads, the root moved to cacheDir, the value of
// CLAUDE_CODE_PLUGIN_CACHE_DIR, when that is not empty. Homebrew is the first brew of /opt/homebrew and /usr/local that
// this user may run.
func DefaultSources(home, cacheDir string) Sources {
	const usual = 30 * time.Second
	sources := Sources{
		SwVers:           tool(usual, "/usr/bin/sw_vers"),
		SoftwareUpdate:   tool(180*time.Second, "/usr/sbin/softwareupdate", "--list"),
		FileVault:        tool(usual, "/usr/bin/fdesetup", "status"),
		SIP:              tool(usual, "/usr/bin/csrutil", "status"),
		Gatekeeper:       tool(usual, "/usr/sbin/spctl", "--status"),
		Firewall:         tool(usual, firewallTool, "--getglobalstate"),
		Stealth:          tool(usual, firewallTool, "--getstealthmode"),
		Profiles:         tool(usual, "/usr/bin/profiles", "status", "-type", "enrollment"),
		SystemExtensions: tool(usual, "/usr/bin/systemextensionsctl", "list"),
		Launchctl:        tool(usual, "/bin/launchctl"),
		Lsof:             tool(usual, "/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn", "+c", "0"),
		AppDirs:          []string{"/Applications", store.Join(home, "Applications")},
		ARDFlag:          ardFlag,
		Home:             home,
		PluginsRoot:      PluginsRoot(home, cacheDir),
	}
	for _, path := range []string{"/opt/homebrew/bin/brew", "/usr/local/bin/brew"} {
		if syscall.Access(path, 1) == nil {
			brew := tool(600*time.Second, path)
			sources.Brew = &brew
			break
		}
	}
	return sources
}

// arch is the machine's architecture as uname(3) names it, such as arm64 or x86_64.
func arch() (string, error) {
	machine, err := syscall.Sysctl("hw.machine")
	if err != nil {
		return "", fmt.Errorf("cannot read the sysctl hw.machine: %w", err)
	}
	return machine, nil
}
