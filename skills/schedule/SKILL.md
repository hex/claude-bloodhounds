---
name: schedule
description: Install, remove or check the daily claude-bloodhounds scan, a LaunchAgent that scans this Mac at 09:00 and at login. Use when the user asks to schedule, automate, stop or check the daily security scan.
---

# Schedule

The schedule is a per-user LaunchAgent, `~/Library/LaunchAgents/com.github.hex.claude-bloodhounds.plist`.
It runs a copy of the command-line tool kept in the plugin's data folder, because the plugin's own folder changes
with every version; the session-start hook refreshes that copy when the plugin updates. It needs no
sudo.

Pick the action from the user's request, run it, and report the line it prints.

```bash
BLOODHOUNDS_DATA_DIR="${CLAUDE_PLUGIN_DATA}" /usr/bin/python3 -I -S "${CLAUDE_PLUGIN_ROOT}/bin/bloodhounds" schedule install     # write the agent and load it; it scans once right away
BLOODHOUNDS_DATA_DIR="${CLAUDE_PLUGIN_DATA}" /usr/bin/python3 -I -S "${CLAUDE_PLUGIN_ROOT}/bin/bloodhounds" schedule status      # installed or not, loaded or not, the copy's version
BLOODHOUNDS_DATA_DIR="${CLAUDE_PLUGIN_DATA}" /usr/bin/python3 -I -S "${CLAUDE_PLUGIN_ROOT}/bin/bloodhounds" schedule uninstall   # unload and remove the agent and the copy; results stay
```

- `install` is safe to run again: it rewrites nothing that is already current.
- The agent runs at 09:00 every day and at each login. A Mac that sleeps through 09:00 scans when it
  wakes.
- Scan output goes to the `logs` folder that `status` names. A failed scheduled scan shows there.
- Removing the schedule keeps findings.json, report.md and suppressions.json.
