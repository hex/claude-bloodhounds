---
name: schedule
description: Install, remove or check the daily claude-bloodhounds scan, a LaunchAgent that scans this Mac at 09:00 and at login. Use when the user asks to schedule, automate, stop or check the daily security scan.
---

# Schedule

The schedule is a per-user LaunchAgent, `~/Library/LaunchAgents/com.github.hex.claude-bloodhounds.plist`.
It runs a copy of the command-line tool at
`~/Library/Application Support/claude-bloodhounds/runtime/bloodhounds`, because the plugin's own folder changes
with every version; the session-start hook refreshes that copy when its bytes differ from the plugin's, in a
session of the install that ran `schedule install`.
It needs no sudo.

Pick the action from the user's request, run it, and report the line it prints.

```bash
"${CLAUDE_PLUGIN_ROOT}/bin/bloodhounds" schedule install --plugin-root "${CLAUDE_PLUGIN_ROOT}" --data-dir "${CLAUDE_PLUGIN_DATA}"   # write the agent and load it; it scans once right away
"${CLAUDE_PLUGIN_ROOT}/bin/bloodhounds" schedule status --data-dir "${CLAUDE_PLUGIN_DATA}"      # installed or not, loaded or not, whether the copy is current
"${CLAUDE_PLUGIN_ROOT}/bin/bloodhounds" schedule uninstall --data-dir "${CLAUDE_PLUGIN_DATA}"   # unload and remove the agent, the copy and the logs; results stay
```

- `install` is safe to run again: it rewrites nothing that is already current.
- The agent runs at 09:00 every day and at each login. A Mac that sleeps through 09:00 scans when it
  wakes.
- Scan output goes to `~/Library/Logs/claude-bloodhounds/`, the logs folder `status` names. A failed
  scheduled scan shows there.
- Removing the schedule keeps findings.json, report.md and suppressions.json.
- When the user means to uninstall the plugin, run `schedule uninstall` first. Uninstalling the
  plugin leaves the agent and its copy in place. Once Claude Code no longer lists the plugin, each
  run skips its scan and logs the `launchctl bootout` and `rm` commands that remove it; reinstalling
  the plugin makes it scan again. An agent the Python version installed logs its "copy is missing"
  line instead.
