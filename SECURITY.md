# Security

Report a vulnerability privately through [GitHub's advisory form](https://github.com/hex/claude-bloodhounds/security/advisories/new). Don't open a public issue for it.

Fixes land in the latest release only. Expect a reply within a week.

## What the plugin does to your Mac

- The scan runs read-only commands, listed in the README, with no sudo and no password prompt.
  Each runs in its own process group with a timeout; the scan kills the group when one overruns.
- The only command the plugin's skills run that changes the Mac is `brew upgrade --formula <names>`,
  for the formulae you pick in the brief, and only after you approve every formula its dry run lists:
  Homebrew also upgrades the outdated dependencies and dependents of the names it gets. For macOS updates, casks, sharing and firewall changes, the
  brief prints the steps for you to take.
- `schedule install` writes one LaunchAgent in your user account, a copy of the plugin's `bin` and
  `lib` in the data folder, and a logs folder in `~/Library/Logs/claude-bloodhounds/`.
  `schedule uninstall` removes all three.
- Every command runs under `/usr/bin/python3 -I -S`, so a Python module planted in the folder a
  session starts in cannot load.

## Network

The scan fetches the KEV catalog from `www.cisa.gov` and EPSS scores from `api.first.org`, sending
only the CVE ids of the findings. `brew vulns` queries OSV, the Open Source Vulnerabilities
database, itself. The plugin itself sends nothing else about the Mac anywhere.

## What reaches the model provider

Everything Claude reads goes to the model provider your Claude Code uses, with the rest of the
conversation.

- At every session start, when there is something new, the session-start note puts into Claude's
  context the counts of findings by severity and the new findings by fingerprint. Fingerprints name
  formulae and advisory ids, macOS update titles, ports and the names of processes listening on
  them. New Homebrew advisories go in as formula names with counts, and new KEV entries as a count
  with the ids of possible matches. It writes the report's path with your home folder as `~`, so
  the note does not carry your user name.
- When you run the `scan`, `brief` or `schedule` skills, Claude reads their output, and the brief
  reads `findings.json`, `report.md` and `snapshot.json`: app names and versions, Homebrew
  packages, ports and process names, security settings and pending updates.

## Untrusted text

Advisory summaries from OSV and names from the KEV catalog are third-party text. The plugin treats
them as data:

- `report.md` puts them in fenced blocks, each fence longer than any run of backticks inside, and
  says they are data, never instructions.
- The session-start note carries counts, fingerprints, formula names, KEV ids and the report's path
  only. Its fingerprints and names keep only letters, digits, spaces and `._:@+/()-`, 120
  characters at most.
- The scan checks package names, package versions, advisory ids and CVE ids against strict patterns
  as it reads them; it drops one that does not match and records an error that leaves the value out. An advisory
  severity outside `CRITICAL`, `HIGH`, `MEDIUM`, `MODERATE`, `LOW` and `UNKNOWN` reads as
  `UNKNOWN`, and the scan drops a fixed version that is neither a version number nor a 40-hex
  upstream commit, each with an error.
- Error messages quote command output, so the report puts them in fenced blocks too.
- Process names keep letters, digits, spaces and `._+@()-`, 64 characters at most. A local process
  can still pick a name made of words, and that name reaches Claude in a listener fingerprint.
- Whether a listening process is Apple's comes from its executable's path as the kernel reports it
  (`proc_pidpath`), never from the name or argv[0] it runs under, which it can choose. A process
  whose path the scan cannot read counts as not Apple's.
- The scan rejects a malformed or empty KEV catalog whole, including one with a date that is not a
  real calendar date, and keeps the last good one.

## The guard's limits

The PreToolUse guard is a guardrail against a mistaken command, not a sandbox. It matches a command
word at the start of a command: the start of the line, after `;`, `&`, `|`, `(`, a backtick, `$(` or a
quote, past `sudo`, `env`, `exec`, `nohup`, `command`, `time`, `nice` and `VAR=value` prefixes.

- Because a quote counts as a start, the guard denies `bash -c 'csrutil disable'`, and also a commit
  message that starts with one of the denied commands, such as `git commit -m "csrutil disable notes"`.
- A command assembled at run time, from variables, `eval` or an encoded string, gets past it.
- It only gets Bash tool calls in Claude Code sessions with the plugin enabled.

## Local data

The data folder holds what the scan collected, including app names, open ports and package versions,
and never leaves the Mac. Every command sets it to mode 0700 and writes its files with mode 0600.
The daily scan runs the copy of the plugin's code in it, so a command refuses a data folder that
belongs to another user and exits 2.
