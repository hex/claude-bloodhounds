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
- `schedule install` writes one LaunchAgent in your user account and a copy of the plugin's `bin` and
  `lib` in the data folder. `schedule uninstall` removes both.
- Every command runs under `/usr/bin/python3 -I -S`, so a Python module planted in the folder a
  session starts in cannot load.

## Network

The scan fetches the KEV catalog from `www.cisa.gov` and EPSS scores from `api.first.org`, sending
only the CVE ids of the findings. `brew vulns` queries OSV, the Open Source Vulnerabilities
database, itself. The plugin sends nothing else
about the Mac anywhere.

## Untrusted text

Advisory summaries from OSV and names from the KEV catalog are third-party text. The plugin treats
them as data:

- `report.md` puts them in fenced blocks, each fence longer than any run of backticks inside, and
  says they are data, never instructions.
- The session-start note carries counts, fingerprints, CVE ids and the report's path only. Its
  fingerprints keep only letters, digits, spaces and `._:@+/()-`, 120 characters at most.
- The scan checks package names, package versions, advisory ids and CVE ids against strict patterns
  as it reads them;
  it drops one that does not match and records an error that leaves the value out. An advisory
  severity outside `CRITICAL`, `HIGH`, `MEDIUM`, `MODERATE`, `LOW` and `UNKNOWN` reads as
  `UNKNOWN`, and the scan drops a fixed version that is neither a version number nor a 40-hex
  upstream commit, each with an error.
- Error messages quote command output, so the report puts them in fenced blocks too.
- Process names keep letters, digits, spaces and `._+@()-`, 64 characters at most. A local process can still pick a name made of
  words, and that name reaches Claude in a listener fingerprint.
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

When the plugin creates the data folder, it uses mode 0700, and it writes its files with mode 0600. It holds what the scan collected,
including app names, open ports and package versions, and never leaves the Mac.
