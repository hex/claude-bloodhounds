# claude-bloodhounds

A Claude Code plugin that keeps an eye on the security of the Mac it runs on. A read-only scan
collects the macOS patch state, the security settings, the sharing services, the open TCP ports,
the apps and the Homebrew packages. It joins them with the CISA Known Exploited Vulnerabilities
(KEV) catalog and FIRST's Exploit Prediction Scoring System (EPSS), and compares the result with the
last scan. When something is new, a note at session start brings it to Claude, which explains it and
upgrades the Homebrew formulae you name, only after you approve them.

Nothing on the Mac changes without your approval. The scan never uses sudo and never asks for a
password.

## Where it runs

| Where | What you get |
| --- | --- |
| Claude Code on your Mac | A note at session start when there are new findings, new KEV entries, or no recent scan; the `scan`, `brief` and `schedule` skills; a guard that blocks commands that switch off a protection. |
| launchd on your Mac | An optional daily scan at 09:00 and at login, as a LaunchAgent in your user account. |

It covers only the Mac it runs on.

## Install

You need macOS with `/usr/bin/python3` (the Command Line Tools provide it; the plugin uses its
standard library only). Homebrew is optional. Scanning formulae for advisories needs a Homebrew
with the `brew vulns` command; without it the report marks that part unknown.

The plugin is not in a marketplace yet. To try it from a clone:

```bash
git clone https://github.com/hex/claude-bloodhounds
claude --plugin-dir ./claude-bloodhounds
```

## First run

1. Run `/claude-bloodhounds:scan`. It takes about a minute, most of it in `softwareupdate` and
   `brew vulns`.
2. Run `/claude-bloodhounds:brief` to go through what it found.
3. Optionally, run `/claude-bloodhounds:schedule install` for a daily scan.

## Features

| Capability | Guide |
| --- | --- |
| Collect this Mac's state with read-only commands | [What the scan reads](#what-the-scan-reads) |
| Rate each finding, with KEV and EPSS for Homebrew advisories | [Findings and severity](#findings-and-severity) |
| Show what is new, resolved or suppressed since the last scan | [The diff and suppressions](#the-diff-and-suppressions) |
| List KEV entries added since the last scan, flagging names that appear on this Mac | [New in KEV](#new-in-kev) |
| Tell Claude at session start when there is something new | [The session-start note](#the-session-start-note) |
| Brief you and upgrade the formulae you approve | [The brief](#the-brief) |
| Scan every day without a session open | [The daily scan](#the-daily-scan) |
| Block commands that switch off FileVault, System Integrity Protection (SIP), Gatekeeper, profiles or a security agent | [The guard](#the-guard) |

[TESTING.md](TESTING.md) covers the unit checks and the end-to-end check on a real Mac.
[SECURITY.md](SECURITY.md) covers what the plugin trusts and what it does not.

### What the scan reads

| Section | Source |
| --- | --- |
| macOS version and build | `sw_vers` |
| Pending Apple updates | `softwareupdate --list` (needs the network) |
| FileVault, SIP, Gatekeeper, firewall, stealth mode | `fdesetup status`, `csrutil status`, `spctl --status`, `socketfilterfw --getglobalstate` and `--getstealthmode` |
| Mobile device management (MDM) enrollment and system extensions | `profiles status -type enrollment`, `systemextensionsctl list` |
| Remote Login, Screen Sharing, File Sharing | `launchctl print system/<label>`: loaded is on, "no such service" is off |
| Remote Management | Whether `/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd` exists; launchd keeps the agent alive only while it does |
| TCP ports in the listen state | `lsof -nP -iTCP -sTCP:LISTEN`, and each process's executable path from the kernel (`proc_pidpath`) |
| Apps | `Info.plist` of each `.app` in `/Applications` and `~/Applications`, one folder deep |
| Homebrew | `brew list --versions`, `brew outdated --json=v2 --greedy`, `brew vulns --json` |

`lsof` without root lists only your own processes, so ports that launchd opens for system services
are not in the port list; the sharing rows cover the ones that matter.

A command that fails or runs past its timeout leaves its section unknown and records the error. The
report shows unknown, never clean, and the findings that section produced in the last scan carry
forward, marked as not rechecked, instead of showing as resolved. The advisories of a formula that
`brew vulns` skipped, did not scan, or checked against Homebrew's current version because it could not
tell the installed one (`outdated_without_sbom`) carry forward the same way.

### Findings and severity

| Finding | Fingerprint | Severity |
| --- | --- | --- |
| A formula advisory whose CVE, by id or alias, is in KEV | `brew-vuln:<formula>:<advisory id>` | critical |
| FileVault, SIP or Gatekeeper off | `posture:filevault:off`, `posture:sip:off`, `posture:gatekeeper:off` | critical |
| A sharing service on | `sharing:remote_login`, `sharing:screen_sharing`, `sharing:remote_management`, `sharing:file_sharing` | high with the firewall off or unknown, medium with it on |
| A pending macOS update | `os-update:<title>` | high |
| Another pending Apple update, such as the Command Line Tools | `os-update:<title>` | medium |
| A formula advisory rated `HIGH` or `CRITICAL` with a fixed version | `brew-vuln:<formula>:<advisory id>` | high |
| A formula advisory rated `MEDIUM`, `MODERATE` or unrated, with a fixed version | same | medium |
| A formula advisory rated `LOW` with a fixed version, or any advisory with no fixed version | same | low |
| The firewall off | `posture:firewall:off` | medium |
| A process outside Apple's system folders that listens on every interface while the firewall is off or unknown | `listener:any:<port>:<process>` | medium |
| Outdated formulae and casks, in one finding | `brew-outdated` | info |
| `brew vulns` incomplete, or formulae it skipped | `coverage:brew-vulns-incomplete` | info |
| A check that failed | `coverage:collector:<check>` | info |
| No KEV catalog, cached or fetched | `coverage:kev-unavailable` | info |

A fixed version is a version number or an upstream fix commit, as the Open Source Vulnerabilities
database (OSV) lists them.

Apple's system folders are `/System/`, `/usr/bin/`, `/usr/sbin/`, `/usr/libexec/`, `/bin/`,
`/sbin/` and `/Library/Apple/`. The scan reads a process's executable from the kernel, not the
name it runs under, which a process can choose; a process whose executable it cannot read counts as
outside them. Stealth mode is in the report but is never a finding.
Fingerprints never hold a pid or a time, so the same problem keeps the same fingerprint from scan to
scan. The report ranks findings by severity, then KEV, then EPSS. Homebrew advisories have their own
section: one row per formula, with its version, its advisories by severity, the highest EPSS, whether
any is in KEV and the fix, and each formula's advisories fenced beneath the table. Each advisory
keeps its own fingerprint, so the diff stays exact.

The scan fetches the KEV catalog again when the cached copy is over 20 h old. When a fetch fails, it
uses the cached copy and the report gives its age; with no cache, the report says KEV status is
unknown. It fetches EPSS scores for the CVE ids in the findings, 100 per request, with the same
fallback to the last scores.

### The diff and suppressions

Each finding is new, unchanged or suppressed against the previous scan, and the report lists the
ones that resolved. To hide an accepted risk for a while, accept the brief's offer to suppress it, or
run:

```bash
BLOODHOUNDS_DATA_DIR=<data folder> <plugin folder>/bin/bloodhounds suppress sharing:remote_login --reason "used for backups" --days 30
```

The fingerprint must be in the last scan, and the days run from 1 to 365. The scan applies it, so the
session-start note stops counting the finding after the next scan. A suppressed finding stays
in the report under Suppressed, never counts as new, and comes back as new when the suppression
expires.

### New in KEV

Each scan lists the KEV entries CISA added since the previous scan saw the catalog (the first scan:
the last 7 days), with the vendor, the product and the CVE id. An entry is a possible match when a
word of its vendor or product, four letters or longer and not a generic word such as core, server or
app, is also a whole word of an app name, a bundle id or a formula name on this Mac. Apple's words are
in every Apple bundle id, so an Apple entry matches on its product alone: one that names macOS (or OS
X), Safari, WebKit, Xcode or Multiple Products is a possible match that says to compare with this
Mac's macOS version, its apps and pending updates; one that names an Apple app installed here matches
that app; one for iOS, iPadOS or watchOS alone is no match. A possible match is not a finding; the
brief checks the versions.

### The session-start note

At the start of every session a hook reads `findings.json`, in under 300 ms, and never scans.
It speaks only when there are new findings or new KEV entries, or when the last scan is over 26 h
old or missing. Claude then gets the counts, the new findings by fingerprint, with new Homebrew
advisories as one item per formula (`openssl@3 (5 advisories, high)`), the number of new KEV entries
with the ids of possible matches, and the report's path, in about 800 characters at most; past that
it says how many more the report has. Advisory text never goes into it.

### The brief

`/claude-bloodhounds:brief` reads the report (scanning first when the report is over 26 h old), explains the
new findings and KEV entries ranked by KEV, EPSS and exposure, and says which possible KEV matches are
real once it has checked the versions. It then offers, by name, the vulnerable formulae that
`brew outdated` lists, since upgrading any other formula changes nothing. It skips a pinned formula,
which `brew upgrade` leaves untouched, and names the pin. Each offer labels every advisory of the
formula: "fixed by the upgrade" when Homebrew's version is at or past the advisory's fixed version,
"not fixed by the upgrade" when it stays below it, and "fix unverified" when the advisory names only
a fix commit, a version that does not compare, or fixes on two or more release lines. A fixed version at
or below the installed one belongs to another release line and does not count. An advisory that
`brew vulns` found while checking Homebrew's version, because it could not tell the installed one, is
"not fixed by the upgrade": that version is the upgrade's target. The report's Homebrew
advisories table and the session-start note use the same labels. For the ones you pick it
first runs `brew upgrade --dry-run --formula <names>` and shows every formula that would change,
because Homebrew also upgrades outdated dependencies and dependents. Only after you approve that
whole set does it run `brew upgrade --formula <names>`, then it scans again and shows what changed. A
vulnerable formula Homebrew has no newer version of gets the fix "Homebrew has no newer version
yet". An advisory carried from an earlier scan whose formula is not outdated now asks for a recheck
once `brew vulns` checks that formula again, since an upgrade may have fixed it. It never runs `softwareupdate -i`, cask upgrades, sharing changes or sudo; it
prints those steps for you. On a Mac enrolled in MDM it says to ask IT before changing Remote Login,
Screen Sharing or Remote Management.

### The daily scan

`/claude-bloodhounds:schedule install` writes
`~/Library/LaunchAgents/com.github.hex.claude-bloodhounds.plist` and loads it with
`launchctl bootstrap gui/<uid>`. It scans at 09:00 and at login. The agent runs a copy of the
plugin's `bin` and `lib` kept in the data folder, because the plugin's own folder changes with
each version. The session-start hook replaces that copy when its files differ from the plugin's,
one session at a time, and `schedule install` repairs a copy that is incomplete. `runtime` in the
data folder is a link to the copy, and a refresh swaps it in one rename, so a refresh stopped
partway leaves the last whole copy in place and the next session start finishes the job. Running
install again changes nothing that is current. `schedule status` and `schedule uninstall` do what they say;
uninstall keeps the scan results. The scheduled scans write their output to
`~/Library/Logs/claude-bloodhounds/`.

## Uninstall

Remove the daily scan first, then the plugin:

1. Run `/claude-bloodhounds:schedule uninstall`.
2. Uninstall the plugin.

Uninstalling the plugin deletes its data folder, the daily scan's copy of the command-line tool with it, but
leaves the LaunchAgent loaded. Each run then fails, and `scan.err.log` names the two commands that
remove the agent: `launchctl bootout gui/<uid>/com.github.hex.claude-bloodhounds` and `rm` of its
file in `~/Library/LaunchAgents/`.

### The guard

A PreToolUse hook on Bash denies, with a reason, a command whose text names an action that:

- disables SIP (`csrutil disable`, `csrutil authenticated-root disable`),
- turns off Gatekeeper (`spctl --master-disable`, `--global-disable`) or the user's approval of
  kernel extensions (`spctl kext-consent disable`),
- turns off FileVault (`fdesetup disable`),
- removes configuration profiles (`profiles remove`, `-R`, `-D`),
- turns off the application firewall (`socketfilterfw --setglobalstate off`),
- unloads or kills a CrowdStrike, Jamf or JumpCloud agent (`launchctl bootout`, `unload`,
  `remove`, `disable` or `kill`, and `kill`, `pkill` or `killall`, with the agent's name
  within 200 characters after it), runs `falconctl unload` or `uninstall`, removes the Jamf
  framework (`jamf removeFramework`), or uninstalls a system extension
  (`systemextensionsctl uninstall`).

It matches text: it drops quotes, backquotes and backslashes, folds whitespace and letter case, and
looks for these phrases anywhere in the command. It also denies a harmless command that only
mentions one, such as `rg 'csrutil disable' .` or a commit message; run that one yourself in a
terminal. It misses a command assembled at run time. Every other command passes with no output.
[SECURITY.md](SECURITY.md) says what the guard can miss.

## The command line

`bin/bloodhounds` runs under `/usr/bin/python3 -I -S`. The skills call it by its full path with the
data folder set. In a terminal, run it by its full path with `BLOODHOUNDS_DATA_DIR` set to the
plugin's data folder.

| Command | What it does |
| --- | --- |
| `bloodhounds scan` | Collect, refresh KEV and EPSS, analyze, write the files below, print a summary line |
| `bloodhounds status` | Print the session-start note as JSON, or nothing |
| `bloodhounds suppress <fingerprint> --reason <text> --days <n>` | Suppress a finding |
| `bloodhounds schedule install`, `uninstall`, `status` | The daily scan |
| `bloodhounds guard` | The PreToolUse hook: reads the hook JSON on stdin |

Exit codes: 0 done, 1 a malformed state file or a launchctl failure, 2 usage or no data folder, 3
another scan holds the lock.

## Configuration

| Setting | Where |
| --- | --- |
| Data folder | `$CLAUDE_PLUGIN_DATA`, which Claude Code sets; `BLOODHOUNDS_DATA_DIR` overrides it. With neither set, every command except `guard` exits 2. |

The data folder holds:

| File | Written by |
| --- | --- |
| `snapshot.json` | the scan: everything it collected |
| `kev.json`, `epss.json` | the scan: the last good KEV catalog and EPSS scores |
| `findings.json`, `report.md` | the scan: the analysis, and the same as a report |
| `suppressions.json` | `bloodhounds suppress` |
| `scan.lock` | the scan, as a lock |
| `runtime` (a link to a `.runtime-*` folder), `runtime.lock` | `schedule install` and the session-start hook |

The scan reaches two hosts: the KEV catalog at `www.cisa.gov` and the EPSS API at `api.first.org`.
`brew vulns` queries OSV, the Open Source Vulnerabilities database, on its own.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| "no data folder" | Run it from Claude Code, or set `BLOODHOUNDS_DATA_DIR`. |
| "another scan is already running" | Wait for it. The lock is an flock on `scan.lock`, released when the scan's process exits, so it never goes stale. |
| A section reads unknown | The Coverage section of `report.md` gives the command's error. `softwareupdate` needs the network. |
| `coverage:brew-vulns-incomplete` lists formulae from taps | `brew vulns` skips formulae from untrusted taps until you run `brew trust` on them. |
| A scheduled scan did not run | The error is in `~/Library/Logs/claude-bloodhounds/scan.err.log`; `/claude-bloodhounds:schedule status` says whether launchd has the agent loaded. |
| "is not a schema 2 file" | Another version of claude-bloodhounds wrote `findings.json`. Delete it and scan again; the next scan starts over and reports everything as new. |
