# Changelog

This file lists the notable changes to claude-bloodhounds. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
`YYYY.M.BUILD`, where `BUILD` resets each month.

## 2026.11.1

### Added
- `bloodhounds scan` collects this Mac's patch state, security settings, sharing services, listening ports, apps and Homebrew packages with read-only commands, joins Homebrew advisories with the CISA KEV catalog and FIRST EPSS scores, compares the result with the last scan, and writes `findings.json` and `report.md`. A check that fails reads unknown, never clean.
- New in KEV: the entries added since the last scan, with possible matches against app and formula names.
- `bloodhounds suppress` hides a finding for up to 365 days, with a reason.
- A session-start note when there are new findings, new KEV entries, or no recent scan.
- The `scan`, `brief` and `schedule` skills. The brief upgrades only the Homebrew formulae you approve.
- `bloodhounds schedule` installs a daily LaunchAgent at 09:00 and at login.
- A PreToolUse guard that denies commands that disable System Integrity Protection, Gatekeeper, FileVault or the application firewall, remove configuration profiles, or stop or remove a CrowdStrike, Jamf or JumpCloud agent. It reads commands as the shell does, past wrappers and inside `bash -c` strings.
