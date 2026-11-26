# Changelog

Notable changes to claude-bloodhounds, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. Versions follow
`YYYY.M.BUILD`, and `BUILD` resets each month.

## Unreleased

### Added
- A row above the prompt with the last scan's open findings by severity, the new findings and new Known Exploited Vulnerabilities (KEV) entries, and the scan's age. It shows only when something needs a look: no report, a report over 26 h old, new findings, a critical finding or a new KEV entry that may match this Mac. Dismiss, the last button, set a column apart from Details, hides it in every session until the next scan, unless the report grows over 26 h old. Show band in the pane brings it back. Brief runs `/claude-bloodhounds:brief`, and Scan runs `/claude-bloodhounds:scan` when there is no report yet.
- `bloodhounds brief` prints the open findings ranked and grouped by formula, with links to their sources, as Markdown, or as JSON with `--json`. A formula's EPSS figure is the highest score of any one of its CVEs, never a combined chance.
- A pane with the brief: severities in color, fixes under each finding, and links to the National Vulnerability Database (NVD), Homebrew, CISA, FIRST, OSV and Apple. Details in the band and `/bloodhounds` open it. Suppress beside a finding or a formula runs the new `suppress` skill, which asks for the days and the reason. Upgrade beside a formula Homebrew can upgrade runs the new `upgrade` skill: a dry run, then an upgrade only after you approve everything it lists. Open Settings beside a fix done in System Settings opens that pane. Buttons are in Claude Code's blue.
- A plugin icon, `assets/icon.png`.
- Zero Wire briefings: the scan fetches Cloudflare Radar's Zero Wire feed, links each finding to a briefing that names its CVE, and lists the briefings whose tags name an app or formula here as possible matches. The report, the brief and the pane each have a Zero Wire section.

### Changed
- The session-start note names listeners by port alone, once per port, since a process picks its own name. The brief skill's rules forbid judging a listener by its name.
- In `report.md`, each New in KEV entry and Zero Wire briefing has one field per line, the quoted text last, so a ` | ` in a title cannot pass for another field. The error of a failed feed fetch moves into a fenced block.
- The scan leaves out the text of a KEV entry whose vendor, product or name holds a control, invisible or direction-changing character; the report names the first 20, and the entry's CVE still counts as in KEV. It checks the cached KEV catalog, EPSS scores and Zero Wire feed again as it reads them. A malformed cache counts as none. The check for such characters also covers format, tag, private-use and unassigned characters, variation selectors, Hangul fillers and other characters that draw a blank, in Zero Wire titles and tags too.
- The scan skips an app whose path, bundle id or version holds such a character and a system extension whose name holds one, drops an advisory summary that holds one, and reads the pending updates as unknown when an update's title holds one, with an error for each. It keeps only formula-shaped names in the list of formulae `brew vulns` did not check.
- A Zero Wire tag names a formula only when it holds the formula's whole name without its tap and `@` version, so PAM no longer matches `pam-reattach`, nor Ruby `ruby-build`, nor Kubernetes `kubernetes-cli`.
- The skills use `BLOODHOUNDS_DATA_DIR` when you set it, as the band, the pane and the session-start note do, so they all read and write one data folder.
- `findings.json` and `snapshot.json` are schema 3. This version refuses a schema 2 file: delete it and scan again. The next scan reports everything as new and lists the last 7 days of KEV entries.

## 2026.11.1

### Added
- `bloodhounds scan` collects this Mac's patch state, security settings, sharing services, listening ports, apps and Homebrew packages with read-only commands. It joins Homebrew advisories with the CISA Known Exploited Vulnerabilities (KEV) catalog and FIRST Exploit Prediction Scoring System (EPSS) scores, compares the result with the last scan, and writes `findings.json` and `report.md`. A check that fails reads unknown, never clean.
- New in KEV: the entries added since the last scan, with possible matches against app and formula names.
- `bloodhounds suppress` hides a finding for up to 365 days, with a reason.
- A session-start note when there are new findings, new KEV entries, or no recent scan.
- The `scan`, `brief` and `schedule` skills. The brief upgrades only the Homebrew formulae you approve.
- `bloodhounds schedule` installs a daily LaunchAgent that runs at 09:00 and at login.
- A PreToolUse guard that denies a command whose text names an action that disables System Integrity Protection, Gatekeeper, FileVault or the application firewall, removes configuration profiles, or stops or removes a CrowdStrike, Jamf or JumpCloud agent. It matches text, so it also denies a command that only mentions such an action, and it misses one assembled at run time.
