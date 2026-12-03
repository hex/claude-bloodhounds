# Changelog

Notable changes to claude-bloodhounds, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. Versions follow
`YYYY.M.BUILD`, and `BUILD` resets each month.

## Unreleased

### Added
- Zero Wire formula checks: for each formula a Zero Wire briefing's tags name, the scan checks the installed version against the briefing's CVE ids in OSV's Bitnami version ranges, from `api.osv.dev`, and says fixed, affected or unverified with the reason. An affected check is a finding, `zero-wire:<CVE id>:<formula>`, critical when the CVE is in KEV, with Homebrew's upgrade as its fix. It resolves only when a check says fixed, you uninstall the formula or Homebrew is gone; any other scan carries it, whatever the installed version. The report, the brief, `brief --json` and the pane show each check, and name OSV's Bitnami record as the source of a fixed verdict; the report's Coverage says how OSV stood. The scan keeps the records in `osv.json` for 20 h, and a verdict from an older kept record, used only when its fetch got no answer or a server error, states that record's age, asks about 30 CVE ids a scan at most, and gives up after 60 s. `findings.json` gains `osv` and `zero_wire.briefings[].checks`, and stays schema 3: a file without them reads as having no checks. `brief --json` gains each briefing's `checks` and `possible_match`, the apps and formulae its tags name that no check covers, and stays version 2. `brief` refuses a `findings.json` check with a verdict or reason no scan writes, or with no `record_age_hours`. A malformed `osv.json` shows in the report's Coverage on the next scan that looks up OSV, which rewrites the file, and an OSV error names only the id the scan asked for.

### Changed
- The row above the prompt also shows when the scan could not run one of its checks, such as the list of installed Homebrew packages, and says how many failed. Before, such a scan left the row hidden unless something else needed a look, so part of the report could be unknown with nothing above the prompt to say so. A suppressed failure, and a `brew vulns` run that skipped formulae from untrusted taps, leave it hidden.

## 2026.11.3

The plugin itself is the same as 2026.11.2: this release adds a README banner and an end-to-end test, and splits the README.

### Added
- An animated banner at the top of the README, `assets/banner.svg`: Claude Code opens the bloodhounds pane on a made-up Mac, scrolls to a Homebrew advisory in the KEV catalog, and the hound turns its head down to it and growls. `assets/capture/` builds it from real captures of the plugin over a made-up data folder, and `go run ./assets/capture/banner` writes the same file every time. A test fails if the banner or the captures hold an IP address, a host name, a home path, an email or a word from your name, user name or host.
- An end-to-end test, `e2e/` behind the `e2e` build tag: two real scans with a built binary, then ten `status` runs that each finish under 300 ms. `TESTING.md` says how to run it, also on an Intel Mac.

### Changed
- The README covers what the plugin does, installing it, the first run and uninstalling it. Everything else it said moved to `docs/REFERENCE.md`, and its example band shows made-up data.

## 2026.11.2

`bloodhounds` rewritten in Go. The hooks, skills and band run the binary at `bin/bloodhounds`, which in the repo stays the Python launcher until the release build puts the Go binary there. The Go build writes the same files and prints the same output as the Python version, apart from the changes below.

### Added
- A row above the prompt with the last scan's open findings by severity, the new findings and new Known Exploited Vulnerabilities (KEV) entries, and the scan's age. It shows only when something needs a look: no report, a report over 26 h old, new findings, a critical finding or a new KEV entry that may match this Mac. Dismiss, the last button, set a column apart from Details, hides it in every session until the next scan, unless the report grows over 26 h old; Scan then takes its place. Show band in the pane brings it back. Brief runs `/claude-bloodhounds:brief`, and Scan runs `/claude-bloodhounds:scan` when there is no report yet or the report is over 26 h old. A stale report gets no Scan when `bloodhounds` refuses the data folder.
- `bloodhounds brief` prints the open findings ranked and grouped by formula, with links to their sources, as Markdown, or as JSON with `--json`. A formula's EPSS figure is the highest score of any one of its CVEs, never a combined chance.
- A pane with the brief: severities in color, fixes under each finding, and links to the National Vulnerability Database (NVD), Homebrew, CISA, FIRST, OSV and Apple. Details in the band and `/bloodhounds` open it. Suppress beside a finding or a formula runs the new `suppress` skill, which asks for the days and the reason. Upgrade beside a formula Homebrew can upgrade runs the new `upgrade` skill: a dry run, then an upgrade only after you approve everything it lists. Open Settings beside a fix done in System Settings opens that pane. Buttons are in Claude Code's blue.
- A plugin icon, `assets/icon.png`.
- Zero Wire briefings: the scan fetches Cloudflare Radar's Zero Wire feed, links each finding to a briefing that names its CVE, and lists the briefings whose tags name an app or formula here as possible matches. The report, the brief and the pane each have a Zero Wire section.
- `schedule install`, `schedule status` and `schedule uninstall` in Go. The daily scan runs one copy of the binary at `~/Library/Application Support/claude-bloodhounds/runtime/bloodhounds`, outside the data folder, and `schedule install` takes over an agent the Python version installed. Once Claude Code no longer lists the plugin, the daily scan skips its scan and logs the commands that remove it; reinstalling the plugin makes it scan again. `schedule install` needs `--plugin-root`, which the schedule skill passes.
- The plugin needs no Python: it runs a universal binary for macOS 15 and later, on Apple silicon and Intel. To run it from a clone, build it with `scripts/build.sh` and load `build/plugin/`.
- The band says the guard and the session note are off when `bin/bloodhounds` is missing or does not start, in place of "no scan yet". At session start it runs `bloodhounds data-dir`, and a run that cannot start, ends in silence, ends with a code other than 0, 1 or 2, or ends with 1 or 2 and a line that does not come from `bloodhounds` counts as one that does not start. A run still going after 10 s counts as neither.
- `--data-dir DIR` on `scan`, `status`, `brief`, `suppress`, `data-dir` and the three `schedule` actions names the data folder when `BLOODHOUNDS_DATA_DIR` is unset, ahead of `CLAUDE_PLUGIN_DATA`. `bloodhounds data-dir` prints the folder those commands use, after creating it.
- `report.md` has a Claude Code plugins section after Machine state. It lists each plugin that runs code on its own (hooks, mods, MCP servers, language servers, monitors or a command source) or might, when it can't tell what the plugin runs, each plugin from a marketplace other than the official ones, and each plugin that `blocklist.json` names. Plugins in `~/.claude/skills` come from no marketplace, so it lists every one. It reads only Claude Code's plugin, marketplace and blocklist files and the plugins in `~/.claude/skills`. It reads no settings, so a plugin it lists may be one you have turned off. It counts the plugins synced from claude.ai and doesn't inspect them. It offers no fix and checks for no updates.

### Changed
- The session-start note names listeners by port alone, once per port, since a process picks its own name. The brief skill's rules forbid judging a listener by its name.
- In `report.md`, each New in KEV entry and Zero Wire briefing has one field per line, the quoted text last, so a ` | ` in a title cannot pass for another field. The error of a failed feed fetch moves into a fenced block.
- The scan leaves out the text of a KEV entry whose vendor, product or name holds a control, invisible or direction-changing character; the report names the first 20, and the entry's CVE still counts as in KEV. It checks the cached KEV catalog, EPSS scores and Zero Wire feed again as it reads them. A malformed cache counts as none. The check for such characters also covers format, tag, private-use and unassigned characters, variation selectors, Hangul fillers and other characters that draw a blank, in Zero Wire titles and tags too.
- The scan skips an app whose path, bundle id or version holds such a character and a system extension whose name holds one, drops an advisory summary that holds one, and reads the pending updates as unknown when an update's title holds one, with an error for each. It keeps only formula-shaped names in the list of formulae `brew vulns` did not check.
- A Zero Wire tag names a formula only when it holds the formula's whole name without its tap and `@` version, so PAM no longer matches `pam-reattach`, nor Ruby `ruby-build`, nor Kubernetes `kubernetes-cli`.
- The skills use `BLOODHOUNDS_DATA_DIR` when you set it, as the band, the pane and the session-start note do, so they all read and write one data folder.
- `findings.json` and `snapshot.json` are schema 3. This version refuses a schema 2 file: delete it and scan again. The next scan reports everything as new and lists the last 7 days of KEV entries.
- The skills find the data folder with `bloodhounds data-dir` in place of a shell expansion, and stop when it refuses the folder. The suppress skill may run it besides `suppress`.
- `report.md` has one more section, Claude Code plugins, and `snapshot.json` one more key, `claude_plugins`, which the Python version ignores. An entry of `errors` can also hold `"unsupported_format": true`, which the Python version ignores too, when the scan can't read a file's format version yet; its coverage finding then says to get a newer `bloodhounds` instead of to rerun the scan. `snapshot.json` stays schema 3.
- A scan writes `snapshot.json`, then `report.md`, then `findings.json`, only after it has fetched the feeds and analyzed the result. A scan that stops before then leaves the last scan's three files as they were, where the Python version had already replaced `snapshot.json`. The scan reads `suppressions.json` before it runs any command, so a malformed file stops it at once.
- `suppress` waits while another `suppress` writes `suppressions.json`, so two at once keep both rules. It takes that lock on a new file in the data folder, `suppressions.lock`.
- The session-start note reads "New KEV entries: unknown", not "none", when the KEV catalog is unavailable.
- The scan reads an app's Info.plist as macOS does. It now lists an app whose Info.plist holds a control character or a Latin-1 byte in a value the scan does not use, or bytes after `</plist>`. It names in the `unreadable Info.plist in:` error an app whose Info.plist holds text between elements, an integer with spaces around it or one that does not fit in 64 bits, or a date or an array as the bundle id or version.
- The check for hidden characters follows Unicode 17, so a character added in a recent Unicode version, such as a newer emoji, no longer counts as unassigned. It also rejects `U+FFFD`, the replacement character.
- A feed fetch gives the DNS lookup and the connection attempts 30 s in all, spread over the host's addresses. The Python version gave each address 30 s to connect and put no limit on the lookup. Each read or write still has 30 s, and a slow download that keeps arriving still finishes.
- `suppress` and the scan refuse a `suppressions.json` that holds half of a UTF-16 surrogate pair as a `\u` escape, and exit 1. The Python version wrote one when `--reason` came in bytes that are not UTF-8. Delete that rule from the file and suppress the finding again.
- `suppress` refuses `--reason=--` and `--days=--` with the usage text and exit 2, where the Python version could end in a traceback. A `suppress` command line it cannot parse, such as a missing or unknown argument, prints only the usage text.
- An OS error the Python version left uncaught, such as a file it cannot write, prints one `bloodhounds: <error>` line and exits 1, in place of a traceback. Hook input that is JSON but not an object also gets one line and exit 1, such as `bloodhounds guard: the hook input is a JSON array, not an object`.
- Error text that came from Python now comes from Go. Each message keeps its prefix, such as `could not fetch <url>: `, `<url> sent invalid JSON: ` or `brew outdated printed unexpected JSON: `, and Go's own text follows it: its OS error text, JSON type names (array, not list) and JSON values written as JSON. This text reaches `findings.json` and `report.md` as well as stderr.
- The Go build is stricter or looser than the Python version on input that only a hand-edited file, an unusual `brew` output, an odd Info.plist or a malformed feed holds:
  - It refuses a feed body that starts with a byte-order mark or is UTF-16 or UTF-32 text, and `NaN` or `Infinity` in a feed body or a feed cache. It refuses a KEV catalog whose vendor, product or name is a list or an object, and a feed date or EPSS score written in digits other than ASCII 0 to 9.
  - It reads an EPSS score with the control characters `U+001C` to `U+001F` around it, which the Python version refused, and it names the first bad row of a malformed `epss.json` in the order of the CVE ids, not the file's order.
  - `status`, `brief`, `suppress` and the scan refuse, with one line and exit 1, a `findings.json` or `suppressions.json` that holds `NaN` or `Infinity`. `status`, `brief` and `suppress` refuse a `findings.json` missing a field they read, or holding it as null or the wrong type. `brief` also refuses a severity it cannot rank, a Homebrew advisory with no formula, a finding or Zero Wire briefing that names a missing other, and a `generated_at` that is no time.
  - `brief --json` prints the eight `counts` keys the scan writes, where the Python version printed whatever keys the file held.
  - It skips a Homebrew formula whose name ends in a newline and reads a version that ends in one as unknown. It skips an advisory id that ends in a newline and drops a fixed version or fix commit that does. It leaves the advisories unknown when `brew vulns` gives an array field another shape.
  - It names in the `unreadable Info.plist in:` error an app whose bundle id or version is binary data, and it reads a 16-byte binary plist integer as its low 64 bits.
- `suppress` quotes an unknown fingerprint as the Python version did when the fingerprint is printable ASCII with no quote or backslash, and in Go's double quotes otherwise.

### Security
- The guard denies a Bash command whose hook input is not valid UTF-8, whatever the command. The Python version, under a UTF-8 locale, refused such input with exit 1, a hook error that lets the command run, so a guarded command with such a byte in it ran.

## 2026.11.1

### Added
- `bloodhounds scan` collects this Mac's patch state, security settings, sharing services, listening ports, apps and Homebrew packages with read-only commands. It joins Homebrew advisories with the CISA Known Exploited Vulnerabilities (KEV) catalog and FIRST Exploit Prediction Scoring System (EPSS) scores, compares the result with the last scan, and writes `findings.json` and `report.md`. A check that fails reads unknown, never clean.
- New in KEV: the entries added since the last scan, with possible matches against app and formula names.
- `bloodhounds suppress` hides a finding for up to 365 days, with a reason.
- A session-start note when there are new findings, new KEV entries, or no recent scan.
- The `scan`, `brief` and `schedule` skills. The brief upgrades only the Homebrew formulae you approve.
- `bloodhounds schedule` installs a daily LaunchAgent that runs at 09:00 and at login.
- A PreToolUse guard that denies a command whose text names an action that disables System Integrity Protection, Gatekeeper, FileVault or the application firewall, removes configuration profiles, or stops or removes a CrowdStrike, Jamf or JumpCloud agent. It matches text, so it also denies a command that only mentions such an action, and it misses one assembled at run time.
