# Testing

## Unit checks

```bash
bash tests/run.sh
```

It runs every `tests/test_*.py` under `/usr/bin/python3 -I -S`, the interpreter the Python version uses, in
three to four minutes. The tests drive the real collectors against a fake Mac. Each command is a
script that answers from files (`tests/support.py`), with the argument lists the plugin really
passes. The Known Exploited Vulnerabilities (KEV) catalog, the
Exploit Prediction Scoring System (EPSS) scores and Cloudflare Radar's Zero Wire feed come from a feed server on 127.0.0.1. All data in them is
synthetic.

| File | What it proves |
| --- | --- |
| `test_kev_join.py` | A formula advisory whose CVE is in KEV comes out critical, joined by its id and by an alias. One that is not stays high. The report has one row per formula, with its advisories fenced beneath. |
| `test_collectors.py` | A failed or timed-out command leaves its section unknown, and the report says so. An unknown firewall rates like an off one. Findings of a failed section carry forward. No Homebrew means no brew findings. `brew vulns` exiting 1 with JSON still yields its findings, and without JSON records an error. A cask list brew cannot produce keeps the formula list. An incomplete `brew vulns` lists what it missed. The advisories of formulae it skipped, did not scan or could not tell the installed version of stay open, with the upgrade Homebrew has now. The fix offers `brew upgrade` only when Homebrew has a newer version. It labels each advisory fixed by the upgrade, not fixed by it, or fix unverified, counting only fixed versions above the installed one. The scan lists fixed versions and upstream commits and drops other values. `lsof` failing with a message reads unknown, and with no output reads no listeners. An unreadable app bundle is an error while the scan reads the other apps. The scan skips, with an error, an app whose path below the Applications folder, bundle id or version holds a control or invisible character, and such a system extension. It drops such an advisory summary, reads the pending updates as unknown when an update title holds one, and keeps only formula-shaped names among the formulae `brew vulns` did not check. Gatekeeper reads off although `spctl` exits 1. The scan skips the header rows of the system extension list. |
| `test_diff.py` | The same state twice has nothing new the second time. A listener keeps its fingerprint when its pid changes. Apple's processes are not findings, judged by the executable the kernel reports rather than the name a process runs under. A suppression hides a finding until it expires. Suppressing an unknown fingerprint fails. |
| `test_feeds.py` | A failed KEV fetch uses the cache and gives its age. With no cache, KEV is unknown. The cache is not fetched again within 20 h. A failed EPSS fetch leaves scores unknown. A catalog with an impossible date, no entries, or only entries whose vendor, product or name holds a control or direction-changing character, and an EPSS score that is not a number from 0 to 1, fall back to the cache. The scan leaves out the text of an entry with such a character, the report names the first 20, and the entry's CVE still makes an advisory critical, from a fetch and from the cache. One entry each pins every kind of character the check rejects. A malformed cache counts as none, and the report fences the error of a failed fetch. New in KEV lists only what the last scan had not seen, one field per line, and an entry dated after today hides nothing. A possible match needs a distinctive whole word. An Apple entry matches only when its product names macOS, OS X, Safari, WebKit, Xcode, Multiple Products or an Apple app installed here. |
| `test_zero_wire.py` | The Zero Wire cache keeps each briefing's slug, title, CVE ids, tags and review date and none of its prose. A feed with no briefings or more than 200, nesting too deep to parse, or one briefing with a bad or repeated slug, a link off its page, a control, invisible or direction-changing character, a malformed CVE id, more than 100 CVE ids or an impossible date, falls back to the cache. The cache is not fetched again within 20 h, and a malformed cache counts as none. With no cache, Zero Wire is unknown. A briefing joins the findings that share its CVEs. A tag word of 3 letters or more names an app, but not a word that names a kind of flaw or a role. A tag names a formula only when it holds the formula's whole name without its tap and `@` version. The report fences each briefing one field per line, title last, so a ` | ` in a title fakes no field, the brief names briefings by slug and the pane gets the titles. The session-start note never mentions a briefing. |
| `test_lock.py` | A second scan exits 3 with a message while the first holds the lock. |
| `test_status.py` | The exact session-start output for a missing report, for new findings and KEV entries, and for a stale report. A long list stops near 800 characters. The report's path starts with `~`. A listener goes in once per port, never by the name its process picked. Nothing prints when nothing is new. A findings file of another schema makes status say to delete it and scan again, and scan and suppress refuse it. Status writes nothing in the data folder but makes it private: mode 0700 with no access control list entries. It exits 2 when an entry stays, and refuses a folder another user owns. Advisory text, and package versions that are not version text, never reach its output or the report outside fences. |
| `test_guard.py` | The guard denies each phrase on its list with its reason, wherever it stands in the command and whatever quotes, backslashes, whitespace or letter case split or spell it. It denies a stop verb followed by an agent's name. It also denies searches, commit messages, comments, `bash -n` syntax checks and here-documents that mention a phrase. Ordinary commands, `csrutil status` and `launchctl print` among them, pass with no output. The guard decides each of nine 256 KB commands built to cost the match most in under 1 s of processor time. |
| `test_schedule.py` | Install writes the LaunchAgent and a working copy of the command-line tool, and a second install changes nothing. The agent's command runs the copy under `-I -S`. Once the copy is gone, it exits 1 naming the commands that remove the agent. Status refreshes a copy from another version. Eight sessions starting together leave one whole copy. A refresh killed at any step leaves a whole copy, and the next session start finishes it. Install repairs a copy with a file missing or cut short. Uninstall removes what install wrote. A fake `launchctl` and a temp `HOME` keep the real launchd untouched. |

## End to end, on this Mac

```bash
bash tests/e2e.sh
```

It runs the real `bin/bloodhounds scan` twice into a temp data folder, then the session-start status
ten times. It checks that:

- the snapshot and findings parse, and `report.md` exists,
- the second scan reports no new findings and no new KEV entries,
- status prints nothing after it,
- the median of the ten status runs, interpreter start included, takes under 300 ms.

It prints counts and the names of failed checks only, never machine data, and removes the temp
folder. It needs the network and takes two to three minutes. It never installs the schedule.

The Go successor makes the same checks on a built binary:

```bash
scripts/build.sh
go test -count=1 -v -timeout 30m -tags e2e ./e2e -args -bloodhounds "$PWD/build/bin/bloodhounds"
```

The `e2e` build tag keeps it out of a plain `go test ./...`. It takes the binary's absolute path as
`-bloodhounds`, so it can run on a Mac with no checkout: build the test with
`GOARCH=amd64 go test -c -tags e2e -o e2e.test ./e2e` for an Intel Mac, copy it there with the
binary, and run `./e2e.test -test.v -bloodhounds "$PWD/bloodhounds"`. It starts no Python. On
2026-11-29 the release 2026.11.2 binary passed on an Intel Mac with macOS 15.8.3 and on this Mac.

## Go tests

```bash
go test ./...
```

It runs the Go build's tests in under two minutes. They open no sockets: the feeds answer from
fixture files through the HTTP client's transport, and the collectors run against a fake Mac whose
commands are scripts that answer from files. The scan and command-line tests build only on macOS.
Each Python test has a Go successor, listed below.

`internal/schedule/testdata/python-agent.plist` holds the LaunchAgent file the Python `schedule install`
writes, for the migration tests. Python 3.14's `plistlib` made it once on another Mac, never
`/usr/bin/python3` (Macs run 3.9.6; the tests parse the file and never compare it with 3.9
output), from `lib/bloodhounds` at 358af7f:

```bash
git archive 358af7f lib/bloodhounds | tar -xf - -C "$dir"
mise exec python@3.14 -- python -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import plistlib; from bloodhounds import schedule; sys.stdout.buffer.write(plistlib.dumps(schedule.agent("/Users/example/.claude/plugins/data/claude-bloodhounds-inline", "/Users/example", 501)))' "$dir/lib" > internal/schedule/testdata/python-agent.plist
```

| Python test | Go successor |
| --- | --- |
| `test_kev_join.py` | `internal/scan/kev_join_test.go` |
| `test_collectors.py` | `internal/scan/collectors_test.go`, and the Homebrew cases in `internal/scan/brew_test.go`. Beyond the Python test, they check that the scan marks a skipped or relabelled item `partial` in `snapshot.json`, that a check whose every error is partial gets `coverage:partial:<check>` and one with any other error `coverage:collector:<check>`, that a timeout, an Applications folder the scan can't list, an update listed without a title and version, `profiles` output with no `MDM enrollment:` line and a Remote Management flag it can't read are failures, never partial, that the unreadable `Info.plist` message names 20 apps and counts the rest, and that `report.md` lists the skips apart from the failed checks. `internal/analyze/analyze_test.go` checks the same split on a snapshot holding both, in either order: a failure before a partial error, as the apps check records a folder it can't list before an unreadable `Info.plist`, and after one. |
| `test_diff.py` | `internal/scan/diff_test.go`, and the suppression cases in `cmd/bloodhounds/suppress_darwin_test.go` |
| `test_feeds.py` | The `KevOutageTest` cases in `internal/scan/feeds_test.go`, the `KevStudyTest` cases in `internal/scan/kev_study_test.go` |
| `test_zero_wire.py` | `internal/scan/zero_wire_test.go`, the brief case in `internal/scan/brief_test.go` and the session-start case in `internal/scan/status_test.go` |
| `test_lock.py` | `TestASecondScanExits3WhileTheFirstRuns` in `cmd/bloodhounds/scan_darwin_test.go` |
| `test_status.py` | The session-start notes in `internal/scan/status_test.go`, which adds `TestNewKEVEntriesAreUnknownWhileTheCatalogIsUnavailable`. The command line in `cmd/bloodhounds/status_darwin_test.go` and `commandline_darwin_test.go`, the data folder check in `internal/store/datadir_darwin_test.go`, the scan's schema refusal in `internal/scan/order_test.go`, and package versions in `internal/scan/brew_test.go` |
| `test_guard.py` | `cmd/bloodhounds/guard_test.go` and `internal/guard/guard_test.go`, and the 256 KB timing case in `internal/guard/processtime_unix_test.go` |
| `test_brief.py` | `internal/scan/brief_test.go`, and the command-line and suppression cases in `cmd/bloodhounds/brief_darwin_test.go`. `internal/brief/view_test.go` adds that the brief lists a check that ran and skipped some items under Checked with gaps, apart from Not checked, in the JSON and the Markdown. |
| `test_band.py` | `internal/brief/band_test.go`, which reads `mods/bloodhounds-band/hooks/report.ts` as the Python test does |
| `test_schedule.py` | `internal/schedule/*_test.go`, and the command line in `cmd/bloodhounds/schedule_darwin_test.go`, `scheduled_darwin_test.go` and `schedule_cost_darwin_test.go` |
| `e2e.sh` | `e2e/e2e_test.go`, behind the `e2e` build tag: see End to end, on this Mac. |

The Claude Code plugins section exists only in the Go build, so its tests have no Python predecessor. The collector and scan tests build their plugin folders in a temp home folder and never read the real `~/.claude`.

| File | What it proves |
| --- | --- |
| `internal/collect/plugins_kinds_test.go` | Each kind of code a plugin runs on its own comes from its files, its `plugin.json` or its marketplace entry, combined as Claude Code combines them: an entry's servers beside a `plugin.json`, whatever its `strict`, and an entry's hooks path don't count, and a `strict: false` entry with any of the six components beside a `plugin.json` reads unknown, "does not load". A link-mode install reads through its symlinks, a plugin of a local marketplace reads from the marketplace folder, `bin/` alone runs nothing, and a plugin with no marketplace entry reads unknown. |
| `internal/collect/plugins_test.go` | A file over its cap, not JSON, of the wrong shape or unreadable leaves that plugin's runs unknown with the file and the reason. A blocklisted id shows the blocklist's reason, or "unreadable reason". The scan counts and leaves out an id that fails the text check, and shows a source or scope that fails as unreadable. A skills-dir plugin takes its manifest's name. An id installed more than once runs what any install runs, unknown when one is unknown. A malformed install record leaves only its plugin unknown, keeping its command source, and an installed id that is also a skills-dir plugin is one row that runs what both run. A folder in `~/.claude/skills`, or its `.claude-plugin` folder, that the scan can't search, and a `plugin.json` there it can't read, is a row by its folder name with runs unknown. |
| `internal/collect/plugins_folders_test.go` | A plugin reads from the folder its source names: `.` and a `./` path from the marketplace root, a bare name under `metadata.pluginRoot`, a path with a `/` from the marketplace root whatever the `pluginRoot`, and a path in a `file` marketplace from two levels above its file. A plugin folder that is missing, not a folder or not an absolute path, and a `marketplace.json` at a relative path or of an odd shape, leave the plugin's runs unknown, though a missing folder keeps an install's command source. |
| `internal/collect/plugins_unix_test.go` | A named pipe in place of a plugin file reads unreadable and is never opened, so it can't block the scan. |
| `internal/collect/plugins_marketplaces_test.go` | Only a reserved name from the `anthropics` organization on github.com is official, not the community marketplace, another owner, a look-alike host or a URL with credentials. A marketplace's source shows without credentials or query, and a GitHub repo not of the form owner/repo, such as one with `@main`, `#main`, a space or a dot in its owner, shows as an unreadable source and is never official. |
| `internal/collect/plugins_sections_test.go` | The plugins root moves to `CLAUDE_CODE_PLUGIN_CACHE_DIR` and the synced count stays under `~/.claude/plugins/synced`. An unreadable, oversize or malformed `installed_plugins.json`, a malformed `known_marketplaces.json`, or a plugins root that is a file or that the scan can't read leaves the section unknown with one plugins error, which names a plugins root whose path fails the text check by a fixed phrase; an `installed_plugins.json` of an integer version above 2 marks that error as a format this scan does not read yet, and any other version, such as 1, 0, -3, 2.0 or 2e0, leaves it malformed. A `known_marketplaces_claudeai.json` that the scan can't read leaves unknown, with an unreadable source, only the plugins whose marketplace `known_marketplaces.json` doesn't list, and an id with no `@` still reads "no marketplace entry". A synced folder or `~/.claude/skills` that the scan can't list leaves the rest of the section as read, with the synced count null or the skills folder unreadable. The scan counts a synced folder that is a symlink. |
| `internal/snapshot/plugins_test.go` | A snapshot the Python wrote has no `claude_plugins` and writes none, null reads as unknown and writes null, what the scan read writes back, and reading refuses a key of another shape, with no `plugins`, `synced` or `unreadable_names` key or a negative count, with an exact error. |
| `internal/scan/plugins_test.go` | A scan writes the plugins of the fake Mac's home folder, and a section it can't read writes null with the "Could not check plugins" finding, whose fix says to rerun the scan, as for an `installed_plugins.json` of version 1, or, for one of version 3, marked `unsupported_format` in `snapshot.json`, that it takes a newer `bloodhounds`. |
| `internal/report/plugins_test.go` | The exact lines of the section after Machine state: the counts, which count every plugin alike, the synced line or its not-counted line, the skills folder's state, the unreadable-name line, the table's rows, order and flags, a value with a backtick or two kept in its code span, a carriage return, newline, `U+007F`, a C1 control, format character or line or paragraph separator written as an escape so it can't split a row or hide text, the line for no listed plugin and for each blocklist state, the line that says the list may be incomplete when the scan can't list `~/.claude/skills` or a synced folder, and the unknown line. A snapshot the Python wrote gets no section. |

The age of Homebrew's list of versions exists only in the Go build too. `internal/scan/brew_update_test.go` proves that a vulnerable formula `brew outdated` does not list has no newer version only when Homebrew refreshed the list within 24 h, that with an older list its fix gives the whole days and asks for `brew update`, as do a Zero Wire finding's, a carried Zero Wire finding's and a carried advisory's, the last with no list too, that `brew.updated_at` is the newest time among the `packages.*.jws.json` files and ignores the files beside them, that no such file or no `api` folder leaves it null with no failed check, that a failing `brew --cache`, one that prints no absolute path or a file in place of the folder leaves it null with a failed check, each with the same request, that no case adds a coverage finding for the list's age (the failed-check cases keep the usual `coverage:collector:brew.updated_at`), that a formula `brew outdated` lists keeps its upgrade in every case, and that the brief lists the formulae that wait for `brew update` apart from those with nothing newer.

The Zero Wire checks against OSV exist only in the Go build too, so their tests have no Python predecessor.

| File | What it proves |
| --- | --- |
| `internal/feeds/osv_test.go` | The Zero Wire check asks OSV for the CVE id's record, then for the Bitnami alias it lists as exactly `BIT-<name>-<year>-<number>`, and no other. The check refuses a record whose id is not the one asked for, that does not list the CVE, over 1 MiB, or of the wrong shape. A 404 on a CVE id means no record. After a request that gets no answer it asks no more, and it gives up at its deadline. It asks about 30 CVE ids at most. It reuses a record within 20 h, uses an older one with its age when a fetch fails in any way (no answer, a 400, 403, 429 or 500, invalid JSON, over 1 MiB, another id, the wrong shape), sets it aside only for a 404 on that id or a Bitnami record that no longer lists the CVE, lets a fetched withdrawn record replace it, gives a result the age of the oldest record behind it, and never keeps an error. A malformed `osv.json` counts as none, and the lookup reports it even when every fetch succeeds; an error names only the id asked for. |
| `internal/analyze/osv_test.go` | The verdict at each boundary of introduced, fixed and last_affected events, a Bitnami `-N` bound that leaves its patch line unverified and that the check gives as OSV does, an upgrade that promises no more than the least of its check and every `brew vulns` advisory of that formula, by its short or full name, for that CVE, an upgrade labelled by what a check of Homebrew's version would say against every range (onto that patch line unverified, ruby 3.3.13 to 4.0.9 inside a later range not fixed by it), for a new finding and a carried one, and unverified for a carried one with no record this scan, the candidates for a formula name, more than one record or candidate, records that do not count, an installed version that is unknown or not dotted, a formula installed at more than one version, a `brew vulns` advisory that makes a check affected, and the age of the oldest old cached record behind a fixed or affected verdict. |
| `internal/scan/zero_wire_osv_test.go` | A scan with fixture records: the exact checks and requests, the finding of an affected formula and its KEV severity, no second finding beside a `brew vulns` advisory, the short name `brew list` gives a formula from a tap, a cask or an advisory of another formula never standing in for the formula, every check unverified when OSV is down or refuses a record it once sent, the carry of a finding whatever the installed version until a check says fixed or the formula or Homebrew is gone, no upgrade on a carried finding whose version changed, a carried finding beside a `brew vulns` advisory for the same formula and CVE, found in Homebrew's version or the installed one, whose upgrade promises no more than the advisory's, also when `brew vulns` failed and the advisory is carried, the resolved line, and the report's, the brief's and `brief --json`'s exact Zero Wire lines, the age of an old record behind a verdict, and the OSV coverage line. |

## Re-render check

```bash
BLOODHOUNDS_RERENDER_DIR=<folder> go test -tags rerender ./internal/report/
```

It renders `report.md` with the Go code from the `snapshot.json` and `findings.json` of one scan the
Python version ran, and compares the result byte for byte with that scan's `report.md`. `<folder>`
holds those three files. Copy them from the data folder while no scan runs, and keep them out of the
repository: they list this Mac's apps, ports and packages. The test fails when the variable is not
set, when a file is missing, and when `findings.json` is of another scan than `snapshot.json`. On a
difference it prints the first line that differs, never the whole report. The Python version made no
OSV checks, so a scan of it that lists a Zero Wire briefing differs at the paragraph that opens that
section, which names the checks. Plain `go test ./...`
leaves it out. Delete the copies after the check.

## Plugin validation

`claude plugin validate .` fails on the plugin's name, because Claude Code reserves the `claude-`
prefix for Anthropic's own plugins. The plugin still installs from the hex-plugins marketplace.

## The band and the pane

```
claude plugin test .
```

runs the band's and the pane's tests, `mods/bloodhounds-band/hooks/register.test.tsx`, against
`findings.json` files and `bloodhounds brief --json` output held in memory: no scan, a file it can't
read, a `bin/bloodhounds` that is missing or whose `data-dir` run rejects, ends in silence, ends with another program's line or with a code it never exits with, a `data-dir` run that times out, a fresh report, a stale one and its Scan button, a quiet one the band hides, a check the scan could not run, which shows the band until a scan finds it suppressed, and one that ran and only skipped some items, which does not, an open Zero Wire match, which keeps the band up on a later scan that finds it unchanged and says how many in red, until Dismiss or a scan that finds it suppressed, Dismiss, a dismissal made in another session and Show band, which undoes it, the pane's Suppress, Upgrade and
Open Settings buttons, an `open` that fails, and a fingerprint they refuse, the buttons' blue and the plain buttons another surface draws, a brief that fails and that the next poll reads again, a `findings.json` read that fails and that the next poll reads again, a brief that refuses the data folder, which runs again only once `findings.json` changes and gets no Scan button, a brief that carries a link that is not https, a Zero Wire briefing's checks, an affected one in the error color, a check whose verdict or reason label does not fit, a brief whose checks that skipped some items show under their own heading, and briefs whose `partial` is missing, is not a list or holds an entry without text, the
buttons, and `/bloodhounds`. `internal/brief/band_test.go` holds the mod's schema
number, brief version and stale age to the ones `bin/bloodhounds` uses. `claude plugin test .` also runs the copy of those
tests in a `build/plugin/` that `scripts/build.sh` left, which fails once `main` has moved past that build: delete
`build/plugin/`, or build again. `scripts/release.sh` deletes the one it builds.

`tsc -p mods/bloodhounds-band` type-checks the mod once Claude Code has loaded the plugin with
`claude --plugin-dir .`, which writes the API types into `.claude-plugin/types/`.

## The release script

```bash
bash tests/release_test.sh
```

checks `scripts/release.sh` in throwaway repositories under `TMPDIR`, with a stand-in `build.sh` that
writes `build/plugin/` without a Go build. It checks each refusal's exit code and message, and that the
`release` branch does not move: a malformed version, a branch other than `main` or a detached
`HEAD`, a tracked change or an untracked file, a missing tag or one on another commit, an annotated tag
of another version, a `plugin.json` of another version, no `release` branch, a version that is not
above the `release` tip's (equal, `2026.11.9` against `2026.11.10` and `2026.9.1` against
`2026.10.1`), a `release` tip whose version is malformed, a `release` branch checked out in another
worktree, a build that refuses before it starts, which leaves the `build/plugin/` an earlier build made, a `bin/SHA256SUMS` that does not match the binary or leaves a binary
out, a file outside `bin/` that differs from main's, a binary that is not executable, an empty folder the
release commit cannot hold, a tracked dangling link `diff` cannot read, a `release` branch that
moves while the script runs, and one whose lock file is in the way. For a release, from an annotated tag in a repository that records no file modes,
it checks the one new commit: its parent, message and files, an executable `bin/bloodhounds`, a tracked file that `.gitignore` matches,
`main` and the worktree left as they were, and nothing left in `TMPDIR`, and `build/bin/` with no `build/plugin/`, which a refusal after the build removes too. It opens no socket and
pushes nothing.
