# claude-bloodhounds reference

How each part of claude-bloodhounds works. The [README](../README.md) covers install and the first run.
KEV is CISA's Known Exploited Vulnerabilities catalog, EPSS is FIRST's Exploit Prediction Scoring
System, and SIP is System Integrity Protection.

## Run from a clone

To run it from a clone, build it first. `scripts/build.sh` needs a clean checkout, Xcode
selected with `xcode-select`, and a `go` on your `PATH` of exactly the version the `toolchain` line in
`go.mod` names. It writes the plugin with its binary to `build/plugin/`:

```bash
git clone https://github.com/hex/claude-bloodhounds
cd claude-bloodhounds
scripts/build.sh
claude --plugin-dir build/plugin
```

The clone's own `bin/bloodhounds` is the Python version, whose command line the skills can't use. The
daily scan needs a plugin installed from a marketplace or kept in `~/.claude/skills`, so
`schedule install` refuses a plugin loaded with `--plugin-dir`.

## What the scan reads

| Section | Source |
| --- | --- |
| macOS version and build | `sw_vers` |
| Pending Apple updates | `softwareupdate --list` (needs the network) |
| FileVault, SIP, Gatekeeper, firewall, stealth mode | `fdesetup status`, `csrutil status`, `spctl --status`, `socketfilterfw --getglobalstate` and `--getstealthmode` |
| Mobile device management (MDM) enrollment and system extensions | `profiles status -type enrollment`, `systemextensionsctl list` |
| Remote Login, Screen Sharing, File Sharing | `launchctl print system/<label>`: loaded is on, "no such service" is off |
| Remote Management | Whether `/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd` exists. launchd keeps the agent alive only while it does. |
| TCP ports in the listen state | `lsof -nP -iTCP -sTCP:LISTEN`, and each process's executable path from the kernel (`proc_pidpath`) |
| Apps | The `Info.plist` of each `.app` in `/Applications` and `~/Applications`, one folder deep |
| Homebrew | `brew list --formula --versions`, `brew list --cask --versions`, `brew outdated --json=v2 --greedy`, `brew vulns --json`, and `brew --cache` for the folder that holds Homebrew's downloaded list of versions, `api/internal/packages.*.jws.json` |

`lsof` without root lists only your own processes, so ports that launchd opens for system services
are not in the port list. The sharing rows cover the ones that matter.

When a command fails or runs past its timeout, its section reads unknown and the report records the
error. The report shows unknown, never clean. The findings that section produced in the last scan
carry forward, marked as not rechecked, instead of showing as resolved. The same goes for the
advisories of a formula that `brew vulns` skipped or did not scan, or checked against Homebrew's
current version because it could not tell the installed one (`outdated_without_sbom`).

The scan runs every `brew` command with `HOMEBREW_NO_AUTO_UPDATE=1` and never runs `brew update`,
so `brew outdated` compares with the list of versions Homebrew last downloaded. That list is the
file `api/internal/packages.*.jws.json` in Homebrew's cache folder, and Homebrew sets its
modification time only after it downloaded the list or the server confirmed the copy as current.
A check that failed, such as one made offline, leaves the time unchanged. The scan writes
the newest such time to `snapshot.json` as `brew.updated_at`. With no such file the key is null and
no check counts as failed: a Homebrew set to read its formulae from taps
(`HOMEBREW_NO_INSTALL_FROM_API`) downloads none. A failing `brew --cache`, or a folder the scan can't
read, also leaves it null and records a failed `brew.updated_at` check. When the time is over 24 h
before the scan, or null, the fix of a vulnerable formula that `brew outdated` does not list says
to run `brew update` and scan again; see [The brief](#the-brief).

## Findings and severity

| Finding | Fingerprint | Severity |
| --- | --- | --- |
| A formula advisory whose CVE, by id or alias, is in KEV | `brew-vuln:<formula>:<advisory id>` | critical |
| FileVault, SIP or Gatekeeper off | `posture:filevault:off`, `posture:sip:off`, `posture:gatekeeper:off` | critical |
| A sharing service on | `sharing:remote_login`, `sharing:screen_sharing`, `sharing:remote_management`, `sharing:file_sharing` | high with the firewall off or unknown, medium with it on |
| A pending macOS update | `os-update:<title>` | high |
| A formula whose installed version OSV's Bitnami ranges hold for a Zero Wire briefing's CVE | `zero-wire:<CVE id>:<formula>` | critical when the CVE is in KEV, high otherwise |
| Another pending Apple update, such as the Command Line Tools | `os-update:<title>` | medium |
| A formula advisory rated `HIGH` or `CRITICAL` with a published fix | `brew-vuln:<formula>:<advisory id>` | high |
| A formula advisory rated `MEDIUM`, `MODERATE` or unrated, with a published fix | same | medium |
| A formula advisory rated `LOW` with a published fix, or any advisory with no published fix | same | low |
| The firewall off | `posture:firewall:off` | medium |
| A process outside Apple's system folders that listens on every interface while the firewall is off or unknown | `listener:any:<port>:<process>` | medium |
| Outdated formulae and casks, in one finding | `brew-outdated` | info |
| `brew vulns` did not check every formula | `coverage:brew-vulns-incomplete` | info |
| A check that failed | `coverage:collector:<check>` | info |
| A check that ran and skipped some items, such as an app whose `Info.plist` it can't read | `coverage:partial:<check>` | info |
| No KEV catalog, cached or fetched | `coverage:kev-unavailable` | info |

An advisory has a published fix when the Open Source Vulnerabilities database (OSV) lists any fixed
version for it. The scan keeps the ones that are version numbers or an upstream fix commit.

Apple's system folders are `/System/`, `/usr/bin/`, `/usr/sbin/`, `/usr/libexec/`, `/bin/`, `/sbin/`
and `/Library/Apple/`. The scan judges a process by its executable as the kernel reports it, never
by the name it runs under, which a process can choose. A process whose executable it cannot read
counts as outside those folders. Stealth mode is in the report but is never a finding.

Fingerprints never hold a pid or a time, so the same problem keeps the same fingerprint from scan to
scan. The report ranks findings by severity, then KEV, then EPSS.

Homebrew advisories have their own section in the report. Each formula gets one row with its
version, its advisories by severity, the highest EPSS, whether any is in KEV, and the fix. The
report fences its advisories beneath the table. Each advisory keeps its own fingerprint, so the diff
stays exact.

The scan fetches the KEV catalog again when the cached copy is over 20 h old. When a fetch fails, it
uses the cached copy and the report gives its age. With no cache, the report says KEV status is
unknown. It fetches EPSS scores for the CVE ids in the findings, 100 per request, with the same
fallback to the last scores. The scan checks a cached catalog, scores or Zero Wire feed again as it
reads it, as it checks a fetch, and a malformed cache counts as none. The report quotes the error of
a failed fetch in a fenced block.

## New, resolved and suppressed

Each finding is new, unchanged or suppressed compared with the previous scan, and the report lists
the ones that resolved. To hide an accepted risk for a while, accept the brief's offer to suppress
it, press Suppress beside it in the pane, or run:

```bash
BLOODHOUNDS_DATA_DIR=<data folder> <plugin folder>/bin/bloodhounds suppress sharing:remote_login --reason "used for backups" --days 30
```

The fingerprint must be in the last scan, and `--days` runs from 1 to 365. The scan applies the
suppression, so the session-start note stops counting the finding after the next scan. A suppressed
finding stays in the report under Suppressed and never counts as new. It comes back as new when the
suppression expires.

## New in KEV

Each scan lists the KEV entries CISA added since the previous scan saw the catalog, with the vendor,
the product and the CVE id. The first scan lists the last 7 days.

An entry is a possible match when a word of its vendor or product is also a whole word of an app
name, a bundle id or a formula name on this Mac. The word needs four letters or more and must not be
a generic word such as core, server or app.

Apple's name is in every Apple bundle id, so an Apple entry matches on its product alone:

- One that names macOS (or OS X), Safari, WebKit, Xcode or Multiple Products is a possible match. It
  says to compare with this Mac's macOS version, its apps and pending updates.
- One that names an Apple app installed here matches that app.
- One for iOS, iPadOS or watchOS alone is no match.

A possible match is not a finding. The brief checks the versions.

## Zero Wire briefings

[Zero Wire](https://radar.cloudflare.com/zero-wire) is Cloudflare Radar's feed of briefings on
vulnerabilities under attack. Each scan fetches it, at most once every 20 h, and lists every briefing
in it that concerns this Mac, not only those new since the last scan:

- A briefing that shares a CVE id with a finding links that finding to it: the report's advisory and
  the pane's formula row link to the briefing's page.
- A briefing is a possible match when one of its tags names an app or formula on this Mac. For an
  app, a word of the tag is also a whole word of the app's name or bundle id. The word needs three
  letters or more, so PHP and SSH count, and must not be a generic word or one that names a kind of
  flaw or a role, such as memory, session or gateway. For a formula, one tag holds every word of the
  formula's name without its tap and `@` version, so OpenSSL names `openssl@3` and Terraform
  names `hashicorp/tap/terraform`. A formula goes by the name `brew list` gives it, which for a
  formula from a tap is the short one, `terraform`. PAM does not name `pam-reattach`, and for the same reason
  Kubernetes does not name `kubernetes-cli`.

### Checking a formula match

For each formula a briefing's tags name, installed here at one version, the scan checks the installed
version against each of the briefing's CVE ids in OSV's Bitnami records, from `api.osv.dev`. It asks
for the CVE id's record, then for the Bitnami record its aliases list as `BIT-<name>-<year>-<number>`,
where the name is the formula's without its tap and `@` version (for `openjdk`, also `java` and
`jre`). It asks about 30 CVE ids a scan at most, stops asking after a request that gets no answer,
and gives up after 60 s. It keeps each record in `osv.json` and asks again after 20 h; when a request
fails it uses the kept record, and the report's Coverage and every verdict that record gives, in the
report, the brief and the pane, state its age. A request fails when it gets no answer or an HTTP error
other than 404, or when its answer is not JSON, is over 1 MiB, or holds a record under another id or in
a form the check can't read. Only a definite answer about the record sets the kept record aside: a 404
on a Bitnami id, or a Bitnami record that no longer lists the CVE id. The check is then unverified and
`osv.json` drops that record. A 404 on a CVE id means OSV has no record of it. A record OSV sends
replaces the kept one, even one that no longer counts, such as a withdrawn record. When `osv.json` is malformed, the next scan that looks up
OSV asks again for every record, says in the report's Coverage why the file was malformed, and
rewrites it.

A record counts only when it is a Bitnami record of that name, not withdrawn, with version ranges the
check can read. Each check gives one verdict:

- **affected**: a range holds the installed version, or `brew vulns` has an open advisory for that
  formula and CVE. An affected check is a finding, `zero-wire:<CVE id>:<formula>`, with Homebrew's
  upgrade as its fix, unless `brew vulns` already reports that advisory.
- **fixed**: at least one record counts and none of them holds the installed version. The report, the
  brief and the pane say "fixed here per OSV's Bitnami record", naming where the verdict came from.
- **unverified**, with one of these reasons: OSV gave no usable answer and no cached record stood in;
  OSV has no Bitnami record of this formula for the CVE; the installed version is unknown or not a
  plain dotted version; more than one version is installed; the installed version is on the patch line
  of a Bitnami build, which may hold the fix or not; the scan looks up 30 CVE ids at most; OSV's Bitnami
  record is in a form this check does not read.

A Bitnami bound such as `27.0.1-1` is a rebuild of 27.0.1, so it covers the whole 27.0.1 patch line:
the check calls an installed 27.0.1 unverified, never fixed or affected. A verdict and a finding give
such a bound as OSV does, `27.0.1-1`, and the finding's evidence says 27.0.1 itself may or may not
hold the fix.

A `zero-wire` finding's fix labels Homebrew's newer version by what a check of that version would say
against every range of every record the scan read for the formula and CVE: "fixed by the upgrade"
when it would say fixed, "not fixed by the upgrade" when it would say affected, and "fix unverified"
when it would be unverified for any reason, such as a version on a Bitnami build's patch line, or when
the scan has no record to check it against. It never promises more than the same scan's `brew vulns`
advisory for that formula and CVE says of the same upgrade: beside an advisory found in Homebrew's
version, it reads "not fixed by the upgrade". For example, ruby 3.3.13 with Homebrew at 4.0.9, which a
range from 4.0.0 to 4.0.10 holds, reads "not fixed by the upgrade", though 4.0.9 is past the 3.3.14
fix of its own line.

A `zero-wire` finding resolves only when a check of that formula against that CVE says fixed, when
you uninstall the formula, or when Homebrew is gone. Any other Go scan carries it, whatever the installed
version: OSV down or over its limit, the check unverified, the briefing gone from the feed, `brew list`
unreadable, or an open `brew vulns` advisory for that formula and CVE. When the installed version has
changed since the finding, its fix says so. A scan by the Python version, which has no Zero Wire
checks, resolves every `zero-wire` finding, and the next Go scan reports each one still affected as
new.

An app, a cask, or a formula match in a briefing with no CVE id stays a possible match. As with KEV, a
possible match is not a finding. The brief checks the versions. The report, the brief and the pane
each have a Zero Wire section, which gives each check's verdict; the session-start note never
mentions a briefing.

Cloudflare states that data from the Radar API is available under the
[CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/) license, with Cloudflare credited.
The Zero Wire feed names no license of its own. The pane and the brief credit Cloudflare Radar under
Sources.

## The session-start note

At the start of every session a hook reads `findings.json` in under 300 ms. It never scans. It
speaks only when there are new findings or new KEV entries, or when the last scan is over 26 h old
or missing.

Claude then gets, in about 800 characters at most:

- the counts,
- the new findings by fingerprint, with new Homebrew advisories as one item per formula (`openssl@3
  (5 advisories, high)`) and listeners by port alone (`a listener on port 5000`), since a process
  picks its own name,
- the number of new KEV entries, with the ids of up to five possible matches,
- the report's path.

When the findings do not fit, it says how many more the report has. Advisory text never goes into
the note.

## The band above the prompt

A row above the prompt shows the last scan: how many of its checks failed, how many Zero Wire findings are open, open findings by severity, how many are new, the new
KEV entries and their possible matches, and how many hours ago the scan ran. It shows only when
something needs a look: no report yet, a report it can't read, a scan over 26 h old, new findings,
a critical finding, a new KEV entry that may match an app or formula here, a check the scan could not
run, such as the list of installed Homebrew packages, or an open Zero Wire finding (`zero-wire:<CVE id>:<formula>`), which keeps it up on every scan until the finding resolves. A failed check or a Zero Wire finding you suppressed doesn't count, nor does a check that ran and only skipped some items (`coverage:partial`), nor a `brew vulns` run that skipped formulae from untrusted taps. Otherwise it hides,
as the session-start note prints nothing when nothing is new, and `/bloodhounds` still opens the pane.

```
◉ bloodhounds │ 1 critical · 2 high · 1 medium · 1 info open · 5 new · 2 new KEV entries (2 possible matches) · scanned 0 h ago [ Brief ] [ Details ]  [ Dismiss ]
```

The label, `◉ bloodhounds`, is in Claude Code's red, with a thin rule after it. Each count's number is bold and its severity's name is in color: critical and high in red, medium in yellow, low and info dim. The new KEV entries are in italics, bold when one is a possible match. Buttons are in Claude Code's blue, brackets and all, on the terminal. The number of failed checks is yellow and leads the row. The number of Zero Wire matches, as in "1 Zero Wire match affected", follows it in red, the color of a high finding, ahead of the severity counts so a narrow terminal doesn't cut the reason the row is up. Once the scan is over 26 h old its
age turns yellow and moves to the front of the row, ahead of the failed checks. Brief runs `/claude-bloodhounds:brief`, and Details opens the pane. Dismiss hides the row in every
session until a scan writes a new report: the mod keeps the time of the dismissed scan in its own
store, and each session reads it once a minute. A report over 26 h old shows anyway, with Scan in place of
Dismiss: it runs `/claude-bloodhounds:scan`. When `bloodhounds` refuses the data folder, a stale row offers no
Scan, as the pane does. While a dismissal hides the row, the pane has a Show band button that brings it back in every session. With no report yet the row says
so and Scan runs `/claude-bloodhounds:scan`. When it can't read `findings.json`, for example one
written in another schema, the row says why, and the band reads it again a minute later.

It checks `findings.json` once a minute and reads it again only when the file changed or the last
read failed, so a
scheduled scan shows up within a minute. It never scans, never writes to the data folder and never
shows advisory text. The band is
a Claude Code mod, in `mods/bloodhounds-band/`. On a narrow terminal the row keeps one line: the
label and the buttons keep their width and the counts lose their end.

## The pane

The pane shows the brief beside the transcript: open counts as severity badges, a table of the
findings to fix first with their fixes, a table of Homebrew formulae with their open advisories by
severity, highest single-CVE EPSS score and upgrade, new KEV matches, the Zero Wire briefings that
concern this Mac with each check's verdict (affected in red), what the scan could not check, the checks that ran and skipped some items, and links to the National Vulnerability Database
(NVD), Homebrew, CISA, FIRST, OSV, Apple's security releases and Cloudflare Radar. Each section has a heading with a rule under it, and a thin rule separates the
rows of a table. Details in
the band and `/bloodhounds` open it. Nothing opens it on its own. When the terminal is too narrow to
draw it, `/bloodhounds` says why.

Badges are text on a filled background: red for critical and high, yellow for medium, grey for low
and info, Claude Code's orange for a new finding. Every color is one of Claude Code's theme colors,
so the pane follows its light and dark themes. The tables size their columns to the pane's width. It runs
`bloodhounds brief --json` once per scan, when `findings.json` changes. When that command fails, the
pane shows its error and runs it again a minute later. When it refuses the data folder (it exits 2,
for a folder another user owns or one that keeps access control list entries), the pane offers no
Scan, which could not help, as it offers none when Claude Code gives no data folder, and runs it again only once `findings.json` changes. Brief and Scan in the pane run the same
skills as the band.

Each finding under Fix first and each Homebrew formula has a Suppress button. It runs
`/claude-bloodhounds:suppress` with the finding's fingerprint, or with `formula <name>` for every open
advisory of a formula. Claude lists what it would suppress, asks for the days and your reason, runs
`bloodhounds suppress`, and offers a scan to apply it: until the next scan the finding still shows. A
finding whose fingerprint holds a character other than letters, digits, spaces and `._:@+/()-` gets
no button. A scan right after clears every NEW mark too, since a finding counts as new only when the
scan before it did not have it, so the skill says so before it offers one.

A formula Homebrew can upgrade also has an Upgrade button. A pinned formula has none. It runs
`/claude-bloodhounds:upgrade` with the formula's name. Claude lists its advisories and what the
upgrade does for each, runs `brew upgrade --dry-run`, shows every formula that would change, and
upgrades only after you approve that whole set.

A finding you fix in System Settings has an Open Settings button, which opens System Settings where
you make the change. The plugin changes no setting itself. The addresses come from a table in the mod,
tried on macOS 27.2:

| Finding | Opens |
| --- | --- |
| Remote Login, Screen Sharing, Remote Management | That service's sheet in General > Sharing |
| File Sharing | General > Sharing |
| The firewall is off | Network, where Firewall is one click away |
| FileVault is off | Privacy & Security > FileVault |
| A macOS or Command Line Tools update | General > Software Update |

Under Remote Login, Screen Sharing and Remote Management the pane adds: if your organisation manages
this Mac, ask its IT team before you turn it off.

## The brief

`/claude-bloodhounds:brief` reads the report, and scans first when the report is over 26 h old. It
explains the new findings and KEV entries, ranked by KEV, EPSS and exposure. Once it has checked the
versions, it says which possible KEV matches are real. For Zero Wire it reports each check's verdict and checks by hand only the
unverified checks and the possible matches.

Then it offers upgrades by name, for the vulnerable formulae that `brew outdated` lists. Upgrading
any other formula changes nothing. It skips a pinned formula, which `brew upgrade` leaves untouched,
and names the pin.

Each offer labels every advisory of the formula:

| Label | When |
| --- | --- |
| fixed by the upgrade | Homebrew's version is at or past the advisory's fixed version. |
| not fixed by the upgrade | Homebrew's version stays below it. Also an advisory `brew vulns` found in Homebrew's version itself, because it could not tell the installed one: that version is the upgrade's target. |
| fix unverified | The advisory names only a fix commit, a version that does not compare, or fixes on two or more release lines. |

A fixed version at or below the installed one belongs to another release line and does not count.
A `zero-wire` finding's labels come from a check of Homebrew's version instead; see
[Checking a formula match](#checking-a-formula-match). The report's Homebrew advisories table and the session-start note use the same labels.

A vulnerable formula Homebrew has no newer version of gets the fix "Homebrew has no newer version
yet", but only when Homebrew refreshed its list of versions within the 24 h before the scan. When
the list is older, or the scan can't tell its age, Homebrew may have a newer version the scan did
not see, so the fix says how many days ago Homebrew refreshed the list and to run `brew update`,
then scan again. The brief lists those formulae on a line of their own and never offers them: run
`brew update` yourself, since the scan and the brief never do. An advisory carried from an earlier
scan gets the same fix then. With a list refreshed within 24 h, a carried advisory whose formula is
not outdated now asks for a recheck
once `brew vulns` checks that formula again, since an upgrade may have fixed it.

For the formulae you pick, the brief first runs `brew upgrade --dry-run --formula <names>` and shows
every formula that would change. Homebrew also upgrades outdated dependencies and dependents, so the
list can be longer than your pick. Only after you approve that whole set does it run `brew upgrade
--formula <names>`. Then it scans again and shows what changed.

It never runs `softwareupdate -i`, cask upgrades, sharing changes or sudo. It prints those steps for
you. On a Mac enrolled in MDM, it says to ask IT before changing Remote Login, Screen Sharing or
Remote Management.

## The daily scan

`/claude-bloodhounds:schedule install` writes
`~/Library/LaunchAgents/com.github.hex.claude-bloodhounds.plist` and loads it with `launchctl
bootstrap gui/<uid>`. It scans once right away, then at 09:00 and at each login. Running install
again changes nothing that is current. It works from a plugin installed from a marketplace or kept in
`~/.claude/skills`. `schedule status` and `schedule uninstall` do what they say. Uninstall removes the
logs and keeps the scan results. The scheduled scans write their output to
`~/Library/Logs/claude-bloodhounds/`.

The agent runs a copy of `bin/bloodhounds` at
`~/Library/Application Support/claude-bloodhounds/runtime/bloodhounds`, because the plugin's own
folder changes with each version. When the copy's bytes differ from the plugin's, the session-start
hook replaces it, one session at a time, in a session of the install that ran `schedule install` with
the same data folder. A session started without `BLOODHOUNDS_DATA_DIR` never refreshes a copy whose
agent names the folder that variable set. A refresh replaces the file in one rename, so a refresh
stopped partway leaves the last whole copy in place and the next session start finishes the job.
`schedule install` replaces a copy that differs. Install, uninstall and a refresh take turns on
`runtime.lock` beside the copy's folder; uninstall leaves that file. Install also takes over an agent
the Python version installed and removes the copy that version kept in the data folder. Until you run
it, that agent scans with the Python version, whose `report.md` has no Claude Code plugins section.
When a Go scan couldn't read the plugin files, each Python run resolves the coverage finding it made
for them, and the next Go scan reports that finding as new. A check that ran and skipped some items
is `coverage:partial` in a Go scan and `coverage:collector` in a Python one, so each switch between
the two resolves one and reports the other as new. After a Python scan, the band counts such a skip as a
failed check and the brief lists it under Not checked, unless you suppressed that finding. The Python
version has no Zero Wire checks either: each Python run resolves every `zero-wire` finding, so the band
shows no Zero Wire match, and the next Go scan reports each one still affected as new. The Python
version also never reads the age of Homebrew's list of versions: its fix says "Homebrew has no newer
version yet" for a formula `brew outdated` does not list, whatever the age of that list.

Each run first checks that Claude Code still lists the plugin, by name, so a disabled plugin still
counts: it reads `installed_plugins.json` in Claude Code's plugins folder (`~/.claude/plugins/` by
default) for a marketplace install, or checks that the plugin's
folder in `~/.claude/skills` still exists. When Claude Code no longer lists it, or the check can't
tell, the run skips its scan, exits with code 0 and writes one line to `scan.err.log` saying why and
how to remove the agent. Reinstalling the plugin makes it scan again, with the copy it has until a
session start refreshes it. A rewritten
`installed_plugins.json` that leaves the plugin out also stops the scans, until Claude Code lists the
plugin again. The session-start note says when the agent runs the Python version's command, comes
from another version, or belongs to an install Claude Code no longer lists; `schedule install`
fixes each.

## The guard

A PreToolUse hook on Bash denies, with a reason, a command whose text names an action that:

- disables SIP (`csrutil disable`, `csrutil authenticated-root disable`),
- turns off Gatekeeper (`spctl --master-disable`, `--global-disable`) or the user's approval of
  kernel extensions (`spctl kext-consent disable`),
- turns off FileVault (`fdesetup disable`),
- removes configuration profiles (`profiles remove`, `-R`, `-D`),
- turns off the application firewall (`socketfilterfw --setglobalstate off`),
- unloads or kills a CrowdStrike, Jamf or JumpCloud agent (`launchctl bootout`, `unload`, `remove`,
  `disable` or `kill`, and `kill`, `pkill` or `killall`, with the agent's name within 200 characters
  after it), runs `falconctl unload` or `uninstall`, removes the Jamf framework (`jamf
  removeFramework`), or uninstalls a system extension (`systemextensionsctl uninstall`).

It matches text and reads no shell syntax. Because of that, it also denies a harmless command that
only mentions one of these, such as `rg 'csrutil disable' .` or a commit message. Run that one
yourself in a terminal. It misses a command assembled at run time. Every other command passes with
no output. [The guard's limits](../SECURITY.md#the-guards-limits) in SECURITY.md has the details.

## Uninstall

Remove the daily scan first, then the plugin:

1. Run `/claude-bloodhounds:schedule uninstall`.
2. Uninstall the plugin.

Uninstalling the plugin deletes its data folder but leaves the LaunchAgent loaded and its copy in
`~/Library/Application Support/claude-bloodhounds/`, and launchd still starts it every day. Each run
then skips its scan, and `scan.err.log` names the commands that remove the agent:
`/claude-bloodhounds:schedule uninstall` from any installed claude-bloodhounds, or
`launchctl bootout gui/<uid>/com.github.hex.claude-bloodhounds`, `rm -f` of its file in
`~/Library/LaunchAgents/` and `rm -rf` of the copy's folder. Reinstalling the plugin makes it scan
again.

## The command line

The skills call `bin/bloodhounds` by its full path with `--data-dir "${CLAUDE_PLUGIN_DATA}"`. In a
terminal, run it by its full path with `--data-dir` naming the plugin's data folder, or with
`BLOODHOUNDS_DATA_DIR` set, which wins over `--data-dir`.

| Command | What it does |
| --- | --- |
| `bloodhounds scan [--data-dir DIR]` | Collect, refresh KEV and EPSS, analyze, write the files below, print a summary line |
| `bloodhounds status [--data-dir DIR]` | Print the session-start note as JSON, or nothing |
| `bloodhounds brief [--json] [--data-dir DIR]` | Print the open findings ranked and grouped, with source links, as Markdown, or as JSON for the pane |
| `bloodhounds suppress <fingerprint> --reason <text> --days <n> [--data-dir DIR]` | Suppress a finding |
| `bloodhounds data-dir [--data-dir DIR]` | Print the data folder, after creating it and making it private |
| `bloodhounds schedule install --plugin-root DIR`, `uninstall`, `status`, each with `[--data-dir DIR]` | The daily scan |
| `bloodhounds scan --scheduled --data-dir DIR --installed-as PATH [--plugin-id ID]` | The daily scan's run, from the copy only |
| `bloodhounds guard` | The PreToolUse hook. It reads the hook JSON on stdin. |

| Exit code | Meaning |
| --- | --- |
| 0 | Done |
| 1 | A malformed state file, no scan report for `brief`, hook input that is not JSON, a launchctl failure, or another OS error, such as a data folder it can't create |
| 2 | Usage, no usable data folder, a `schedule install` it refuses, or `scan --scheduled` run from anywhere but the copy |
| 3 | Another scan holds the lock |

## The data folder

Claude Code sets `$CLAUDE_PLUGIN_DATA`, `--data-dir` overrides it, and `BLOODHOUNDS_DATA_DIR`
overrides both. With none of them, every command except `guard` exits 2.

| File | Written by |
| --- | --- |
| `snapshot.json` | The scan: everything it collected |
| `kev.json`, `epss.json`, `zero_wire.json` | The scan: the last good KEV catalog, EPSS scores and Zero Wire briefings |
| `osv.json` | The scan: the OSV records its last Zero Wire checks used, each with its fetch time |
| `findings.json`, `report.md` | The scan: the analysis, and the same as a report |
| `suppressions.json`, `suppressions.lock` | `bloodhounds suppress` |
| `runtime.lock` | `schedule install` and `uninstall`, while they remove the Python version's copy |
| `scan.lock` | The scan, as a lock |

The scan reaches four hosts: the KEV catalog at `www.cisa.gov`, the EPSS API at `api.first.org`, the
Zero Wire feed at `radar.cloudflare.com` and OSV's API at `api.osv.dev`.
`brew vulns` queries OSV on its own. [Network](../SECURITY.md#network) in SECURITY.md says what each
one gets.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| "no data folder" | Run it from Claude Code, or set `BLOODHOUNDS_DATA_DIR`. |
| "another scan is already running" | Wait for it. The lock is an flock on `scan.lock`, released when the scan's process exits, so it never goes stale. |
| A section reads unknown | The Coverage section of `report.md` gives the command's error. `softwareupdate` needs the network. |
| `coverage:partial` says a check skipped items | The Coverage section of `report.md` says what the scan skipped and why: a name, version, advisory id, severity or fixed version the scan doesn't accept, a control or invisible character, or an `Info.plist` it can't read. It names an item only where the name is safe to show: it counts the apps and system extensions it skipped, leaves out a package name or advisory id it refused, and names 20 apps whose `Info.plist` it can't read, then counts the rest. Check those items yourself. A rerun skips them again until they change. |
| `coverage:brew-vulns-incomplete` lists formulae from taps | `brew vulns` skips formulae from untrusted taps until you run `brew trust` on them. |
| A fix says to run `brew update` | Homebrew last refreshed its list of versions over 24 h before the scan, or the scan can't tell when, so it may have newer versions than the scan saw. Run `brew update`, then scan again. Homebrew refreshes the list by itself only when you run a `brew` command such as `install`, `upgrade` or `outdated`, and never when your shell sets `HOMEBREW_NO_AUTO_UPDATE` without `HOMEBREW_FORCE_API_AUTO_UPDATE`. A Mac where no such command ran in the last day gets this fix on every scan. A Homebrew that reads its formulae from taps (`HOMEBREW_NO_INSTALL_FROM_API`) gets it too: it downloads no list, so the scan finds none, or one left from before the setting, and `brew update` does not change that. |
| A scheduled scan did not run | The error is in `~/Library/Logs/claude-bloodhounds/scan.err.log`. `/claude-bloodhounds:schedule status` says whether launchd has the agent loaded. |
| "is not a schema 3 file" | Another version of claude-bloodhounds wrote `findings.json`. Delete it and scan again. The next scan starts over and reports everything as new. |
