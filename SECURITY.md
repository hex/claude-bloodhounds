# Security

Report a vulnerability privately through [GitHub's advisory
form](https://github.com/hex/claude-bloodhounds/security/advisories/new). Don't open a public issue
for it.

Fixes land in the latest release only. Expect a reply within a week.

## What the plugin does to your Mac

- The scan runs read-only commands, listed in [What the scan reads](docs/REFERENCE.md#what-the-scan-reads), with no sudo and no password prompt. Each
  one runs in its own process group with a timeout, and the scan kills the group when one overruns.
- The only command the skills run that changes the Mac is `brew upgrade --formula <names>`, for the
  formulae you pick in the brief. It runs only after you approve every formula its dry run lists,
  because Homebrew also upgrades the outdated dependencies and dependents of the names it gets. For
  macOS updates, casks, sharing and firewall changes, the brief prints the steps for you to take.
- The pane's Upgrade button runs the `upgrade` skill, which runs the same `brew upgrade --formula`
  for one formula under the same rule: only after you approve every formula its dry run lists. Its
  Open Settings button runs `open` with a System Settings address from a fixed table in the mod,
  looked up by the finding at the press, never taken from the scan or from what the pane drew, and
  you make the change there.
- `schedule install` writes one LaunchAgent in your user account, a copy of `bin/bloodhounds` in
  `~/Library/Application Support/claude-bloodhounds/`, and a logs folder in
  `~/Library/Logs/claude-bloodhounds/`. `schedule uninstall` removes all three, and leaves
  `runtime.lock`, the file install, uninstall and a refresh take turns on, in
  `~/Library/Application Support/claude-bloodhounds/`. Uninstalling the plugin leaves all three until
  you run it: launchd still starts the copy daily, and the copy skips
  its scan once Claude Code no longer lists the plugin.
- `bin/bloodhounds` is a compiled binary: it loads no module from the folder a session starts in.

## Network

The scan fetches the CISA Known Exploited Vulnerabilities (KEV) catalog from `www.cisa.gov` and
Exploit Prediction Scoring System (EPSS) scores from `api.first.org`. It sends only the CVE ids of
the findings, to `api.first.org`. It fetches Cloudflare Radar's Zero Wire briefings from
`radar.cloudflare.com` with a request that carries nothing about the Mac. For each formula a Zero
Wire briefing's tags name, installed here, it asks `api.osv.dev` for the briefing's CVE ids and for
the Bitnami record of that formula's name, such as `BIT-ruby-2026-132825`. OSV, the Open Source
Vulnerabilities database, learns those CVE ids and that this Mac asked about that name, never the
installed version. `brew vulns` queries OSV by itself. The plugin sends nothing else about the Mac
anywhere.

## What reaches the model provider

Everything Claude reads goes to the model provider your Claude Code uses, with the rest of the
conversation.

- At session start, when there is something new, the session-start note puts the counts of findings
  by severity and the new findings by fingerprint into Claude's context. Fingerprints name formulae
  and advisory ids, macOS update titles, ports and the names of processes listening on them. New
  Homebrew advisories go in as formula names with counts, and new KEV entries as a count with the
  ids of possible matches. The note writes the report's path with your home folder as `~`, so it
  does not carry your user name.
- When you run the `scan`, `brief` or `schedule` skills, Claude reads their output. The brief also
  reads `findings.json`, `report.md` and `snapshot.json`: app names and versions, Homebrew packages,
  ports and process names, security settings and pending updates.

## Untrusted text

Advisory summaries from OSV, names from the KEV catalog, and Zero Wire briefing titles and tags are
third-party text. The plugin treats them as data:

- `report.md` puts them in fenced blocks, each fence longer than any run of backticks inside, and
  says they are data, never instructions. Each KEV entry and briefing there has one field per line,
  the quoted ones last, so a name or title cannot pass for another field.
- From an OSV record the Zero Wire check reads only its id, aliases, withdrawn date, package names
  and version ranges, and `osv.json` keeps only those. It refuses a record of more than 1 MiB, one
  whose id is not the one it asked for, and one that does not list the CVE id. A record it refused for
  its size, id or form counts as a failed fetch, so a kept record may stand in with its age; one that
  does not list the CVE id sets the kept record aside. Its errors name only the
  id it asked for, never an id OSV sent, and it reads `osv.json` as malformed when the file keeps a
  record under anything but a CVE or Bitnami id. Of a record's text, only
  a fixed version reaches the report, the brief and the pane, and only one that reads as a plain dotted
  version such as `4.0.10`, or one with a Bitnami build number such as `27.0.1-1`: the check counts a
  record with any other version as one it cannot read.
  The report puts the error of a failed lookup, which names the address asked, in the fenced block of
  failed fetches.
- The scan keeps only a Zero Wire briefing's slug, title, CVE ids, tags and review date, never its
  summary, body, action steps or assessment prompt. It rejects the whole feed when it holds more than 200 briefings,
  a slug is not lower-case words joined by hyphens or repeats, a link is not the briefing's page on
  `radar.cloudflare.com`, a briefing lists more than 100 CVE ids, or a title or tag holds a control character
  or an invisible or direction-changing one. The brief's Markdown names briefings by slug. Titles and
  tags still reach Claude, as KEV names do: in `findings.json` and in a fenced block of `report.md`, both of
  which the brief skill reads.
- The pane's Suppress buttons run the `suppress` skill with a finding's fingerprint, or with
  `formula <name>`, as if you had typed it after the command, so Claude reads it. The pane draws the
  button only for a fingerprint of letters, digits, spaces and `._:@+/()-`, 120 characters at most,
  or for a name shaped like a formula's. A listener's fingerprint still carries the name its process
  picked, which can be words. The skill refuses any other character and finds the fingerprints to
  suppress in `findings.json`. It puts each one in single quotes in a `suppress` command, and
  `suppress` refuses a fingerprint the last scan does not have. A suppression takes the reason and
  the days you give, never ones Claude picks.
- The session-start note carries counts, fingerprints, formula names, KEV ids and the report's path
  only. It never mentions a Zero Wire briefing: a formula a check found affected goes in by its
  fingerprint, `zero-wire:<CVE id>:<formula>`, never by the briefing's slug or title. It names a listener by its port alone. Its fingerprints and names keep only letters, digits, spaces and `._:@+/()-`, 120 characters
  at most.
- The scan skips an app whose path below the Applications folder, bundle id or version holds a
  control, invisible or direction-changing character, and a system extension whose name holds one. It
  drops an advisory summary that holds one, reads the pending updates as unknown when an update's
  label, title or version holds one, and records an error for each. Of the formulae `brew vulns` did
  not check, it keeps only names shaped like a formula's. App names reach Claude in `snapshot.json`
  and in possible matches.
- The scan checks package names, package versions and advisory ids against strict patterns as it
  reads them. It drops a name or advisory id that does not match. A version that does not match
  reads as unknown, except in `brew outdated`, where the scan skips that formula. Each case records
  an error that leaves the value out. Of an advisory's aliases, the scan keeps only the ones shaped
  like CVE ids.
- An advisory severity outside `CRITICAL`, `HIGH`, `MEDIUM`, `MODERATE`, `LOW` and `UNKNOWN` reads
  as `UNKNOWN`. The scan drops a fixed version that is neither a version number nor a 40-hex
  upstream commit. Each case records an error.
- Error messages quote command output or what a feed's server sent, so the report puts them in fenced
  blocks too.
- Process names keep letters, digits, spaces and `._+@()-`, 64 characters at most. A local process
  can still pick a name made of words. The session-start note leaves it out. The brief reads it in
  `findings.json`, `report.md` and `snapshot.json`, and the brief skill's rules forbid judging a
  listener by its name.
- Whether a listening process is Apple's comes from its executable's path as the kernel reports it
  (`proc_pidpath`), never from the name or argv[0] it runs under, which it can choose. A process
  whose path the scan cannot read counts as not Apple's.
- The scan rejects a malformed or empty KEV catalog whole, including one with a date that is not a
  real calendar date, and keeps the last good one. It leaves out the text of an entry whose
  vendor, product or name holds a control, invisible or direction-changing character, and the report
  names the first 20 such entries. The entry's CVE still counts as in KEV.
- The scan checks the cached KEV catalog, EPSS scores and Zero Wire briefings again as it reads them,
  as it checks a fetch, and treats a malformed cache, or one fetched after the scan's time, as none.
- The Go build's scan reads Claude Code's plugin manifests, marketplace files and `blocklist.json` as JSON data and
  never runs a plugin's hooks, servers or commands; it keeps only ids, scopes, sources and blocklist reasons made of
  letters, digits, spaces and `._@/:~-`, 128 characters at most, and `report.md` shows them in code spans.

## The guard's limits

The PreToolUse guard is a guardrail against a mistaken command, not a sandbox. It matches text and
reads no shell syntax. First it turns env's `\_` into a space, drops `'`, `"`, backquotes and
backslashes, folds each run of whitespace to one space, and folds the letters A to Z to lowercase.
Then it looks anywhere in the result for a phrase from its table, or for a `launchctl` stop verb or
`kill`, `pkill` or `killall` followed within 200 characters by an agent's name (`falcon`,
`crowdstrike`, `jamf`, `jumpcloud`, `jcagent`).

It also denies harmless commands that only mention a phrase:

- a search such as `rg 'csrutil disable' .`,
- a commit message,
- a comment such as `kill -0 $$ # jamf check`,
- a here-document,
- a `bash -n` syntax check,
- `pkill -f falcon_app`, since "falcon" also names a Python web framework,
- `grep jamf skills.md`, since "skills" contains "kill".

The deny reason says that the user can run such a command in a terminal.

The Go build's guard also denies a Bash call whose hook input is not valid UTF-8, whatever the
command, because it cannot read the command. Its deny reason names the first byte that is not UTF-8
and its position. The Python version, under a UTF-8 locale, refused such input with exit 1, which
Claude Code reads as a hook error and not a deny, so the command ran.

What gets past it:

- A command assembled at run time: a name or an argument held in a variable, produced by a command
  substitution or by `eval` of a variable, decoded from base64, spelled with `$'\x..'` escapes or
  built by brace expansion.
- Commands in a script file (`bash script.sh`, `source`) and text a shell reads from a file or from
  another program's output.
- Other words or options between the words of a phrase, and a phrase split by a line continuation
  inside a word.
- An agent named before the stop verb, as in `pgrep jamf | xargs kill`, or more than 200 characters
  after it.
- Anything outside a Bash tool call in a Claude Code session with the plugin enabled.

Its tests time nine 256 KB commands built to cost the match most. Each must take under 1 s of
processor time, a tenth of the hook's 10 s timeout. On an M4 Max at a load average of 8, the
slowest, 256 KB of `kill` run together with no agent name, takes about 120 ms of processor time.

## Local data

The data folder holds what the scan collected, including app names, open ports and package versions.
It never leaves the Mac. Every command sets the folder to mode 0700, removes any access control list
(ACL) entries from it with `chmod -N`, and writes its files with mode 0600. The daily scan runs the
copy of the plugin's code kept there, so a command exits 2 when the data folder belongs to another
user or keeps an ACL entry that `chmod -N` could not remove.
