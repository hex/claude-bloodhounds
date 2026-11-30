# claude-bloodhounds

<p align="center">
  <img src="assets/banner.svg" alt="Claude Code opens the bloodhounds pane on a made-up Mac and scrolls to a Homebrew advisory that is in the KEV catalog" width="984">
</p>
<p align="center"><sub>Example data: a made-up Mac, with made-up apps and CVE ids.</sub></p>

claude-bloodhounds is a Claude Code plugin that finds what is weak in your Mac's security and helps
you fix the Homebrew part. It scans the Mac with read-only commands: the macOS patch state, the
security settings, the sharing services, the open TCP ports, the apps and the Homebrew packages. It
checks the results against the CISA Known Exploited Vulnerabilities (KEV) catalog and FIRST's
Exploit Prediction Scoring System (EPSS), and compares them with the last scan. When something is
new, Claude gets a note at session start, explains what changed, and upgrades the Homebrew formulae
you pick once you approve them.

Nothing on the Mac changes without your approval. The scan never uses sudo and never asks for a
password. It covers only the Mac it runs on.

## Install

In Claude Code:

```
/plugin marketplace add hex/claude-marketplace
/plugin install claude-bloodhounds@hex-plugins
```

You need macOS 15 or later, on Apple silicon or Intel. The plugin runs one universal binary,
`bin/bloodhounds`, and needs no Python. Homebrew is optional. To check formulae for advisories, you
need a Homebrew with the `brew vulns` command. Without it, the report marks that part unknown.

To run it from a clone instead, see [Run from a clone](docs/REFERENCE.md#run-from-a-clone).

## First run

1. Run `/claude-bloodhounds:scan`. It takes about a minute, most of it in `softwareupdate` and `brew
   vulns`.
2. Run `/claude-bloodhounds:brief` to go through what it found.
3. To scan every day, run `/claude-bloodhounds:schedule install`. This step is optional.

## What you get

- A note at session start when there are new findings, new KEV entries, or no recent scan.
- A row above the prompt with the open findings, what is new and how old the scan is.
- The `scan`, `brief`, `schedule`, `suppress` and `upgrade` skills. Buttons in the pane run the last two.
- An optional daily scan at 09:00 and at login, as a LaunchAgent in your user account.
- A guard that blocks commands that switch off FileVault, System Integrity Protection (SIP),
  Gatekeeper, the firewall, configuration profiles or a security agent.

[SECURITY.md](SECURITY.md) covers what the plugin trusts, what leaves the Mac and what the guard
misses. [TESTING.md](TESTING.md) covers the unit checks and the end-to-end check on a real Mac.

## Uninstall

Remove the daily scan first, then the plugin:

1. Run `/claude-bloodhounds:schedule uninstall`.
2. Uninstall the plugin.

If you uninstall the plugin first, the daily scan's LaunchAgent stays loaded.
[Uninstall](docs/REFERENCE.md#uninstall) in the reference says what stays behind and how to remove it.

## Reference

[docs/REFERENCE.md](docs/REFERENCE.md) has the details:

- [What the scan reads](docs/REFERENCE.md#what-the-scan-reads) and
  [findings and severity](docs/REFERENCE.md#findings-and-severity)
- [New, resolved and suppressed](docs/REFERENCE.md#new-resolved-and-suppressed),
  [New in KEV](docs/REFERENCE.md#new-in-kev) and [Zero Wire briefings](docs/REFERENCE.md#zero-wire-briefings)
- [The session-start note](docs/REFERENCE.md#the-session-start-note),
  [the band](docs/REFERENCE.md#the-band-above-the-prompt), [the pane](docs/REFERENCE.md#the-pane) and
  [the brief](docs/REFERENCE.md#the-brief)
- [The daily scan](docs/REFERENCE.md#the-daily-scan) and [the guard](docs/REFERENCE.md#the-guard)
- [The command line](docs/REFERENCE.md#the-command-line), [the data folder](docs/REFERENCE.md#the-data-folder)
  and [troubleshooting](docs/REFERENCE.md#troubleshooting)
