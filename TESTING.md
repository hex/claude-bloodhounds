# Testing

## Unit checks

```bash
bash tests/run.sh
```

It runs every `tests/test_*.py` under `/usr/bin/python3 -I -S`, the interpreter the plugin uses, in
about three minutes. The tests drive the real collectors against a fake Mac: each command is a script
that answers from files (`tests/support.py`), with the argument lists the plugin really passes.
The KEV catalog and EPSS come from a feed server on 127.0.0.1. All data in them is synthetic.

| File | What it proves |
| --- | --- |
| `test_kev_join.py` | A formula advisory whose CVE is in KEV comes out critical, joined by its id and by an alias; one that is not stays high; the report has one row per formula, with its advisories fenced beneath. |
| `test_collectors.py` | A failed or timed-out command leaves its section unknown and the report says so; an unknown firewall rates like an off one; findings of a failed section carry forward; no Homebrew means no brew findings; `brew vulns` exiting 1 with JSON still yields its findings, and without JSON records an error; a cask list brew cannot produce keeps the formula list; an incomplete `brew vulns` lists what it missed, and the advisories of formulae it skipped, did not scan or could not tell the installed version of stay open, with the upgrade Homebrew has now; the fix offers `brew upgrade` only when Homebrew has a newer version, and labels each advisory fixed by the upgrade, not fixed by it, or fix unverified, counting only fixed versions above the installed one; the scan lists fixed versions and upstream commits and drops other values; `lsof` failing with a message reads unknown, and with no output reads no listeners; an unreadable app bundle is an error while the scan reads the other apps; Gatekeeper reads off although `spctl` exits 1; the scan skips the header rows of the system extension list. |
| `test_diff.py` | The same state twice has nothing new the second time; a listener keeps its fingerprint when its pid changes; Apple's processes are not findings, judged by the executable the kernel reports rather than the name a process runs under; a suppression hides a finding until it expires; suppressing an unknown fingerprint fails. |
| `test_feeds.py` | A failed KEV fetch uses the cache and gives its age; with no cache KEV is unknown; the cache is not fetched again within 20 h; a failed EPSS fetch leaves scores unknown; a catalog with an impossible date or no entries, and an EPSS score that is not a number from 0 to 1, fall back to the cache; New in KEV lists only what the last scan had not seen, and an entry dated after today hides nothing; a possible match needs a distinctive whole word, and an Apple entry matches only when its product names macOS, OS X, Safari, WebKit, Xcode, Multiple Products or an Apple app installed here. |
| `test_lock.py` | A second scan exits 3 with a message while the first holds the lock. |
| `test_status.py` | The exact session-start output for a missing report, new findings and KEV entries, and a stale report; a long list stops near 800 characters; the report's path starts with `~`; nothing when nothing is new; a findings file of another schema makes status say to delete it and scan again, and scan and suppress refuse it; status writes nothing in the data folder but makes it private, mode 0700 with no access control list entries, exits 2 when an entry stays, and refuses a folder another user owns; advisory text and package versions that are not version text never reach its output or the report outside fences. |
| `test_guard.py` | The guard denies each phrase on its list with its reason, wherever it stands in the command and whatever quotes, backslashes, whitespace or letter case split or spell it, and a stop verb followed by an agent's name; it denies searches, commit messages, comments, `bash -n` syntax checks and here-documents that mention a phrase too; ordinary commands, `csrutil status` and `launchctl print` among them, pass with no output; the guard decides each of nine 256 KB commands built to cost the match most in under 1 s of processor time. |
| `test_schedule.py` | Install writes the LaunchAgent and a working copy of the command-line tool, and a second install changes nothing; the agent's command runs the copy under `-I -S`, and once the copy is gone exits 1 naming the commands that remove the agent; status refreshes a copy from another version; eight sessions starting together leave one whole copy; a refresh killed at any step leaves a whole copy, and the next session start finishes it; install repairs a copy with a file missing or cut short; uninstall removes what install wrote. A fake `launchctl` and a temp `HOME` keep the real launchd untouched. |

## End to end, on this Mac

```bash
bash tests/e2e.sh
```

It runs the real `bin/bloodhounds scan` twice into a temp data folder, then the session-start
status ten times. It checks that the snapshot and findings parse, that report.md exists, that the
second scan reports no new findings and no new KEV entries, that status prints nothing after it, and
that the median of the ten status runs, interpreter start included, takes under 300 ms. It prints counts and
the names of failed checks only, never machine data, and removes the temp folder. It needs the
network and takes two to three minutes. It never installs the schedule.
