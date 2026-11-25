# Testing

## Unit checks

```bash
bash tests/run.sh
```

It runs every `tests/test_*.py` under `/usr/bin/python3 -I -S`, the interpreter the plugin uses, in
about two minutes. The tests drive the real collectors against a fake Mac: each command is a script
that answers from files (`tests/support.py`), with the argument lists the plugin really passes.
The KEV catalog and EPSS come from a feed server on 127.0.0.1. All data in them is synthetic.

| File | What it proves |
| --- | --- |
| `test_kev_join.py` | A formula advisory whose CVE is in KEV comes out critical, joined by its id and by an alias; one that is not stays high. |
| `test_collectors.py` | A failed or timed-out command leaves its section unknown and the report says so; an unknown firewall rates like an off one; findings of a failed section carry forward; no Homebrew means no brew findings; `brew vulns` exiting 1 with JSON still yields its findings, and without JSON records an error; a cask list brew cannot produce keeps the formula list; an incomplete `brew vulns` lists what it missed; the scan skips the header rows of the system extension list. |
| `test_diff.py` | The same state twice has nothing new the second time; a listener keeps its fingerprint when its pid changes; Apple's processes are not findings; a suppression hides a finding until it expires; suppressing an unknown fingerprint fails. |
| `test_feeds.py` | A failed KEV fetch uses the cache and gives its age; with no cache KEV is unknown; the cache is not fetched again within 20 h; a failed EPSS fetch leaves scores unknown; New in KEV lists only what the last scan had not seen. |
| `test_lock.py` | A second scan exits 3 with a message while the first holds the lock. |
| `test_status.py` | The exact session-start output for a missing report, new findings and KEV entries, and a stale report; nothing when nothing is new; status writes nothing in the data folder; advisory text never reaches its output. |
| `test_guard.py` | The guard denies each command form on its list, with the reason, behind wrappers, keywords, `bash -c` and here-documents fed to a shell; ordinary commands, `csrutil status` among them, and searches, commit messages and here-documents that quote a denied command pass with no output; the guard decides each of fifteen 256 KB commands built to cost a reader most in under 50 ms. |
| `test_schedule.py` | Install writes the LaunchAgent and a working copy of the command-line tool, and a second install changes nothing; the agent's command runs the copy under `-I -S`, and once the copy is gone exits 1 naming the commands that remove the agent; status refreshes a copy from another version; eight sessions starting together leave one whole copy; install repairs a copy with a file missing or cut short; uninstall removes what install wrote. A fake `launchctl` and a temp `HOME` keep the real launchd untouched. |

## End to end, on this Mac

```bash
bash tests/e2e.sh
```

It runs the real `bin/bloodhounds scan` twice into a temp data folder, then the session-start
status ten times. It checks that the snapshot and findings parse, that report.md exists, that the
second scan reports no new findings and no new KEV entries, that status prints nothing after it, and
that the slowest status run, interpreter start included, takes under 300 ms. It prints counts and
the names of failed checks only, never machine data, and removes the temp folder. It needs the
network and takes two to three minutes. It never installs the schedule.
