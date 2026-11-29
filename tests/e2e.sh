#!/bin/bash
# ABOUTME: End-to-end check on this Mac: two real scans into a temp data folder, then the session-start status.
# ABOUTME: Prints counts only, never machine data. Needs the network for KEV and EPSS; takes two to three minutes.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd -P)
data=$(mktemp -d "${TMPDIR:-/tmp}/bloodhounds-e2e.XXXXXX")
trap 'rm -rf "$data"' EXIT

bloodhounds() {
  BLOODHOUNDS_DATA_DIR="$data" /usr/bin/python3 -I -S "$root/bin/bloodhounds" "$@"
}

for run in 1 2; do
  start=$(date +%s)
  bloodhounds scan >"$data/scan-$run.out"
  /usr/bin/python3 -I -S - "$data" "$run" "$(($(date +%s) - start))" <<'PY'
import json, os, sys
data, run, seconds = sys.argv[1], sys.argv[2], sys.argv[3]
snapshot = json.load(open(os.path.join(data, "snapshot.json")))
doc = json.load(open(os.path.join(data, "findings.json")))
assert snapshot["schema"] == 3 and doc["schema"] == 3, "unexpected schema"
assert os.path.getsize(os.path.join(data, "report.md")) > 0, "report.md is empty"
known = lambda section: sum(1 for v in snapshot[section].values() if v != "unknown")
brew = snapshot["brew"]
vulns = brew["vulns"]
print("scan {}: {} s; posture known {}/5, sharing known {}/4, updates {}, listeners {}, apps {}, brew {}".format(
    run, seconds, known("posture"), known("sharing"),
    "unknown" if snapshot["pending_updates"] is None else len(snapshot["pending_updates"]),
    "unknown" if snapshot["listeners"] is None else len(snapshot["listeners"]),
    len(snapshot["apps"]),
    "absent" if not brew["present"] else "vulns {}".format(
        "unknown" if vulns is None else "complete" if vulns["complete"] else "incomplete")))
print("  collector errors: {}".format(", ".join(sorted({e["collector"] for e in snapshot["errors"]})) or "none"))
c = doc["counts"]
print("  findings: {} critical, {} high, {} medium, {} low, {} info; {} new, {} resolved; KEV {}, EPSS {}, {} new KEV entries".format(
    c["critical"], c["high"], c["medium"], c["low"], c["info"], c["new"], c["resolved"],
    doc["kev"]["status"], doc["epss"]["status"], len(doc["new_kev"])))
if run == "2":
    assert c["new"] == 0, "the second scan reported {} new findings".format(c["new"])
    assert not doc["new_kev"], "the second scan reported new KEV entries"
PY
done

/usr/bin/python3 -I -S - "$root" "$data" <<'PY'
import os, subprocess, sys, time
root, data = sys.argv[1], sys.argv[2]
command = ["/usr/bin/python3", "-I", "-S", os.path.join(root, "bin", "bloodhounds"), "status"]
env = {"PATH": "/usr/bin:/bin", "BLOODHOUNDS_DATA_DIR": data}
times = []
for _ in range(10):
    start = time.monotonic()
    result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=10)
    times.append((time.monotonic() - start) * 1000)
    assert result.returncode == 0 and result.stderr == "", result
    assert result.stdout == "", "status printed something after two clean scans"
times.sort()
print("status: prints nothing after the second scan; median {:.0f} ms, slowest {:.0f} ms over 10 runs".format(times[5], times[-1]))
assert times[5] < 300, "status took {:.0f} ms in the median run".format(times[5])
PY
echo "e2e: OK"
