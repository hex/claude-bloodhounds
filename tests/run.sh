#!/bin/bash
# ABOUTME: Runs every unit check under the interpreter the plugin uses, /usr/bin/python3 -I -S (Python 3.9).
# ABOUTME: Usage: tests/run.sh; exits non-zero when a check fails. tests/e2e.sh scans this Mac and runs on its own.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd -P)
cd "$root"
/usr/bin/python3 -I -S -m unittest discover -s tests -t . -p 'test_*.py' "$@"
