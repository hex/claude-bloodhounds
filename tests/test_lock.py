"""A second scan while one runs exits non-zero at once with a clear message."""
import errno
import fcntl
import json
import os
import subprocess
import time
import unittest

from tests.support import DOWN_URL, PYTHON, ROOT, ScanCase

DRIVER = """
import json, sys
sys.path.insert(0, sys.argv[1])
from datetime import datetime, timezone
from bloodhounds import scan
sources = json.load(open(sys.argv[3]))
scan.run(sys.argv[2], sources, datetime(2026, 11, 20, 9, tzinfo=timezone.utc), kev_url=sys.argv[4], epss_url=sys.argv[4])
"""


def lock_is_held(path):
    if not os.path.exists(path):
        return False
    fd = os.open(path, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except OSError as error:
        if error.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
            return True
        raise
    finally:
        os.close(fd)


class ConcurrentScanTest(ScanCase):
    def test_second_scan_exits_3_while_the_first_runs(self):
        self.mac.respond_fixed("softwareupdate", err="No new software available.\n", sleep=4)
        sources_file = os.path.join(self.tmp, "sources.json")
        with open(sources_file, "w") as handle:
            json.dump(self.mac.sources, handle)
        first = subprocess.Popen(PYTHON + ["-c", DRIVER, os.path.join(ROOT, "lib"), self.data, sources_file, DOWN_URL],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        lock = os.path.join(self.data, "scan.lock")
        deadline = time.monotonic() + 5
        while not lock_is_held(lock) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(lock_is_held(lock), "the first scan never took the lock")

        started = time.monotonic()
        second = self.cli("scan")
        elapsed = time.monotonic() - started

        self.assertEqual((second.returncode, second.stdout), (3, ""))
        self.assertEqual(second.stderr, "bloodhounds: another scan is already running (it holds {}). Wait for it to finish.\n".format(lock))
        self.assertLess(elapsed, 2.0)
        out, err = first.communicate(timeout=30)
        self.assertEqual((first.returncode, err), (0, ""))
        self.assertTrue(os.path.exists(os.path.join(self.data, "findings.json")))
        self.scan()


if __name__ == "__main__":
    unittest.main()
