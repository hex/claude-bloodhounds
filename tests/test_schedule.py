"""The daily schedule: a LaunchAgent in a temp HOME, a runnable copy of the CLI, and a fake launchctl.

The fake keeps its own loaded state, so no test ever loads a real job.
"""
import json
import os
import plistlib
import shutil
import subprocess
import tempfile
import unittest

from tests.support import PYTHON, ROOT

LABEL = "com.github.hex.claude-bloodhounds"
FAKE_LAUNCHCTL = """#!/bin/bash
echo "$*" >> '{log}'
case "$1" in
  print) [ -f '{state}' ] && exit 0; exit 113 ;;
  bootstrap) touch '{state}'; exit 0 ;;
  bootout) [ -f '{state}' ] && {{ rm '{state}'; exit 0; }}; echo "Boot-out failed: 3: No such process" >&2; exit 3 ;;
esac
exit 99
"""


def plugin_version():
    with open(os.path.join(ROOT, ".claude-plugin", "plugin.json")) as handle:
        return json.load(handle)["version"]


class ScheduleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bloodhounds-schedule-")
        self.home = os.path.join(self.tmp, "home")
        self.data = os.path.join(self.tmp, "data")
        os.makedirs(self.home)
        os.makedirs(self.data)
        self.log = os.path.join(self.tmp, "launchctl.log")
        self.launchctl = os.path.join(self.tmp, "launchctl")
        with open(self.launchctl, "w") as handle:
            handle.write(FAKE_LAUNCHCTL.format(log=self.log, state=os.path.join(self.tmp, "loaded")))
        os.chmod(self.launchctl, 0o755)
        self.plist = os.path.join(self.home, "Library", "LaunchAgents", LABEL + ".plist")
        self.runtime = os.path.join(self.data, "runtime")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def schedule(self, action):
        from bloodhounds import schedule
        return getattr(schedule, action)(self.data, ROOT, self.home, [self.launchctl], 501)

    def calls(self):
        with open(self.log) as handle:
            lines = handle.read().splitlines()
        os.remove(self.log)
        return lines

    def run_cli(self, bin_path, *args):
        return subprocess.run(PYTHON + [bin_path] + list(args), capture_output=True, text=True, timeout=30,
                              env={"PATH": "/usr/bin:/bin", "BLOODHOUNDS_DATA_DIR": self.data, "HOME": self.home})

    def test_install_writes_the_agent_and_a_runnable_copy_then_converges(self):
        self.schedule("install")

        with open(self.plist, "rb") as handle:
            agent = plistlib.load(handle)
        self.assertEqual(agent, {
            "Label": LABEL,
            "ProgramArguments": ["/usr/bin/python3", "-I", "-S", os.path.join(self.runtime, "bin", "bloodhounds"), "scan"],
            "EnvironmentVariables": {"BLOODHOUNDS_DATA_DIR": self.data},
            "StartCalendarInterval": {"Hour": 9, "Minute": 0},
            "RunAtLoad": True,
            "ProcessType": "Background",
            "StandardOutPath": os.path.join(self.data, "logs", "scan.out.log"),
            "StandardErrorPath": os.path.join(self.data, "logs", "scan.err.log"),
        })
        self.assertEqual(self.calls(), ["print gui/501/" + LABEL, "bootstrap gui/501 " + self.plist])
        copy = self.run_cli(os.path.join(self.runtime, "bin", "bloodhounds"), "status")
        self.assertEqual((copy.returncode, copy.stderr), (0, ""))
        self.assertIn("no scan report yet", json.loads(copy.stdout)["systemMessage"])

        self.schedule("install")
        self.assertEqual(self.calls(), ["print gui/501/" + LABEL])

    def test_session_start_refreshes_a_copy_from_another_version(self):
        self.schedule("install")
        manifest = os.path.join(self.runtime, ".claude-plugin", "plugin.json")
        with open(manifest, "w") as handle:
            json.dump({"name": "claude-bloodhounds", "version": "2000.1.1"}, handle)

        result = self.run_cli(os.path.join(ROOT, "bin", "bloodhounds"), "status")

        self.assertEqual((result.returncode, result.stderr), (0, ""))
        with open(manifest) as handle:
            self.assertEqual(json.load(handle)["version"], plugin_version())

    def test_uninstall_unloads_and_removes_everything_it_wrote(self):
        self.schedule("install")
        self.calls()

        self.schedule("uninstall")

        self.assertEqual(self.calls(), ["bootout gui/501/" + LABEL])
        self.assertFalse(os.path.exists(self.plist))
        self.assertFalse(os.path.exists(self.runtime))
        self.schedule("uninstall")
        self.assertEqual(self.calls(), ["bootout gui/501/" + LABEL])


if __name__ == "__main__":
    unittest.main()
