"""The daily schedule: a LaunchAgent in a temp HOME, a runnable copy of the CLI, and a fake launchctl.

The fake keeps its own loaded state, so no test ever loads a real job.
"""
import json
import os
import plistlib
import shlex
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


COPIED = ("bin", "lib", ".claude-plugin")


def tree(root, names=None):
    """Every file under root (or under the named folders in it) with its bytes, leaving out compiled Python."""
    files = {}
    for top in names or [""]:
        for folder, dirs, filenames in os.walk(os.path.join(root, top)):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for name in filenames:
                path = os.path.join(folder, name)
                with open(path, "rb") as handle:
                    files[os.path.relpath(path, root)] = handle.read()
    return files


def plugin_version():
    with open(os.path.join(ROOT, ".claude-plugin", "plugin.json")) as handle:
        return json.load(handle)["version"]


class ScheduleTest(unittest.TestCase):
    def setUp(self):
        # A space in every path, as in a home folder named "Jane Roe".
        self.tmp = tempfile.mkdtemp(prefix="bloodhounds schedule-")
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
        self.logs = os.path.join(self.home, "Library", "Logs", "claude-bloodhounds")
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

    def agent(self):
        with open(self.plist, "rb") as handle:
            return plistlib.load(handle)

    def run_agent(self):
        """Runs the agent's command with its environment, as launchd would."""
        agent = self.agent()
        return subprocess.run(agent["ProgramArguments"], capture_output=True, text=True, timeout=30,
                              env=dict(agent["EnvironmentVariables"], PATH="/usr/bin:/bin", HOME=self.home))

    def run_cli(self, bin_path, *args):
        return subprocess.run(PYTHON + [bin_path] + list(args), capture_output=True, text=True, timeout=30,
                              env={"PATH": "/usr/bin:/bin", "BLOODHOUNDS_DATA_DIR": self.data, "HOME": self.home})

    def test_install_writes_the_agent_and_a_runnable_copy_then_converges(self):
        self.schedule("install")

        agent = self.agent()
        del agent["ProgramArguments"]
        self.assertEqual(agent, {
            "Label": LABEL,
            "EnvironmentVariables": {"BLOODHOUNDS_DATA_DIR": self.data},
            "StartCalendarInterval": {"Hour": 9, "Minute": 0},
            "RunAtLoad": True,
            "ProcessType": "Background",
            "StandardOutPath": os.path.join(self.logs, "scan.out.log"),
            "StandardErrorPath": os.path.join(self.logs, "scan.err.log"),
        })
        self.assertTrue(os.path.isdir(self.logs))
        self.assertEqual(self.calls(), ["print gui/501/" + LABEL, "bootstrap gui/501 " + self.plist])
        copy = self.run_cli(os.path.join(self.runtime, "bin", "bloodhounds"), "status")
        self.assertEqual((copy.returncode, copy.stderr), (0, ""))
        self.assertIn("no scan report yet", json.loads(copy.stdout)["systemMessage"])

        self.schedule("install")
        self.assertEqual(self.calls(), ["print gui/501/" + LABEL])

    def test_the_agent_runs_the_copy_isolated_and_says_how_to_remove_itself_once_the_copy_is_gone(self):
        self.schedule("install")
        with open(os.path.join(self.runtime, "bin", "bloodhounds"), "w") as handle:
            handle.write("import sys\nprint(sys.argv[1:], sys.flags.isolated, sys.flags.no_site)\n")

        ran = self.run_agent()

        self.assertEqual((ran.returncode, ran.stdout, ran.stderr), (0, "['scan'] 1 1\n", ""))

        shutil.rmtree(self.data)
        ran = self.run_agent()

        self.assertEqual((ran.returncode, ran.stdout), (1, ""))
        message, remove = ran.stderr.split(" Remove this schedule: ")
        self.assertEqual(message, (
            "claude-bloodhounds: the daily scan cannot run: {} is missing. Uninstalling the plugin deletes its data folder "
            "and this copy with it.").format(os.path.join(self.runtime, "bin", "bloodhounds")))
        self.assertEqual(shlex.split(remove), ["launchctl", "bootout", "gui/501/" + LABEL, "&&", "rm", self.plist])

    def test_session_start_refreshes_a_copy_from_another_version(self):
        self.schedule("install")
        manifest = os.path.join(self.runtime, ".claude-plugin", "plugin.json")
        with open(manifest, "w") as handle:
            json.dump({"name": "claude-bloodhounds", "version": "2000.1.1"}, handle)

        result = self.run_cli(os.path.join(ROOT, "bin", "bloodhounds"), "status")

        self.assertEqual((result.returncode, result.stderr), (0, ""))
        with open(manifest) as handle:
            self.assertEqual(json.load(handle)["version"], plugin_version())

    def test_sessions_starting_together_refresh_the_copy_once_and_whole(self):
        self.schedule("install")
        manifest = os.path.join(self.runtime, ".claude-plugin", "plugin.json")
        with open(manifest, "w") as handle:
            json.dump({"name": "claude-bloodhounds", "version": "2000.1.1"}, handle)

        sessions = [subprocess.Popen(PYTHON + [os.path.join(ROOT, "bin", "bloodhounds"), "status"], stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True,
                                     env={"PATH": "/usr/bin:/bin", "BLOODHOUNDS_DATA_DIR": self.data, "HOME": self.home})
                    for _ in range(8)]
        results = [(session.wait(timeout=30), session.stderr.read()) for session in sessions]
        for session in sessions:
            session.stdout.close()
            session.stderr.close()

        self.assertEqual(results, [(0, "")] * 8)
        self.assertEqual(tree(self.runtime), tree(ROOT, COPIED))
        self.assertEqual(sorted(os.listdir(self.data)), ["runtime", "runtime.lock"])

    def test_install_repairs_an_incomplete_copy(self):
        self.schedule("install")
        os.remove(os.path.join(self.runtime, "bin", "bloodhounds"))
        with open(os.path.join(self.runtime, "lib", "bloodhounds", "scan.py"), "w") as handle:
            handle.write("import")
        os.makedirs(os.path.join(self.data, ".runtime-interrupted", "lib"))

        self.assertEqual(self.schedule("install"), "the daily scan was already installed; refreshed its copy of the CLI")

        self.assertEqual(tree(self.runtime), tree(ROOT, COPIED))
        self.assertEqual(sorted(os.listdir(self.data)), ["runtime", "runtime.lock"])

    def test_uninstall_unloads_and_removes_everything_it_wrote(self):
        self.schedule("install")
        self.calls()

        self.schedule("uninstall")

        self.assertEqual(self.calls(), ["bootout gui/501/" + LABEL])
        self.assertFalse(os.path.exists(self.plist))
        self.assertFalse(os.path.exists(self.runtime))
        self.assertFalse(os.path.exists(self.logs))
        self.schedule("uninstall")
        self.assertEqual(self.calls(), ["bootout gui/501/" + LABEL])


if __name__ == "__main__":
    unittest.main()
