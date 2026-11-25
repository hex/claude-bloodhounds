"""The daily scan as a per-user LaunchAgent that runs a copy of the CLI kept in the data folder.

The plugin's folder changes with every version, so the agent runs data/runtime instead. The
SessionStart status refreshes that copy when the plugin version changes.
"""
import os
import plistlib
import shutil
import subprocess
import time

from .store import DataError, UsageError, plugin_version

LABEL = "com.github.hex.claude-bloodhounds"
LAUNCHCTL = ["/bin/launchctl"]
COPIED = ("bin", "lib", ".claude-plugin")
LAUNCHCTL_NOT_LOADED = (3, 113)
LAUNCHCTL_BUSY = 5
BOOTSTRAP_TRIES = 5


def plist_path(home):
    return os.path.join(home, "Library", "LaunchAgents", LABEL + ".plist")


def runtime_dir(data_dir):
    return os.path.join(data_dir, "runtime")


def refresh_runtime(data_dir, plugin_root):
    """Copies bin, lib and the manifest to data/runtime and swaps the folder in whole."""
    runtime = runtime_dir(data_dir)
    if os.path.realpath(plugin_root) == os.path.realpath(runtime):
        raise UsageError("bloodhounds: run this from the plugin, not from its copy in {}".format(runtime))
    staging, old = runtime + ".partial", runtime + ".old"
    for leftover in (staging, old):
        if os.path.exists(leftover):
            shutil.rmtree(leftover)
    for name in COPIED:
        shutil.copytree(os.path.join(plugin_root, name), os.path.join(staging, name),
                        ignore=shutil.ignore_patterns("__pycache__"))
    if os.path.exists(runtime):
        os.rename(runtime, old)
    os.rename(staging, runtime)
    if os.path.exists(old):
        shutil.rmtree(old)


def agent(data_dir):
    data_dir = os.path.abspath(data_dir)
    logs = os.path.join(data_dir, "logs")
    return {
        "Label": LABEL,
        "ProgramArguments": ["/usr/bin/python3", "-I", "-S", os.path.join(runtime_dir(data_dir), "bin", "bloodhounds"), "scan"],
        "EnvironmentVariables": {"BLOODHOUNDS_DATA_DIR": data_dir},
        "StartCalendarInterval": {"Hour": 9, "Minute": 0},
        "RunAtLoad": True,
        "ProcessType": "Background",
        "StandardOutPath": os.path.join(logs, "scan.out.log"),
        "StandardErrorPath": os.path.join(logs, "scan.err.log"),
    }


def launchctl_run(launchctl, *args):
    return subprocess.run(launchctl + list(args), capture_output=True, text=True, timeout=30)


def check(result, what):
    if result.returncode != 0:
        raise DataError("bloodhounds: launchctl {} exited {}: {}".format(what, result.returncode,
                                                                         (result.stderr or result.stdout).strip()))


def install(data_dir, plugin_root, home, launchctl, uid):
    """Converges on: a current copy, the agent file, and the agent loaded. Returns what it did."""
    runtime = runtime_dir(data_dir)
    copied = not os.path.isdir(runtime) or plugin_version(runtime) != plugin_version(plugin_root)
    if copied:
        refresh_runtime(data_dir, plugin_root)
    os.makedirs(os.path.join(data_dir, "logs"), mode=0o700, exist_ok=True)
    path = plist_path(home)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    content = plistlib.dumps(agent(data_dir))
    try:
        with open(path, "rb") as handle:
            current = handle.read()
    except FileNotFoundError:
        current = None
    domain = "gui/{}".format(uid)
    service = "{}/{}".format(domain, LABEL)
    loaded = launchctl_run(launchctl, "print", service).returncode == 0
    if current == content and loaded:
        return "the daily scan was already installed{}".format("; refreshed its copy of the CLI" if copied else "")
    if current != content:
        partial = path + ".partial"
        with open(partial, "wb") as handle:
            handle.write(content)
        os.replace(partial, path)
    if loaded:
        check(launchctl_run(launchctl, "bootout", service), "bootout " + service)
    for attempt in range(BOOTSTRAP_TRIES):
        result = launchctl_run(launchctl, "bootstrap", domain, path)
        if result.returncode != LAUNCHCTL_BUSY:
            break
        time.sleep(0.5 * (attempt + 1))
    check(result, "bootstrap {} {}".format(domain, path))
    return "installed the daily scan: {} runs at 09:00 and at login".format(path)


def uninstall(data_dir, plugin_root, home, launchctl, uid):
    service = "gui/{}/{}".format(uid, LABEL)
    result = launchctl_run(launchctl, "bootout", service)
    if result.returncode not in (0,) + LAUNCHCTL_NOT_LOADED:
        check(result, "bootout " + service)
    path = plist_path(home)
    if os.path.exists(path):
        os.remove(path)
    if os.path.exists(runtime_dir(data_dir)):
        shutil.rmtree(runtime_dir(data_dir))
    return "removed the daily scan; scan results stay in {}".format(data_dir)


def status(data_dir, plugin_root, home, launchctl, uid):
    path = plist_path(home)
    if not os.path.exists(path):
        return "the daily scan is not installed"
    loaded = launchctl_run(launchctl, "print", "gui/{}/{}".format(uid, LABEL)).returncode == 0
    runtime = runtime_dir(data_dir)
    copy_version = plugin_version(runtime) if os.path.isdir(runtime) else "missing"
    logs = os.path.join(data_dir, "logs")
    return ("the daily scan is installed at {}; loaded: {}; runs at 09:00 and at login; copy of the CLI: {} "
            "(plugin {}); logs: {}").format(path, "yes" if loaded else "no", copy_version, plugin_version(plugin_root), logs)
