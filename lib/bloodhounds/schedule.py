"""The daily scan as a per-user LaunchAgent that runs a copy of the CLI kept in the data folder.

The plugin's folder changes with every version, so the agent runs data/runtime instead: a symbolic link to a copy
folder beside it. The SessionStart status refreshes that copy when it differs from the plugin's files.
"""
import contextlib
import fcntl
import os
import plistlib
import shlex
import shutil
import subprocess
import tempfile
import time

from .store import DataError, UsageError, plugin_version

LABEL = "com.github.hex.claude-bloodhounds"
LAUNCHCTL = ["/bin/launchctl"]
COPIED = ("bin", "lib", ".claude-plugin")
STAGING_PREFIX = ".runtime-"
# The agent's command: run the copy, or, once it is gone, say in the log how to remove the agent. $1 is the copy's
# bloodhounds; $2 and $3 are the launchd service and the agent file, quoted for the shell, since the log prints them as a
# command to paste.
RUN_SCAN = ('if [ -f "$1" ]; then exec /usr/bin/python3 -I -S "$1" scan; fi; '
            'printf "claude-bloodhounds: the daily scan cannot run: %s is missing. Uninstalling the plugin deletes its '
            'data folder and this copy with it. Remove this schedule: launchctl bootout %s && rm %s\\n" "$1" "$2" "$3" >&2; '
            'exit 1')
LAUNCHCTL_NOT_LOADED = (3, 113)
LAUNCHCTL_BUSY = 5
BOOTSTRAP_TRIES = 5


def plist_path(home):
    return os.path.join(home, "Library", "LaunchAgents", LABEL + ".plist")


def logs_dir(home):
    """Outside the data folder, so the log outlives the plugin's uninstall."""
    return os.path.join(home, "Library", "Logs", "claude-bloodhounds")


def service_name(uid):
    return "gui/{}/{}".format(uid, LABEL)


def runtime_dir(data_dir):
    return os.path.join(data_dir, "runtime")


def remove(path):
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    else:
        os.remove(path)


def remove_copies(data_dir, keep=None):
    """Removes every copy folder and link a refresh made in data_dir except the one named keep."""
    for name in os.listdir(data_dir):
        if name.startswith(STAGING_PREFIX) and name != keep:
            remove(os.path.join(data_dir, name))


def has_copy(data_dir):
    """Whether a schedule keeps a copy here: data/runtime, or what a refresh left when it was stopped."""
    return os.path.lexists(runtime_dir(data_dir)) or any(n.startswith(STAGING_PREFIX) for n in os.listdir(data_dir))


def tree_files(root):
    """Every file under root by relative path, with its bytes, leaving out compiled Python."""
    files = {}
    for folder, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in names:
            path = os.path.join(folder, name)
            with open(path, "rb") as handle:
                files[os.path.relpath(path, root)] = handle.read()
    return files


def runtime_is_current(runtime, plugin_root):
    """True when the copy holds exactly the plugin's bin, lib and manifest files, byte for byte."""
    return all(tree_files(os.path.join(runtime, name)) == tree_files(os.path.join(plugin_root, name)) for name in COPIED)


@contextlib.contextmanager
def runtime_lock(data_dir, wait):
    """Yields whether this process holds data/runtime.lock; without wait, it does not when another process does."""
    fd = os.open(os.path.join(data_dir, "runtime.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        yield True
    finally:
        os.close(fd)


def refresh_runtime(data_dir, plugin_root, at_session_start=False):
    """Points data/runtime at an exact copy of the plugin's bin, lib and manifest. Returns whether it copied.

    It copies into a new folder beside the link, then swaps the link in one rename, so the agent finds a whole copy
    whenever a refresh stops; the next refresh removes what a stopped one left. One process refreshes at a time. At
    session start it refreshes only where a schedule keeps a copy, and leaves the work to another process that holds
    the lock, so a session never waits for it.
    """
    runtime = runtime_dir(data_dir)
    if os.path.realpath(plugin_root) == os.path.realpath(runtime):
        raise UsageError("bloodhounds: run this from the plugin, not from its copy in {}".format(runtime))
    with runtime_lock(data_dir, wait=not at_session_start) as held:
        if not held or (at_session_start and not has_copy(data_dir)):
            return False
        current = os.path.basename(os.readlink(runtime)) if os.path.islink(runtime) else None
        remove_copies(data_dir, keep=current)
        if current is not None and runtime_is_current(runtime, plugin_root):
            return False
        staging = tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=data_dir)
        for name in COPIED:
            shutil.copytree(os.path.join(plugin_root, name), os.path.join(staging, name),
                            ignore=shutil.ignore_patterns("__pycache__"))
        link = staging + ".link"
        os.symlink(os.path.basename(staging), link)
        if current is None and os.path.lexists(runtime):
            # A rename cannot put the link in place of a folder.
            remove(runtime)
        os.replace(link, runtime)
        remove_copies(data_dir, keep=os.path.basename(staging))
    return True


def agent(data_dir, home, uid):
    data_dir = os.path.abspath(data_dir)
    logs = logs_dir(home)
    return {
        "Label": LABEL,
        "ProgramArguments": ["/bin/sh", "-c", RUN_SCAN, "claude-bloodhounds", os.path.join(runtime_dir(data_dir), "bin", "bloodhounds"),
                             shlex.quote(service_name(uid)), shlex.quote(plist_path(home))],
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
    copied = refresh_runtime(data_dir, plugin_root)
    os.makedirs(logs_dir(home), mode=0o700, exist_ok=True)
    path = plist_path(home)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    content = plistlib.dumps(agent(data_dir, home, uid))
    try:
        with open(path, "rb") as handle:
            current = handle.read()
    except FileNotFoundError:
        current = None
    domain = "gui/{}".format(uid)
    service = service_name(uid)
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
    service = service_name(uid)
    result = launchctl_run(launchctl, "bootout", service)
    if result.returncode not in (0,) + LAUNCHCTL_NOT_LOADED:
        check(result, "bootout " + service)
    path = plist_path(home)
    if os.path.exists(path):
        os.remove(path)
    with runtime_lock(data_dir, wait=True):
        if os.path.lexists(runtime_dir(data_dir)):
            remove(runtime_dir(data_dir))
        remove_copies(data_dir)
    if os.path.exists(logs_dir(home)):
        shutil.rmtree(logs_dir(home))
    return "removed the daily scan; scan results stay in {}".format(data_dir)


def status(data_dir, plugin_root, home, launchctl, uid):
    path = plist_path(home)
    if not os.path.exists(path):
        return "the daily scan is not installed"
    loaded = launchctl_run(launchctl, "print", service_name(uid)).returncode == 0
    runtime = runtime_dir(data_dir)
    copy_version = plugin_version(runtime) if os.path.isdir(runtime) else "missing"
    logs = logs_dir(home)
    return ("the daily scan is installed at {}; loaded: {}; runs at 09:00 and at login; copy of the CLI: {} "
            "(plugin {}); logs: {}").format(path, "yes" if loaded else "no", copy_version, plugin_version(plugin_root), logs)
