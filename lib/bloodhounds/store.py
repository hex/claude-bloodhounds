"""The data folder, timestamps, atomic JSON files and the scan lock."""
import errno
import fcntl
import json
import os
import stat
from datetime import datetime, timezone

TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
LIBSYSTEM = "/usr/lib/libSystem.B.dylib"
ACL_TYPE_EXTENDED = 0x00000100
ACL_FIRST_ENTRY = 0


class UsageError(Exception):
    """The command line or the environment is wrong; exit 2."""


class DataError(Exception):
    """A state file is unreadable or malformed; exit 1."""


# The shape of findings.json and snapshot.json. It changes whenever their shape does, and a file of another schema is
# refused rather than misread.
SCHEMA = 3


def schema_refusal(shown_path):
    return ("{} is not a schema {} file, the only kind this version of claude-bloodhounds reads. Delete it and scan "
            "again.".format(shown_path, SCHEMA))


class SchemaError(DataError):
    """findings.json or snapshot.json was written in another shape than SCHEMA; exit 1."""

    def __init__(self, path):
        super().__init__("bloodhounds: " + schema_refusal(path))
        self.path = path


class ScanBusy(Exception):
    """Another scan holds the lock; exit 3."""


def data_dir(environ):
    for name in ("BLOODHOUNDS_DATA_DIR", "CLAUDE_PLUGIN_DATA"):
        value = environ.get(name, "")
        if value:
            os.makedirs(value, mode=0o700, exist_ok=True)
            make_private(value)
            return value
    raise UsageError(
        "bloodhounds: no data folder. Set BLOODHOUNDS_DATA_DIR, or run it from Claude Code, which sets CLAUDE_PLUGIN_DATA."
    )


def home_relative(path, home):
    """The path with the home folder written as ~, so text sent to Claude does not carry the user name."""
    home = home.rstrip("/")
    return "~" + path[len(home):] if home and path.startswith(home + "/") else path


def make_private(path):
    """The daily scan runs code from the data folder, so it must be a folder of this user's that no one else can reach:
    mode 0700 and no access control list, which chmod leaves in place."""
    info = os.stat(path)
    if info.st_uid != os.getuid():
        raise UsageError(
            "bloodhounds: the data folder {} belongs to uid {}, not to you (uid {}). The daily scan runs code from it, "
            "so it must be yours: set BLOODHOUNDS_DATA_DIR to a folder you own.".format(path, info.st_uid, os.getuid()))
    if stat.S_IMODE(info.st_mode) != 0o700:
        os.chmod(path, 0o700)
    if has_acl(path):
        import subprocess
        cleared = subprocess.run(["/bin/chmod", "-N", path], capture_output=True, text=True)
        if has_acl(path):
            raise UsageError(
                "bloodhounds: the data folder {} keeps access control list entries after chmod -N, which said: {}. The "
                "daily scan runs code from it, so no one else may have access: remove them, or set BLOODHOUNDS_DATA_DIR "
                "to another folder.".format(path, (cleared.stderr or cleared.stdout).strip() or "nothing"))


def has_acl(path):
    """Whether the file has access control list entries, read with acl_get_file(3)."""
    import ctypes
    libsystem = ctypes.CDLL(LIBSYSTEM, use_errno=True)
    libsystem.acl_get_file.argtypes = (ctypes.c_char_p, ctypes.c_int)
    libsystem.acl_get_file.restype = ctypes.c_void_p
    libsystem.acl_get_entry.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
    libsystem.acl_free.argtypes = (ctypes.c_void_p,)
    acl = libsystem.acl_get_file(os.fsencode(path), ACL_TYPE_EXTENDED)
    if not acl:
        code = ctypes.get_errno()
        if code == errno.ENOENT:
            return False
        raise UsageError("bloodhounds: cannot read the access control list of {}: {}".format(path, os.strerror(code)))
    try:
        entry = ctypes.c_void_p()
        return libsystem.acl_get_entry(acl, ACL_FIRST_ENTRY, ctypes.byref(entry)) == 0
    finally:
        libsystem.acl_free(acl)


def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def format_time(moment):
    return moment.astimezone(timezone.utc).strftime(TIME_FORMAT)


def parse_time(text):
    return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)


def read_json(path):
    """Returns the parsed file, or None when it does not exist."""
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return None
    except (ValueError, RecursionError) as error:
        raise DataError("bloodhounds: {} is not valid JSON: {}".format(path, error))


def read_state(path):
    """findings.json or snapshot.json, or None when it does not exist; SchemaError when it is not of SCHEMA."""
    doc = read_json(path)
    if doc is not None and (not isinstance(doc, dict) or doc.get("schema") != SCHEMA):
        raise SchemaError(path)
    return doc


def plugin_version(root):
    manifest = os.path.join(root, ".claude-plugin", "plugin.json")
    doc = read_json(manifest)
    if doc is None:
        raise DataError("bloodhounds: {} is missing".format(manifest))
    return doc["version"]


def write_text(path, text):
    """Writes the file whole or not at all: a reader never sees half of it."""
    partial = "{}.{}.partial".format(path, os.getpid())
    fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(partial, path)


def write_json(path, value):
    write_text(path, json.dumps(value, indent=2, sort_keys=True) + "\n")


class ScanLock:
    """An exclusive flock on a file. The kernel drops it when the holder exits, so it never goes stale."""

    def __init__(self, path):
        self.path = path
        self.fd = None

    def __enter__(self):
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            os.close(fd)
            if error.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                raise ScanBusy("bloodhounds: another scan is already running (it holds {}). Wait for it to finish.".format(self.path))
            raise
        self.fd = fd
        return self

    def __exit__(self, *exc):
        os.close(self.fd)
        self.fd = None
        return False
