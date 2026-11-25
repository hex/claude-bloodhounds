"""Parses the command line and runs one subcommand. Each subcommand imports only what it needs."""
import os
import sys

from .store import DataError, ScanBusy, UsageError, data_dir, utc_now

USAGE = """usage: bloodhounds scan
       bloodhounds status
       bloodhounds suppress FINGERPRINT --reason TEXT --days N
       bloodhounds schedule install|uninstall|status
       bloodhounds guard"""


def scan_command(args, environ):
    if args:
        raise UsageError(USAGE)
    from . import collect, report, scan
    doc = scan.run(data_dir(environ), collect.default_sources(os.path.expanduser("~")), utc_now())
    print(report.summary_line(doc))
    return 0


def main(argv, environ):
    command, args = (argv[0], argv[1:]) if argv else ("", [])
    try:
        if command == "scan":
            return scan_command(args, environ)
        raise UsageError(USAGE)
    except UsageError as error:
        print(error, file=sys.stderr)
        return 2
    except DataError as error:
        print(error, file=sys.stderr)
        return 1
    except ScanBusy as error:
        print(error, file=sys.stderr)
        return 3
