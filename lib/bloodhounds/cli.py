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


def suppress_command(args, environ):
    import argparse
    from . import suppress
    parser = argparse.ArgumentParser(prog="bloodhounds suppress", add_help=False)
    parser.add_argument("fingerprint")
    parser.add_argument("--reason", required=True)
    parser.add_argument("--days", type=int, required=True)
    try:
        options = parser.parse_args(args)
    except SystemExit:
        raise UsageError(USAGE)
    until = suppress.add(data_dir(environ), options.fingerprint, options.reason, options.days, utc_now())
    print("bloodhounds: {} suppressed until {}.".format(options.fingerprint, until))
    return 0


def main(argv, environ):
    command, args = (argv[0], argv[1:]) if argv else ("", [])
    try:
        if command == "guard":
            from . import guard
            return guard.main(sys.stdin, sys.stdout)
        if command == "scan":
            return scan_command(args, environ)
        if command == "status":
            if args:
                raise UsageError(USAGE)
            from . import status
            return status.main(data_dir(environ), sys.stdout, utc_now())
        if command == "suppress":
            return suppress_command(args, environ)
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
