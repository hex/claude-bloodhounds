"""Parses the command line and runs one subcommand. Each subcommand imports only what it needs."""
import os
import sys

from .store import DataError, ScanBusy, UsageError, data_dir, utc_now

PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

USAGE = """usage: bloodhounds scan
       bloodhounds status
       bloodhounds brief [--json]
       bloodhounds suppress FINGERPRINT --reason TEXT --days N
       bloodhounds schedule install|uninstall|status
       bloodhounds guard"""


def scan_command(args, environ):
    if args:
        raise UsageError(USAGE)
    from . import collect, report, scan
    home = os.path.expanduser("~")
    doc = scan.run(data_dir(environ), collect.default_sources(home), utc_now())
    print(report.summary_line(doc, home))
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
            return status.main(data_dir(environ), PLUGIN_ROOT, sys.stdout, utc_now(), os.path.expanduser("~"))
        if command == "brief":
            if args not in ([], ["--json"]):
                raise UsageError(USAGE)
            from . import brief
            return brief.main(data_dir(environ), args == ["--json"], sys.stdout, utc_now(), os.path.expanduser("~"))
        if command == "suppress":
            return suppress_command(args, environ)
        if command == "schedule" and len(args) == 1 and args[0] in ("install", "uninstall", "status"):
            from . import schedule
            action = getattr(schedule, args[0])
            print("bloodhounds: " + action(data_dir(environ), PLUGIN_ROOT, os.path.expanduser("~"), schedule.LAUNCHCTL, os.getuid()))
            return 0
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
