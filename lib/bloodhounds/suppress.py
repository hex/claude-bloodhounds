"""Suppressions: findings the operator chose to hide until a date. suppressions.json has this module as its only writer."""
import os
from datetime import timedelta

from .store import DataError, UsageError, format_time, parse_time, read_json, write_json

MAX_DAYS = 365


def path_of(data_dir):
    return os.path.join(data_dir, "suppressions.json")


def load(data_dir):
    path = path_of(data_dir)
    rules = read_json(path)
    if rules is None:
        return {}
    if not isinstance(rules, dict):
        raise DataError("bloodhounds: {} must hold an object of fingerprint: {{reason, until}}".format(path))
    for fingerprint, rule in rules.items():
        try:
            parse_time(rule["until"])
            if not isinstance(rule["reason"], str):
                raise TypeError("reason is not text")
        except (KeyError, TypeError, ValueError) as error:
            raise DataError("bloodhounds: {} has a bad entry for {}: {!r}".format(path, fingerprint, error))
    return rules


def add(data_dir, fingerprint, reason, days, now):
    from .store import read_json as read
    findings = read(os.path.join(data_dir, "findings.json"))
    known = {f["fingerprint"] for f in findings["findings"]} if findings else set()
    if fingerprint not in known:
        raise UsageError("bloodhounds: the last scan has no finding {!r}; copy the fingerprint from report.md".format(fingerprint))
    if not reason.strip():
        raise UsageError("bloodhounds: --reason must say why")
    if not 1 <= days <= MAX_DAYS:
        raise UsageError("bloodhounds: --days must be between 1 and {}".format(MAX_DAYS))
    rules = load(data_dir)
    until = format_time(now + timedelta(days=days))
    rules[fingerprint] = {"reason": reason.strip(), "until": until}
    write_json(path_of(data_dir), rules)
    return until
