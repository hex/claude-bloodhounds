"""The band above the prompt reads findings.json in TypeScript: its copies of the schema and the stale age match the CLI's."""
import os
import re
import unittest

from tests.support import ROOT
from bloodhounds import status, store

BAND = os.path.join(ROOT, "mods", "bloodhounds-band", "hooks", "register.tsx")


def band_constant(name):
    with open(BAND) as handle:
        found = re.findall(r"^export const {} = (\d+)$".format(name), handle.read(), re.MULTILINE)
    if len(found) != 1:
        raise AssertionError("{} declares {} {} times, not once".format(BAND, name, len(found)))
    return int(found[0])


class BandConstantsTest(unittest.TestCase):
    def test_the_band_reads_the_schema_the_cli_writes(self):
        self.assertEqual(band_constant("SCHEMA"), store.SCHEMA)

    def test_the_band_calls_a_scan_stale_when_the_session_start_note_does(self):
        self.assertEqual(band_constant("STALE_HOURS"), status.STALE_HOURS)


if __name__ == "__main__":
    unittest.main()
