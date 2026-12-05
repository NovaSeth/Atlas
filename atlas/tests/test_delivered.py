#!/usr/bin/env python3
"""D-AM-23: `atlas.py delivered` deletes REPORT-TO-SEND after delivery and leaves a trail (drift.log + bus event).
Temp state dirs only: no sudo, no mail, no network."""

import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ATLAS = HERE.parent
sys.path.insert(0, str(HERE))
from test_state_dir import load  # noqa: E402

REPORT = (
    "2026-12-05T10:00:00Z\n"
    "NEW REPORT (alpha) - to be sent to the human:\nbody one\n"
    "NEW REPORT (beta) - to be sent to the human:\nbody two\n"
)


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="delivered-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.env = {"SENTINEL_ATLAS": str(self.tmp), "SENTINEL_LANG": "en", "SUDO_USER": "ops"}
        self.report = self.tmp / "REPORT-TO-SEND"

    def run_verb(self, hook=None):
        m = load(ATLAS / "atlas.py", "atlas_delivered", self.env)
        if hook:
            hook(m)
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, self.env),
            mock.patch.object(sys, "argv", ["atlas.py", "delivered"]),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = m.main()
        return rc, out.getvalue(), err.getvalue()

    def bus(self):
        p = self.tmp / "events.jsonl"
        return [json.loads(ln) for ln in p.read_text().splitlines()] if p.exists() else []


class TestDelivered(Case):
    def test_present_report_is_deleted_with_a_trail(self):  # acceptance 1
        self.report.write_text(REPORT)
        sha = hashlib.sha256(REPORT.encode()).hexdigest()
        rc, out, _ = self.run_verb()
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "report delivered")
        self.assertFalse(self.report.exists())
        lines = (self.tmp / "drift.log").read_text().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertRegex(
            lines[0],
            r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ report delivered by ops: alpha, beta \(sha256 %s\)$" % sha[:12],
        )
        evs = [e for e in self.bus() if e["sensor"] == "atlas.report-delivered"]
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["evidence"]["bridges"], ["alpha", "beta"])
        self.assertEqual(evs[0]["evidence"]["sha256"], sha)
        self.assertEqual(evs[0]["evidence"]["who"], "ops")

    def test_bridge_names_are_cleaned_and_bounded(self):
        names = ["b%02d" % i for i in range(25)]
        text = "stamp\n" + "".join("NEW REPORT (%s) - x\nbody\n" % n for n in names)
        text += "NEW REPORT (%s) - x\n" % ("z" * 100)
        self.report.write_text(text)
        self.assertEqual(self.run_verb()[0], 0)
        ev = [e for e in self.bus() if e["sensor"] == "atlas.report-delivered"][0]
        self.assertEqual(len(ev["evidence"]["bridges"]), 20)
        self.assertTrue(all(len(b) <= 64 for b in ev["evidence"]["bridges"]))

    def test_absent_report_exits_1(self):  # acceptance 2
        rc, out, err = self.run_verb()
        self.assertEqual(rc, 1)
        self.assertIn("no REPORT-TO-SEND", err)
        self.assertEqual(out, "")
        self.assertEqual(self.bus(), [])

    def test_race_keeps_the_file_and_exits_3(self):  # acceptance 2
        self.report.write_text(REPORT)
        newer = REPORT + "NEW REPORT (gamma) - x\nfresh\n"

        def hook(m):
            real = m.os.stat
            calls = {"n": 0}

            def stat(p, *a, **k):
                r = real(p, *a, **k)
                calls["n"] += 1
                if calls["n"] == 1 and str(p).endswith("REPORT-TO-SEND"):
                    self.report.write_text(newer)  # the patrol rewrites it after our first stat
                return r

            m.os.stat = stat

        rc, _, err = self.run_verb(hook)
        self.assertEqual(rc, 3)
        self.assertIn("changed while", err)
        self.assertEqual(self.report.read_text(), newer)
        self.assertEqual([e for e in self.bus() if e["sensor"] == "atlas.report-delivered"], [])


if __name__ == "__main__":
    unittest.main()
