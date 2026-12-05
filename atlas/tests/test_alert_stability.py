#!/usr/bin/env python3
"""A40 alarm stability. D-AM-1: an escalation exit 1 (problem reported) is not a unit failure. D-AM-2: ALERT bodies
carry no live numbers, so an unchanged problem keeps the same body, the same fingerprint and a valid ack."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "atlas"))
import i18n  # noqa: E402

UNIT = ROOT / "sentinel" / "units" / "sentinel-escalation.service"
ESC = ROOT / "sentinel" / "escalation.sh"
LANGS = ("en", "pl")
LIVE = ("{age}", "{pct}", "{mb}", "{days}", "{when}", "{count}")


def render(lang, key, **values):
    return i18n.fill(i18n.catalog(lang).get(key, key), values)


class UnitExitStatus(unittest.TestCase):
    def test_only_exit_1_counts_as_success(self):
        lines = [x.strip() for x in UNIT.read_text().splitlines()]
        self.assertEqual([x for x in lines if x.startswith("SuccessExitStatus")], ["SuccessExitStatus=1"])

    def test_decision_is_cited(self):
        self.assertIn("D-AM-1", UNIT.read_text())


class EscalationExitCodes(unittest.TestCase):
    """The script keeps its contract: 1 = problem reported, 2 = no recipient (both stay visible to the unit)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="esc-stab-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.atlas, self.bin = self.tmp / "atlas", self.tmp / "bin"
        self.atlas.mkdir()
        self.bin.mkdir()
        for n in ("mail", "screen", "systemctl"):
            (self.bin / n).write_text("#!/bin/bash\ncat >/dev/null\nexit 0\n")
            (self.bin / n).chmod(0o755)
        (self.atlas / "heartbeat.log").write_text("x ok\n")
        (self.atlas / "ALERT").write_bytes(b"2026-10-29T07:00:00Z\n== ATLAS DRIFT ==\n  + ADDED accounts.bob\n")
        old = os.stat(self.atlas / "ALERT").st_mtime - 3 * 3600
        os.utime(self.atlas / "ALERT", (old, old))
        (self.atlas / "ALERT.since").write_text("")
        os.utime(self.atlas / "ALERT.since", (old, old))
        self.hb = self.tmp / "stream.heartbeat"

    def run_esc(self, email):
        self.hb.touch()
        env = dict(
            os.environ,
            SENTINEL_ATLAS=str(self.atlas),
            SENTINEL_STATE=str(self.tmp / "state"),
            SENTINEL_STREAM_HEARTBEAT=str(self.hb),
            SENTINEL_EMAIL=email,
            SENTINEL_NOTIFY_CMD="",
            SENTINEL_LANG="en",
            SENTINEL_RESIDENT_UNIT="",
            SENTINEL_RESIDENT_SCREEN="",
            PATH="%s:%s" % (self.bin, os.environ["PATH"]),
        )
        return subprocess.run(["bash", str(ESC)], env=env, capture_output=True, text=True, timeout=90).returncode

    def test_problem_reported_exits_1(self):
        self.assertEqual(self.run_esc("nobody@example.com"), 1)

    def test_no_recipient_exits_2(self):
        self.assertEqual(self.run_esc(""), 2)


class StableTexts(unittest.TestCase):
    def same(self, key, a, b):
        for lang in LANGS:
            self.assertEqual(render(lang, key, **a), render(lang, key, **b), (lang, key))

    def test_jobs_texts(self):
        base = {"name": "j", "limit": 120}
        self.same("jobs.stale_minutes", dict(base, age=150), dict(base, age=180))
        self.same("jobs.stale_hours", dict(base, age=26), dict(base, age=27))
        self.same("jobs.success_too_old", dict(base, age=150), dict(base, age=180))

    def test_atlas_texts(self):
        self.same("atlas.disk_alarm", {"pct": 91, "limit": 90}, {"pct": 95, "limit": 90})
        self.same("atlas.ram_alarm", {"mb": 200, "limit": 300}, {"mb": 150, "limit": 300})
        self.same("atlas.silent_failure", {"when": "t1", "count": 1}, {"when": "t2", "count": 4})
        for lang in LANGS:
            a = render(lang, "atlas.cert_days_left", days=3)
            b = render(lang, "atlas.cert_days_left", days=2)
            self.assertEqual(
                render(lang, "atlas.cert_alarm", name="x", what=a, limit=14),
                render(lang, "atlas.cert_alarm", name="x", what=b, limit=14),
            )
            self.assertNotEqual(render(lang, "atlas.cert_expired_word"), a)

    def test_facts_stay(self):
        for lang in LANGS:
            text = render(lang, "jobs.stale_minutes", name="jobx", age=1, limit=120)
            self.assertIn("120", text)
            self.assertIn("jobx", text)
            self.assertIn("90", render(lang, "atlas.disk_alarm", pct=1, limit=90))
            self.assertIn("300", render(lang, "atlas.ram_alarm", mb=1, limit=300))
            self.assertIn("certx", render(lang, "atlas.cert_alarm", name="certx", what="w", limit=14))

    def test_no_live_placeholder_reaches_alert(self):
        pat = re.compile(r"^(jobs\.|atlas\.(\w+_alarm|silent_failure|cert_days_left)$)")
        for lang in LANGS:
            cat = i18n.catalog(lang)
            keys = [k for k in cat if pat.match(k)]
            self.assertGreater(len(keys), 8)
            for k in keys:
                for ph in LIVE:
                    self.assertNotIn(ph, cat[k], (lang, k))


if __name__ == "__main__":
    unittest.main()
