#!/usr/bin/env python3
"""D-AM-23: `atlas.py delivered` deletes REPORT-TO-SEND after delivery and leaves a trail (drift.log + bus event).
Temp state dirs only: no sudo, no mail, no network."""

import errno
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

    def run_verb(self, *args, hook=None):
        m = load(ATLAS / "atlas.py", "atlas_delivered", self.env)
        if hook:
            hook(m)
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, self.env),
            mock.patch.object(sys, "argv", ["atlas.py", "delivered", *args]),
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
        rc, out, _ = self.run_verb(sha)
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
        self.assertEqual(self.run_verb(hashlib.sha256(text.encode()).hexdigest())[0], 0)
        ev = [e for e in self.bus() if e["sensor"] == "atlas.report-delivered"][0]
        self.assertEqual(len(ev["evidence"]["bridges"]), 20)
        self.assertTrue(all(len(b) <= 64 for b in ev["evidence"]["bridges"]))

    def test_absent_report_exits_1(self):  # acceptance 2
        rc, out, err = self.run_verb("a" * 12)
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

        rc, _, err = self.run_verb(hashlib.sha256(REPORT.encode()).hexdigest(), hook=hook)
        self.assertEqual(rc, 3)
        self.assertIn("changed while", err)
        self.assertEqual(self.report.read_text(), newer)
        self.assertEqual([e for e in self.bus() if e["sensor"] == "atlas.report-delivered"], [])


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class TestBoundToTheDeliveredReport(Case):
    """T-AM-12 fix r1 (D-AM-23): the deletion is bound to the sha of the report that was delivered."""

    def test_a_report_replaced_before_the_command_starts_is_kept(self):  # finding F1
        newer = REPORT + "NEW REPORT (gamma) - x\nfresh\n"
        self.report.write_text(newer)  # the patrol replaced A with B after the resident delivered A
        rc, _, err = self.run_verb(sha(REPORT))
        self.assertEqual(rc, 3)
        self.assertIn("since it was delivered", err)
        self.assertEqual(self.report.read_text(), newer)
        self.assertEqual(self.bus(), [])

    def test_the_sha_of_the_current_report_deletes_it(self):
        self.report.write_text(REPORT)
        self.assertEqual(self.run_verb(sha(REPORT))[0], 0)
        self.assertFalse(self.report.exists())

    def test_no_argument_is_a_usage_error(self):
        self.report.write_text(REPORT)
        rc, _, err = self.run_verb()
        self.assertEqual(rc, 2)
        self.assertIn("usage", err)
        self.assertTrue(self.report.exists())

    def test_prefix_of_12_hex_works_and_11_hex_or_non_hex_is_usage(self):
        self.report.write_text(REPORT)
        for bad in (sha(REPORT)[:11], "zz" * 8, sha(REPORT) + "0", sha(REPORT).upper()[:12] + "!"):
            self.assertEqual(self.run_verb(bad)[0], 2, bad)
            self.assertTrue(self.report.exists())
        self.assertEqual(self.run_verb(sha(REPORT)[:12])[0], 0)
        self.assertFalse(self.report.exists())


class TestRenameThenVerify(Case):
    """T-AM-15 B-AM-12 (D-AM-40): rename to a private name, re-verify the sha, then unlink or restore without clobbering."""

    NEWER = REPORT + "NEW REPORT (gamma) - x\nfresh\n"

    def temps(self):
        return sorted(p.name for p in self.tmp.glob(".REPORT-TO-SEND.delivered.*"))

    def kept(self):
        return sorted(p.name for p in self.tmp.glob("REPORT-TO-SEND.undelivered.*"))

    def writer(self, before=None, after=None):
        """A bridge that writes REPORT-TO-SEND (rename over, like patrol.sh) just before and/or just after our rename."""

        def put(text):
            side = self.tmp / "REPORT-TO-SEND.tmp"
            side.write_text(text)
            os.replace(side, self.report)

        def hook(m):
            real = os.rename
            done = []

            def rename(src, dst, *a, **k):
                if str(src).endswith("REPORT-TO-SEND") and not done:
                    done.append(1)
                    if before:
                        put(before)
                    real(src, dst, *a, **k)
                    if after:
                        put(after)
                    return None
                return real(src, dst, *a, **k)

            def unlink(p, *a, **k):
                # the pre-fix code deletes REPORT-TO-SEND itself: the bridge writes in that gap
                if str(p).endswith("REPORT-TO-SEND") and not done:
                    done.append(1)
                    if before:
                        put(before)
                return real_unlink(p, *a, **k)

            real_unlink = os.unlink
            for name, fn in (("rename", rename), ("unlink", unlink)):
                p = mock.patch.object(os, name, fn)
                p.start()
                self.addCleanup(p.stop)

        return hook

    def test_a_report_replaced_just_before_the_rename_survives(self):  # (b)
        self.report.write_text(REPORT)
        rc, out, err = self.run_verb(sha(REPORT), hook=self.writer(before=self.NEWER))
        self.assertEqual(rc, 3)
        self.assertIn("changed while", err)
        self.assertEqual(self.report.read_text(), self.NEWER)
        self.assertEqual((self.temps(), self.kept()), ([], []))
        self.assertEqual([e for e in self.bus() if e["sensor"] == "atlas.report-delivered"], [])

    def test_a_new_report_after_the_rename_survives_a_matching_delivery(self):  # (d)
        self.report.write_text(REPORT)
        rc, out, _ = self.run_verb(sha(REPORT), hook=self.writer(after=self.NEWER))
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "report delivered")
        self.assertEqual(self.report.read_text(), self.NEWER)
        self.assertEqual((self.temps(), self.kept()), ([], []))
        self.assertEqual(len([e for e in self.bus() if e["sensor"] == "atlas.report-delivered"]), 1)

    def test_a_mismatch_and_a_newer_report_lose_neither(self):  # (c)
        changed = REPORT + "NEW REPORT (delta) - x\nmid\n"
        newest = REPORT + "NEW REPORT (omega) - x\nlast\n"
        self.report.write_text(REPORT)
        rc, _, err = self.run_verb(sha(REPORT), hook=self.writer(before=changed, after=newest))
        self.assertEqual(rc, 3)
        self.assertEqual(self.report.read_text(), newest)
        self.assertEqual(self.kept(), ["REPORT-TO-SEND.undelivered." + sha(changed)])
        self.assertEqual((self.tmp / self.kept()[0]).read_text(), changed)
        self.assertEqual(self.temps(), [])
        self.assertIn("undelivered", (self.tmp / "drift.log").read_text())

    def test_the_restored_report_keeps_its_mode(self):
        self.report.write_text(REPORT)
        # the report is swapped for a mismatching file with another mode, then restored: the mode travels with the file
        side = self.tmp / "side"
        side.write_text(self.NEWER)
        os.chmod(side, 0o600)

        def hook(m):
            real = os.rename

            def rename(src, dst, *a, **k):
                if str(src).endswith("REPORT-TO-SEND"):
                    os.replace(side, src)
                return real(src, dst, *a, **k)

            p = mock.patch.object(os, "rename", rename)
            p.start()
            self.addCleanup(p.stop)

        self.assertEqual(self.run_verb(sha(REPORT), hook=hook)[0], 3)
        self.assertEqual(os.stat(self.report).st_mode & 0o777, 0o600)

    def test_a_symlink_swapped_in_is_never_followed_or_deleted(self):
        target = self.tmp / "elsewhere"
        target.write_text(REPORT)
        self.report.write_text(REPORT)

        def hook(m):
            real = os.rename

            def rename(src, dst, *a, **k):
                if str(src).endswith("REPORT-TO-SEND"):
                    os.unlink(src)
                    os.symlink(target, src)
                return real(src, dst, *a, **k)

            p = mock.patch.object(os, "rename", rename)
            p.start()
            self.addCleanup(p.stop)

        rc, _, _ = self.run_verb(sha(REPORT), hook=hook)
        self.assertEqual(rc, 3)
        self.assertEqual(target.read_text(), REPORT)
        self.assertTrue(self.report.is_symlink())
        self.assertEqual(self.temps(), [])

    def test_a_leftover_temp_that_was_not_delivered_is_restored_next_time(self):
        left = self.tmp / ".REPORT-TO-SEND.delivered.99999999.abc"
        left.write_text(self.NEWER)
        rc, _, _ = self.run_verb(sha(REPORT))
        self.assertEqual(rc, 3)  # the restored report is not the delivered one
        self.assertEqual(self.report.read_text(), self.NEWER)
        self.assertEqual(self.temps(), [])

    def test_a_leftover_temp_that_was_delivered_is_removed_and_a_live_one_is_left(self):
        (self.tmp / ".REPORT-TO-SEND.delivered.99999999.abc").write_text(REPORT)
        live = self.tmp / (".REPORT-TO-SEND.delivered.%d.abc" % os.getpid())
        live.write_text(self.NEWER)
        rc, _, _ = self.run_verb(sha(REPORT))
        self.assertEqual(rc, 1)  # nothing left to deliver
        self.assertFalse(self.report.exists())
        self.assertEqual(self.temps(), [live.name])


class TestFixRound1(Case):
    """T-AM-15 fix r1 (D-AM-40): archive collisions, a failed unlink, unreadable leftovers, the kept-report notice."""

    OLD = REPORT + "NEW REPORT (old) - x\nolder\n"
    NEWER = TestRenameThenVerify.NEWER

    def module(self):
        return load(ATLAS / "atlas.py", "atlas_delivered_fix", self.env)

    def stage(self, text=REPORT, name=".REPORT-TO-SEND.delivered.99999999.abc"):
        p = self.tmp / name
        p.write_text(text)
        return p

    def restore(self, tmp, text):
        m = self.module()
        err = io.StringIO()
        with mock.patch.dict(os.environ, self.env), redirect_stderr(err):
            ok = m.restore_undelivered(str(tmp), str(self.report), text.encode())
        return ok, err.getvalue()

    def archives(self):
        return sorted(p.name for p in self.tmp.glob("REPORT-TO-SEND.undelivered.*"))

    def test_an_archive_name_holding_other_bytes_is_never_taken_for_the_same_report(self):  # F1
        self.report.write_text(REPORT)
        base = "REPORT-TO-SEND.undelivered." + sha(self.OLD)
        (self.tmp / base).write_text("something else\n")
        tmp = self.stage(self.OLD)
        ok, err = self.restore(tmp, self.OLD)
        self.assertTrue(ok)
        self.assertFalse(tmp.exists())
        self.assertEqual((self.tmp / (base + ".1")).read_text(), self.OLD)
        self.assertEqual((self.tmp / base).read_text(), "something else\n")
        self.assertIn(base + ".1", err)  # S1: the kept report is named on stderr

    def test_the_same_bytes_under_the_archive_name_are_already_kept(self):  # F1
        self.report.write_text(REPORT)
        base = "REPORT-TO-SEND.undelivered." + sha(self.OLD)
        (self.tmp / base).write_text(self.OLD)
        tmp = self.stage(self.OLD)
        ok, _ = self.restore(tmp, self.OLD)
        self.assertTrue(ok)
        self.assertFalse(tmp.exists())
        self.assertEqual(self.archives(), [base])

    def test_with_every_archive_name_taken_the_temp_stays(self):  # F1
        self.report.write_text(REPORT)
        base = "REPORT-TO-SEND.undelivered." + sha(self.OLD)
        for n in ("", ".1", ".2", ".3", ".4"):
            (self.tmp / (base + n)).write_text("other" + n)
        tmp = self.stage(self.OLD)
        ok, _ = self.restore(tmp, self.OLD)
        self.assertFalse(ok)
        self.assertEqual(tmp.read_text(), self.OLD)

    def test_a_failed_unlink_is_reported_and_the_next_run_does_not_restore_it(self):  # F2
        self.report.write_text(REPORT)

        def hook(m):
            real = os.unlink
            calls = []

            def unlink(p, *a, **k):
                if ".REPORT-TO-SEND.done." in str(p) and not calls:
                    calls.append(1)
                    raise PermissionError(errno.EACCES, "denied", str(p))
                return real(p, *a, **k)

            pt = mock.patch.object(os, "unlink", unlink)
            pt.start()
            self.addCleanup(pt.stop)

        rc, out, err = self.run_verb(sha(REPORT), hook=hook)
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "report delivered")
        self.assertIn(".REPORT-TO-SEND.done.", err)
        self.assertEqual(len([e for e in self.bus() if e["sensor"] == "atlas.report-delivered"]), 1)
        self.assertIn("report delivered by", (self.tmp / "drift.log").read_text())
        self.assertEqual(len(list(self.tmp.glob(".REPORT-TO-SEND.done.*"))), 1)
        self.report.write_text(self.NEWER)  # a newer report arrives
        rc, _, _ = self.run_verb(sha(self.NEWER + "x"))
        self.assertEqual(rc, 3)
        self.assertEqual(list(self.tmp.glob(".REPORT-TO-SEND.*")), [])
        self.assertEqual(self.report.read_text(), self.NEWER)
        self.assertEqual(self.archives(), [])

    def test_a_leftover_symlink_is_left_alone_and_reported(self):  # F3
        target = self.tmp / "elsewhere"
        target.write_text(REPORT)
        link = self.tmp / ".REPORT-TO-SEND.delivered.99999999.abc"
        os.symlink(target, link)
        rc, _, err = self.run_verb(sha(REPORT))
        self.assertEqual(rc, 1)
        self.assertTrue(link.is_symlink())
        self.assertEqual(target.read_text(), REPORT)
        self.assertIn(link.name, err)
        self.assertIn(link.name, (self.tmp / "drift.log").read_text())

    def test_a_leftover_that_cannot_be_restored_is_reported(self):  # F3
        left = self.stage(self.NEWER)

        def hook(m):
            def link(*a, **k):
                raise PermissionError(errno.EACCES, "denied")

            pt = mock.patch.object(os, "link", link)
            pt.start()
            self.addCleanup(pt.stop)

        rc, _, err = self.run_verb(sha(REPORT), hook=hook)
        self.assertEqual(rc, 1)
        self.assertTrue(left.exists())
        self.assertIn(left.name, err)

    def test_pid_0_is_dead_and_a_pid_not_ours_to_signal_is_alive(self):  # F3
        zero = self.stage(self.NEWER, ".REPORT-TO-SEND.delivered.0.abc")
        rc, _, _ = self.run_verb(sha(REPORT))
        self.assertEqual(rc, 3)
        self.assertFalse(zero.exists())
        self.report.unlink()
        other = self.stage(self.NEWER, ".REPORT-TO-SEND.delivered.4242.abc")

        def hook(m):
            def kill(pid, sig):
                raise PermissionError(errno.EPERM, "not permitted")

            pt = mock.patch.object(os, "kill", kill)
            pt.start()
            self.addCleanup(pt.stop)

        rc, _, _ = self.run_verb(sha(REPORT), hook=hook)
        self.assertEqual(rc, 1)
        self.assertTrue(other.exists())


if __name__ == "__main__":
    unittest.main()
