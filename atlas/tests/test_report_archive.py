#!/usr/bin/env python3
"""T-AM-18 (D-AM-47, D-AM-48): a report waiting for the human is never silently replaced or discarded.
The patrol archives what it replaces, `restore_undelivered` archives before it lets go, archives are kept at most
SENTINEL_UNDELIVERED_KEEP, announced by the patrol ALERT, and cleared by `atlas.py delivered <sha256>`.
Temp state dirs only: no sudo, no mail, no network."""

import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ATLAS = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ATLAS))
import test_delivered as td  # noqa: E402
from test_iteration1 import make_patrol  # noqa: E402

ARCH = "REPORT-TO-SEND.undelivered."
OLD = "2026-12-05T10:00:00Z\nNEW REPORT (alpha) - to be sent to the human:\nold text\n"
NEW = "2026-12-05T11:00:00Z\nNEW REPORT (alpha) - to be sent to the human:\nnew text\n"


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def load_reports():
    spec = importlib.util.spec_from_file_location("reports_under_test", ATLAS / "reports.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class PatrolCase(unittest.TestCase):
    def setUp(self):
        self.code = make_patrol()
        self.state = Path(tempfile.mkdtemp(prefix="archive-state-"))
        self.addCleanup(shutil.rmtree, self.code, True)
        self.addCleanup(shutil.rmtree, self.state, True)
        self.report = self.state / "REPORT-TO-SEND"

    def bridge(self, text):
        b = self.state / "bridges.d" / "10-alpha.sh"
        b.parent.mkdir(exist_ok=True)
        b.write_text("#!/usr/bin/env bash\ncat <<'EOT'\n%sEOT\n" % text)
        b.chmod(0o755)

    def patrol(self, **extra):
        env = dict(os.environ, SENTINEL_ATLAS=str(self.state), SENTINEL_BUS_CMD="true", STUB_CHECK_RC="0")
        env.update({k: str(v) for k, v in extra.items()})
        return subprocess.run(
            ["bash", str(self.code / "patrol.sh")], env=env, capture_output=True, text=True, timeout=90
        )

    def archives(self):
        return sorted(p.name for p in self.state.glob(ARCH + "*"))

    def drift(self):
        p = self.state / "drift.log"
        return p.read_text() if p.exists() else ""


class TestPatrolPublish(PatrolCase):
    def test_publishing_over_an_undelivered_report_keeps_both_texts(self):  # acceptance 1
        self.report.write_text(OLD)
        self.bridge("fresh body\n")
        r = self.patrol()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)  # the archive raises the ALERT (B2)
        self.assertIn("fresh body", self.report.read_text())
        self.assertEqual(self.archives(), [ARCH + sha(OLD)])
        self.assertEqual((self.state / (ARCH + sha(OLD))).read_text(), OLD)
        self.assertIn(ARCH + sha(OLD), self.drift())

    def test_no_report_waiting_means_no_archive(self):
        self.bridge("fresh body\n")
        self.patrol()
        self.assertIn("fresh body", self.report.read_text())
        self.assertEqual(self.archives(), [])

    def test_the_archive_has_the_mode_of_the_report(self):
        self.report.write_text(OLD)
        os.chmod(self.report, 0o640)
        self.bridge("fresh body\n")
        self.patrol()
        self.assertEqual(os.stat(self.state / (ARCH + sha(OLD))).st_mode & 0o777, 0o640)

    def test_an_identical_report_needs_no_archive(self):
        rep = load_reports()
        self.report.write_text(OLD)
        tmp = self.state / "REPORT-TO-SEND.tmp"
        tmp.write_text(OLD)
        self.assertEqual(rep.publish(str(self.state), "REPORT-TO-SEND.tmp", lambda s: None), 0)
        self.assertEqual(self.report.read_text(), OLD)
        self.assertEqual(self.archives(), [])
        self.assertFalse(tmp.exists())

    def test_a_symlink_in_the_slot_is_never_followed_and_no_text_is_lost(self):
        target = self.state / "elsewhere"
        target.write_text(OLD)
        self.report.symlink_to(target)
        rep = load_reports()
        (self.state / "REPORT-TO-SEND.tmp").write_text(NEW)
        logs = []
        rep.publish(str(self.state), "REPORT-TO-SEND.tmp", logs.append)
        self.assertEqual(target.read_text(), OLD)
        texts = [p.read_text() for p in self.state.iterdir() if p.is_file() and not p.is_symlink()]
        self.assertIn(NEW, texts)  # the new text is kept somewhere visible
        self.assertTrue(logs)

    def test_an_archive_that_cannot_be_made_does_not_replace_the_old_report(self):
        rep = load_reports()
        self.report.write_text(OLD)
        (self.state / "REPORT-TO-SEND.tmp").write_text(NEW)
        logs = []
        with (
            mock.patch.object(os, "link", side_effect=PermissionError(1, "no")),
            mock.patch.object(rep, "copy_archive", side_effect=OSError(28, "full"), create=True),
        ):
            rc = rep.publish(str(self.state), "REPORT-TO-SEND.tmp", logs.append)
        self.assertNotEqual(rc, 0)
        self.assertEqual(self.report.read_text(), OLD)
        self.assertEqual((self.state / "REPORT-TO-SEND.tmp").read_text(), NEW)
        self.assertTrue(logs)


class TestRetention(PatrolCase):
    def make(self, n, base_age=1000):
        names = []
        for i in range(n):
            text = "report %d\n" % i
            p = self.state / (ARCH + sha(text))
            p.write_text(text)
            t = time.time() - base_age + i  # larger i = newer
            os.utime(p, (t, t))
            names.append(p.name)
        return names

    def prune(self, keep=None):
        rep = load_reports()
        logs = []
        env = {} if keep is None else {"SENTINEL_UNDELIVERED_KEEP": str(keep)}
        with mock.patch.dict(os.environ, env):
            if keep is None:
                os.environ.pop("SENTINEL_UNDELIVERED_KEEP", None)
            rep.prune(str(self.state), logs.append)
        return logs

    def test_the_oldest_beyond_the_default_limit_are_removed_and_named(self):  # acceptance 3
        names = self.make(23)
        logs = self.prune()
        self.assertEqual(self.archives(), sorted(names[3:]))
        self.assertEqual(len(logs), 3)
        for old, line in zip(names[:3], logs, strict=True):
            self.assertIn(old, line)
            self.assertIn("pruned (limit 20)", line)

    def test_the_limit_is_configurable_and_an_invalid_value_means_20(self):
        names = self.make(5)
        self.prune(keep=2)
        self.assertEqual(self.archives(), sorted(names[3:]))
        for bad in ("0", "-3", "many", ""):
            self.make(23, base_age=900)
            self.prune(keep=bad)
            self.assertEqual(len(self.archives()), 20, bad)
            for p in self.state.glob(ARCH + "*"):
                p.unlink()

    def test_symlinks_and_foreign_names_are_neither_counted_nor_removed(self):
        names = self.make(3)
        victim = self.state / "victim"
        victim.write_text("keep me\n")
        link = self.state / (ARCH + "d" * 64)
        link.symlink_to(victim)
        os.utime(link, (1, 1), follow_symlinks=False)
        foreign = [ARCH + "e" * 63, ARCH + "e" * 64 + ".5", ARCH + "E" * 64, ARCH + "x"]
        for f in foreign:
            (self.state / f).write_text("foreign\n")
            os.utime(self.state / f, (1, 1))
        self.prune(keep=1)
        self.assertEqual(victim.read_text(), "keep me\n")
        self.assertTrue(link.is_symlink())
        for f in foreign:
            self.assertTrue((self.state / f).exists(), f)
        left = [n for n in self.archives() if n in names]
        self.assertEqual(left, [names[2]])

    def test_a_file_that_cannot_be_removed_is_named(self):
        names = self.make(3)
        rep = load_reports()
        logs = []
        real = os.unlink

        def unlink(p, *a, **k):
            if names[0] in str(p):
                raise PermissionError(1, "denied")
            return real(p, *a, **k)

        with mock.patch.object(os, "unlink", unlink), mock.patch.dict(os.environ, {"SENTINEL_UNDELIVERED_KEEP": "1"}):
            rep.prune(str(self.state), logs.append)
        self.assertTrue(any(names[0] in ln and "not removed" in ln for ln in logs), logs)

    def test_the_patrol_prunes_after_archiving(self):
        names = self.make(21)
        self.report.write_text(OLD)
        self.bridge("fresh body\n")
        self.patrol(SENTINEL_UNDELIVERED_KEEP=21)
        self.assertEqual(len(self.archives()), 21)  # 21 + the new one, pruned back to 21
        self.assertNotIn(names[0], self.archives())
        self.assertIn(names[0], self.drift())


class TestPatrolAlert(PatrolCase):
    def test_an_archive_raises_an_alert_section_with_the_count(self):  # acceptance 5
        (self.state / (ARCH + "a" * 64)).write_text("x\n")
        (self.state / (ARCH + "b" * 64)).write_text("y\n")
        r = self.patrol()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        alert = (self.state / "ALERT").read_text()
        self.assertIn("== UNDELIVERED REPORTS ==", alert)
        self.assertIn("2", alert.split("== UNDELIVERED REPORTS ==", 1)[1])
        self.assertIn(ARCH + "a" * 64, alert)
        self.assertIn("alarm (undelivered-reports)", (self.state / "heartbeat.log").read_text())

    def test_no_archive_and_nothing_else_wrong_is_ok(self):
        r = self.patrol()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse((self.state / "ALERT").exists())
        self.assertIn(" ok", (self.state / "heartbeat.log").read_text())

    def test_the_body_is_identical_across_runs_so_alert_is_not_rewritten(self):
        (self.state / (ARCH + "a" * 64)).write_text("x\n")
        self.patrol()
        first = (self.state / "ALERT").read_text().split("\n", 1)[1]
        os.utime(self.state / "ALERT", (1000000000, 1000000000))
        time.sleep(1.1)
        self.patrol()
        self.assertEqual((self.state / "ALERT").read_text().split("\n", 1)[1], first)
        self.assertEqual(int((self.state / "ALERT").stat().st_mtime), 1000000000)

    def test_at_most_five_names_then_and_n_more(self):
        for i in range(8):
            (self.state / (ARCH + "%x" % i * 64)).write_text("x%d\n" % i)
        self.patrol()
        body = (self.state / "ALERT").read_text().split("== UNDELIVERED REPORTS ==", 1)[1]
        self.assertEqual(body.count(ARCH), 5)
        self.assertIn("3 more", body)

    def test_hostile_names_are_not_counted_or_printed(self):
        (self.state / (ARCH + "$(touch pwned)")).write_text("x\n")
        r = self.patrol()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class TestRestoreKeepsBothTexts(td.Case):
    def test_a_publish_between_link_and_unlink_loses_nothing(self):  # acceptance 2 (B-AM-14b)
        left = self.tmp / ".REPORT-TO-SEND.delivered.99999999.abc"
        left.write_text(OLD)
        fresh = self.tmp / "REPORT-TO-SEND.tmp"

        def hook(m):
            real_link = os.link

            def link(src, dst, *a, **k):
                real_link(src, dst, *a, **k)
                if str(dst).endswith("REPORT-TO-SEND") and str(src).endswith("abc"):
                    fresh.write_text(NEW)
                    os.replace(fresh, dst)  # the patrol publishes in the window

            p = mock.patch.object(os, "link", link)
            p.start()
            self.addCleanup(p.stop)

        rc, _, err = self.run_verb(sha(NEW + "x"), hook=hook)
        self.assertEqual(self.report.read_text(), NEW)
        kept = sorted(self.tmp.glob(ARCH + "*"))
        self.assertEqual([p.name for p in kept], [ARCH + sha(OLD)])
        self.assertEqual(kept[0].read_text(), OLD)
        self.assertIn(ARCH + sha(OLD), (self.tmp / "drift.log").read_text())
        self.assertIn(ARCH + sha(OLD), err)
        self.assertFalse(left.exists())

    def test_a_restore_into_an_empty_slot_makes_no_archive(self):
        left = self.tmp / ".REPORT-TO-SEND.delivered.99999999.abc"
        left.write_text(OLD)
        self.run_verb(sha(NEW))
        self.assertEqual(self.report.read_text(), OLD)
        self.assertEqual(list(self.tmp.glob(ARCH + "*")), [])

    def test_the_archive_is_made_from_the_bytes_it_names(self):
        rep = load_reports()
        src = self.tmp / "src"
        src.write_text(OLD)
        os.chmod(src, 0o640)
        name = rep.archive_file(str(self.tmp), str(src), lambda s: None)
        self.assertEqual(os.path.basename(name), ARCH + sha(OLD))
        self.assertEqual(Path(name).read_text(), OLD)
        self.assertEqual(os.stat(name).st_mode & 0o777, 0o640)
        self.assertEqual(list(self.tmp.glob(".REPORT-TO-SEND.arch*")), [])

    def test_a_taken_name_with_other_bytes_gets_a_suffix(self):
        rep = load_reports()
        src = self.tmp / "src"
        src.write_text(OLD)
        (self.tmp / (ARCH + sha(OLD))).write_text("squatter\n")
        name = rep.archive_file(str(self.tmp), str(src), lambda s: None)
        self.assertEqual(os.path.basename(name), ARCH + sha(OLD) + ".1")


class TestDeliveredClearsArchives(td.Case):
    def arch(self, text, name=None):
        p = self.tmp / (name or ARCH + sha(text))
        p.write_text(text)
        return p

    def test_a_matching_archive_is_cleared_with_a_trail_when_no_report_waits(self):  # acceptance 6
        a = self.arch(OLD)
        rc, out, _ = self.run_verb(sha(OLD))
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "report delivered")
        self.assertFalse(a.exists())
        self.assertIn(
            "report delivered by ops: alpha (sha256 %s)" % sha(OLD)[:12], (self.tmp / "drift.log").read_text()
        )
        evs = [e for e in self.bus() if e["sensor"] == "atlas.report-delivered"]
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["evidence"]["sha256"], sha(OLD))

    def test_a_report_with_another_sha_is_untouched(self):
        a = self.arch(OLD)
        self.report.write_text(NEW)
        rc, out, _ = self.run_verb(sha(OLD)[:12])
        self.assertEqual(rc, 0)
        self.assertFalse(a.exists())
        self.assertEqual(self.report.read_text(), NEW)

    def test_the_same_content_as_report_and_archive_clears_both(self):
        a = self.arch(OLD)
        self.report.write_text(OLD)
        rc, _, _ = self.run_verb(sha(OLD))
        self.assertEqual(rc, 0)
        self.assertFalse(a.exists())
        self.assertFalse(self.report.exists())
        self.assertEqual(len([e for e in self.bus() if e["sensor"] == "atlas.report-delivered"]), 1)

    def test_a_prefix_matching_nothing_behaves_as_before(self):
        a = self.arch(OLD)
        rc, _, err = self.run_verb(sha(NEW)[:12])
        self.assertEqual(rc, 1)
        self.assertIn("no REPORT-TO-SEND", err)
        self.report.write_text(NEW)
        rc, _, err = self.run_verb(sha(OLD + "z")[:12])
        self.assertEqual(rc, 3)
        self.assertTrue(a.exists())
        self.assertEqual(self.report.read_text(), NEW)

    def test_an_archive_is_judged_by_its_bytes_not_its_name(self):
        liar = self.arch(NEW, ARCH + sha(OLD))  # named like OLD, holds NEW
        rc, _, _ = self.run_verb(sha(OLD))
        self.assertEqual(rc, 1)
        self.assertTrue(liar.exists())
        rc, _, _ = self.run_verb(sha(NEW))
        self.assertEqual(rc, 0)
        self.assertFalse(liar.exists())

    def test_a_symlink_named_like_an_archive_is_never_followed_or_removed(self):
        target = self.tmp / "target"
        target.write_text(OLD)
        link = self.tmp / (ARCH + sha(OLD))
        link.symlink_to(target)
        rc, _, _ = self.run_verb(sha(OLD))
        self.assertEqual(rc, 1)
        self.assertTrue(link.is_symlink())
        self.assertEqual(target.read_text(), OLD)


class TestTrails(td.Case):
    def test_a_done_leftover_removed_by_the_next_run_leaves_a_line(self):  # acceptance 7 (B-AM-18)
        done = self.tmp / ".REPORT-TO-SEND.done.99999999.abc"
        done.write_text(OLD)
        self.run_verb(sha(NEW))
        self.assertFalse(done.exists())
        log = (self.tmp / "drift.log").read_text()
        self.assertIn("leftover of a verified delivery removed: .REPORT-TO-SEND.done.99999999.abc", log)
        self.assertIn("(sha256 %s)" % sha(OLD)[:12], log)

    def test_a_failed_restore_on_the_raced_path_names_the_temp(self):  # acceptance 8 (B-AM-19)
        self.report.write_text(OLD)

        def hook(m):
            m.restore_undelivered = lambda tmp, report, raw: False

            real = os.rename

            def rename(src, dst, *a, **k):
                if str(src).endswith("REPORT-TO-SEND"):
                    side = self.tmp / "side"
                    side.write_text(NEW)
                    os.replace(side, src)
                return real(src, dst, *a, **k)

            p = mock.patch.object(os, "rename", rename)
            p.start()
            self.addCleanup(p.stop)

        rc, _, err = self.run_verb(sha(OLD), hook=hook)
        self.assertEqual(rc, 3)
        self.assertIn(".REPORT-TO-SEND.delivered.", err)
        self.assertIn("was left in place", err)


if __name__ == "__main__":
    unittest.main()
