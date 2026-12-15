#!/usr/bin/env python3
"""T-AM-21 (D-AM-59, D-AM-65): escalation turns the root revive stamp into ONE bus event and a heartbeat line, validates
the revive settings and shows a stuck revive; it never trusts a forged stamp. Temp dirs, PATH stubs, never the host."""

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ESC = ROOT / "sentinel" / "escalation.sh"
UNIT = "atlas-resident.service"
CG = "/system.slice/atlas-resident.service"
OTHER = "sleep\0100\0"
BOOT = "0123abcd-0123-4abc-8def-0123456789ab"
ID1, ID2 = "0123456789abcdef", "fedcba9876543210"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="esc-revive-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.atlas, self.bin, self.state = self.tmp / "atlas", self.tmp / "bin", self.tmp / "state"
        self.rt, self.rev = self.tmp / "rt", self.tmp / "rev"
        self.cgroot, self.proc = self.tmp / "cgroup", self.tmp / "proc"
        for d in (self.atlas, self.bin, self.rt, self.rev, self.cgroot, self.proc):
            d.mkdir()
        self.mails = self.tmp / "mails.txt"
        (self.bin / "mail").write_text('#!/bin/bash\necho "MAIL $*" >> %s; cat >> %s\n' % (self.mails, self.mails))
        (self.bin / "systemctl").write_text(
            "#!/bin/bash\n"
            'case "$1" in\n'
            '  is-active) [ "${STUB_UNIT_ACTIVE:-1}" = 1 ]; exit $? ;;\n'
            '  show) printf "%s\\n" "${STUB_CGROUP-}"; exit 0 ;;\n'
            "esac\nexit 0\n"
        )
        (self.bin / "screen").write_text("#!/bin/bash\nexit 0\n")
        for p in self.bin.iterdir():
            p.chmod(0o755)
        (self.atlas / "heartbeat.log").write_text("x ok\n")
        self.hb = self.tmp / "stream.heartbeat"
        cg = self.cgroot / CG.lstrip("/")
        cg.mkdir(parents=True)
        (self.proc / "1000").mkdir()
        (self.proc / "1000" / "cmdline").write_bytes(OTHER.encode())
        (cg / "cgroup.procs").write_text("1000\n")

    def run_esc(self, **extra):
        self.hb.touch()
        env = dict(
            os.environ,
            SENTINEL_ATLAS=str(self.atlas),
            SENTINEL_STATE=str(self.state),
            SENTINEL_STATE_DIR=str(self.rt),
            SENTINEL_STREAM_HEARTBEAT=str(self.hb),
            SENTINEL_EMAIL="nobody@example.com",
            SENTINEL_NOTIFY_CMD="",
            SENTINEL_LANG="en",
            SENTINEL_RESIDENT_UNIT=UNIT,
            SENTINEL_RESIDENT_SCREEN="",
            SENTINEL_CGROUP_ROOT=str(self.cgroot),
            SENTINEL_PROC_ROOT=str(self.proc),
            SENTINEL_REVIVE_DIR=str(self.rev),
            SENTINEL_REVIVE_TRUSTED_UID=str(os.getuid()),
            STUB_CGROUP=CG,
            PATH="%s:%s" % (self.bin, os.environ["PATH"]),
        )
        for k in (
            "SENTINEL_RESIDENT_SENSOR_MAX_AGE",
            "SENTINEL_RESIDENT_REVIVE_AFTER",
            "SENTINEL_RESIDENT_REVIVE_INTERVAL",
        ):
            env.pop(k, None)
        env.update(extra)
        return subprocess.run(["bash", str(ESC)], env=env, capture_output=True, text=True, timeout=90)

    def stamp(self, rid=ID1, result="ok", age=30, unit=UNIT, minutes=130, boot=BOOT):
        line = "v1 %s %d %s %s %d %s\n" % (rid, int(time.time()) - age, boot, unit, minutes, result)
        (self.rev / "last").write_text(line)
        (self.rev / "last").chmod(0o644)
        return line

    def log(self):
        p = self.state / "escalation.log"
        return p.read_text() if p.exists() else ""

    def events(self):
        p = self.atlas / "events.jsonl"
        if not p.exists():
            return []
        out = [json.loads(ln) for ln in p.read_text().splitlines() if ln.strip()]
        return [e for e in out if e.get("sensor") == "resident.revived"]


class RevivedEvent(Base):
    def test_rf4_revived_event_once_per_id(self):
        self.stamp()
        r = self.run_esc()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self.run_esc()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        evs = self.events()
        self.assertEqual(
            len(evs), 1, (self.atlas / "events.jsonl").read_text() if (self.atlas / "events.jsonl").exists() else ""
        )
        ev = evs[0]
        self.assertEqual((ev["severity"], ev["confidence"]), ("warning", "measured"))
        self.assertEqual(ev["fingerprint"], "resident.revived:" + UNIT)
        self.assertEqual(
            ev["evidence"],
            {"unit": UNIT, "absent_minutes": 130, "result": "ok", "revive_id": ID1, "digest": True},
        )
        self.assertIn(UNIT, ev["what"])
        self.assertIn("130", ev["message"])
        self.assertEqual(
            self.log().count("resident revived: %s after 130 min without its session sensor (ok)" % UNIT), 1
        )
        self.assertEqual((self.state / "revive-seen").read_text().strip(), ID1)
        self.stamp(rid=ID2, result="failed")  # a new id emits again
        self.run_esc()
        self.assertEqual([e["evidence"]["revive_id"] for e in self.events()], [ID1, ID2])
        self.assertEqual(self.events()[1]["evidence"]["result"], "failed")

    def test_pending_stamp_waits_then_shows_unknown(self):
        self.stamp(result="pending", age=60)
        self.run_esc()
        self.assertEqual(self.events(), [])
        self.assertFalse((self.state / "revive-seen").exists())
        self.stamp(result="pending", age=1000)
        self.run_esc()
        evs = self.events()
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["evidence"]["result"], "unknown")

    def test_failed_emit_is_retried(self):
        self.stamp()
        bad = self.tmp / "ro"
        bad.write_text("not a directory")
        self.run_esc(SENTINEL_STATE_DIR=str(self.rt), SENTINEL_BUS_LOCK=str(bad / "lock"))
        self.assertIn("resident revived: bus emit failed (retried next run)", self.log())
        self.assertFalse((self.state / "revive-seen").exists())
        self.run_esc()
        self.assertEqual(len(self.events()), 1)

    def test_rf4_after_revive_no_resident_dead(self):
        # the unit is active again after the restart, the sensor is still absent and the old marker is kept
        self.stamp()
        self.run_esc()
        marker = self.state / "resident-sensor-absent-since"
        t = time.time() - 7200
        os.utime(marker, (t, t))
        r = self.run_esc()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("PROBLEM: resident-unresponsive", self.log())
        self.assertNotIn("resident-dead", self.log())
        self.assertEqual(len(self.events()), 1)

    def test_not_a_problem_kind(self):
        self.stamp()
        r = self.run_esc()
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("PROBLEM", self.log())
        self.assertIn("ok (patrol alive", self.log())


class Forged(Base):
    def assert_ignored(self, why):
        r = self.run_esc()
        self.assertEqual(r.returncode, 0, why + r.stdout + r.stderr)
        self.assertEqual(self.events(), [], why)
        self.assertNotIn("resident revived", self.log(), why)
        self.assertFalse((self.state / "revive-seen").exists(), why)

    def test_rf3_forged_stamp_not_trusted(self):
        good = "v1 %s %d %s %s 130 ok\n" % (ID1, int(time.time()) - 30, BOOT, UNIT)
        last = self.rev / "last"
        cases = {
            "oversized": good.rstrip("\n") + " " * 600 + "\n",
            "two lines": good + good,
            "no newline injection": good.replace(" ok", " ok\nv1 x"),
            "shell": good.replace(UNIT, "$(touch pwned).service"),
            "quote": good.replace(UNIT, 'a"b.service'),
            "escape bytes": good.replace(" ok", " ok\x1b[31m"),
            "newline unit": good.replace(UNIT, "a\nb.service"),
            "bad result": good.replace(" ok", " fine"),
            "bad id": good.replace(ID1, "ZZ" + ID1[2:]),
            "bad boot": good.replace(BOOT, "not-a-boot-id"),
            "empty": "",
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                last.write_text(text)
                self.assert_ignored(name)
        self.assertFalse((self.tmp / "pwned").exists())
        self.assertFalse((self.state.parent / "pwned").exists())

    def test_rf3_symlink_or_foreign_owner_or_writable_stamp(self):
        good = self.stamp()
        real = self.tmp / "real-last"
        real.write_text(good)
        (self.rev / "last").unlink()
        (self.rev / "last").symlink_to(real)
        self.assert_ignored("symlink")
        (self.rev / "last").unlink()
        self.stamp()
        r = self.run_esc(SENTINEL_REVIVE_TRUSTED_UID=str(os.getuid() + 1))
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.events(), [], "foreign owner")
        (self.rev / "last").chmod(0o666)
        self.assert_ignored("group/other-writable")

    def test_rf3_stamp_directory_symlink_is_not_followed(self):
        self.stamp()
        link = self.tmp / "linkdir"
        link.symlink_to(self.rev)
        r = self.run_esc(SENTINEL_REVIVE_DIR=str(link))
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.events(), [])


class MarkerNeverBlocks(Base):
    def test_c_f4_fifo_as_revive_seen_does_not_stall_escalation(self):
        self.stamp()
        self.state.mkdir(exist_ok=True)
        os.mkfifo(self.state / "revive-seen")
        marker = self.state / "resident-sensor-absent-since"
        marker.touch()
        t = time.time() - 7200
        os.utime(marker, (t, t))
        t0 = time.monotonic()
        r = self.run_esc()
        self.assertLess(time.monotonic() - t0, 60, r.stderr)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)  # the existing alarm still goes out
        self.assertIn("MAIL", self.mails.read_text())
        self.assertIn("RESIDENT NOT RESPONDING", self.mails.read_text())
        # at-least-once: the event may repeat, the marker is replaced by a regular file
        self.assertTrue((self.state / "revive-seen").is_file())
        self.run_esc()
        self.assertLessEqual(len(self.events()), 2)
        self.assertEqual((self.state / "revive-seen").read_text().strip(), ID1)

    def test_r3_c_f4_directory_at_revive_seen_is_not_entered_and_alarms_still_run(self):
        """Codex r3 C-F4: mv -fT, a random temp name; a directory planted at the marker gets no file."""
        self.stamp()
        self.state.mkdir(exist_ok=True)
        (self.state / "revive-seen").mkdir()
        os.mkfifo(self.state / "revive-seen.tmp")  # predictable old temp names have no effect
        (self.state / ".revive-seen.tmp").symlink_to(self.tmp / "victim")
        marker = self.state / "resident-sensor-absent-since"
        marker.touch()
        t = time.time() - 7200
        os.utime(marker, (t, t))
        r = self.run_esc()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("RESIDENT NOT RESPONDING", self.mails.read_text())
        self.assertEqual(list((self.state / "revive-seen").iterdir()), [])
        self.assertFalse((self.tmp / "victim").exists())
        self.assertIn("marker not written", self.log())
        self.assertEqual([p.name for p in self.state.glob(".revive-seen.*") if p.name != ".revive-seen.tmp"], [])

    def test_c_f4_fifo_as_stamp_or_status_is_ignored_without_blocking(self):
        for name in ("last", "status"):
            (self.rev / name).unlink(missing_ok=True)
            os.mkfifo(self.rev / name)
        t0 = time.monotonic()
        r = self.run_esc()
        self.assertLess(time.monotonic() - t0, 60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.events(), [])


class SettingsHeartbeat(Base):
    def test_invalid_settings_one_heartbeat_value_not_echoed(self):
        r = self.run_esc(SENTINEL_RESIDENT_REVIVE_AFTER="SECRETVAL$(x)", SENTINEL_RESIDENT_REVIVE_INTERVAL="12 h")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        log = self.log()
        self.assertEqual(log.count("SENTINEL_RESIDENT_REVIVE_AFTER is not a number of minutes, revive off"), 1)
        self.assertEqual(log.count("SENTINEL_RESIDENT_REVIVE_INTERVAL is not a number of minutes, revive off"), 1)
        self.assertNotIn("SECRETVAL", log)
        self.assertNotIn("12 h", log)

    def test_valid_settings_are_silent(self):
        self.run_esc(SENTINEL_RESIDENT_REVIVE_AFTER="120", SENTINEL_RESIDENT_REVIVE_INTERVAL="360")
        self.assertNotIn("not a number", self.log())

    def status(self, text, age=0):
        p = self.rev / "status"
        p.write_text("%d %s\n" % (int(time.time()) - age, text))
        p.chmod(0o644)

    def test_unit_mismatch_status_is_shown(self):
        for code in ("unit-mismatch", "invalid-setting", "restart-failed", "unsafe-code"):
            with self.subTest(code=code):
                shutil.rmtree(self.state, True)
                self.status(code)
                self.run_esc()
                self.assertEqual(self.log().count("resident revive: not acting (%s)" % code), 1)

    def test_other_or_stale_or_forged_status_is_silent(self):
        for text, age in (("absent 30", 0), ("off", 0), ("unit-mismatch", 3600)):
            self.status(text, age)
            self.run_esc()
        self.status("unit-mismatch bad", 0)
        self.run_esc()
        (self.rev / "status").write_text("%d unit-mismatch\n%s" % (int(time.time()), "x" * 200))
        self.run_esc()
        (self.rev / "status").unlink()
        real = self.tmp / "real-status"
        real.write_text("%d unit-mismatch\n" % int(time.time()))
        (self.rev / "status").symlink_to(real)
        self.run_esc()
        self.assertNotIn("resident revive: not acting", self.log())


if __name__ == "__main__":
    unittest.main()
