#!/usr/bin/env python3
"""T-KR-39 (D-KR-32..34): escalation reports a resident whose unit is active but whose session sensor is gone.
Criteria 1-7 of the brief; temp dirs for the cgroup and proc roots, PATH stubs, never the live host."""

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
SENSOR = "bash\0/opt/atlas/sentinel/session-sensor.sh\0--once\0"
OTHER = "sleep\0100\0"


class Unresponsive(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="esc-unresp-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.atlas, self.bin = self.tmp / "atlas", self.tmp / "bin"
        self.state = self.tmp / "state"
        self.cgroot, self.proc = self.tmp / "cgroup", self.tmp / "proc"
        for d in (self.atlas, self.bin, self.cgroot, self.proc):
            d.mkdir()
        self.mails = self.tmp / "mails.txt"
        (self.bin / "mail").write_text(
            '#!/bin/bash\necho "MAIL $*" >> %s; cat >> %s\n' % (self.mails, self.mails)
        )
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
        self.cg_dir = self.cgroot / CG.lstrip("/")
        self.cg_dir.mkdir(parents=True)
        self.pids = []

    def add_proc(self, argv, in_cgroup=True, readable=True):
        pid = str(1000 + len(self.pids))
        self.pids.append(pid)
        d = self.proc / pid
        d.mkdir()
        if readable:
            (d / "cmdline").write_bytes(argv.encode())
        if in_cgroup:
            with open(self.cg_dir / "cgroup.procs", "a") as f:
                f.write(pid + "\n")
        return pid

    def run_esc(self, **extra):
        self.hb.touch()
        env = dict(
            os.environ,
            SENTINEL_ATLAS=str(self.atlas),
            SENTINEL_STATE=str(self.state),
            SENTINEL_STREAM_HEARTBEAT=str(self.hb),
            SENTINEL_EMAIL="nobody@example.com",
            SENTINEL_NOTIFY_CMD="",
            SENTINEL_LANG="en",
            SENTINEL_RESIDENT_UNIT=UNIT,
            SENTINEL_RESIDENT_SCREEN="",
            SENTINEL_CGROUP_ROOT=str(self.cgroot),
            SENTINEL_PROC_ROOT=str(self.proc),
            STUB_CGROUP=CG,
            PATH="%s:%s" % (self.bin, os.environ["PATH"]),
        )
        env.pop("SENTINEL_RESIDENT_SENSOR_MAX_AGE", None)
        env.update(extra)
        return subprocess.run(
            ["bash", str(ESC)], env=env, capture_output=True, text=True, timeout=90
        )

    @property
    def marker(self):
        return self.state / "resident-sensor-absent-since"

    @property
    def flag(self):
        return self.state / "resident-unresponsive"

    def age_marker(self, minutes):
        t = time.time() - minutes * 60
        os.utime(self.marker, (t, t))

    def log(self):
        return (self.state / "escalation.log").read_text()

    def mail_count(self):
        return self.mails.read_text().count("MAIL") if self.mails.exists() else 0

    # 1
    def test_1_responsive_sensor_present(self):
        self.add_proc(SENSOR)
        r = self.run_esc()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.flag.exists())
        self.assertIn("ok (patrol alive", self.log())
        self.assertEqual(self.mail_count(), 0)

    def test_1b_sensor_run_directly_counts(self):
        self.add_proc("/opt/atlas/sentinel/session-sensor.sh\0--once\0")
        self.assertEqual(self.run_esc().returncode, 0)
        self.assertFalse(self.marker.exists())

    # 2
    def test_2_gone_briefly_creates_marker_only(self):
        self.add_proc(OTHER)
        before = time.time()
        r = self.run_esc()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(self.marker.exists())
        self.assertGreaterEqual(self.marker.stat().st_mtime, before - 2)
        self.assertFalse(self.flag.exists())
        self.assertEqual(self.mail_count(), 0)
        self.age_marker(30)
        old = self.marker.stat().st_mtime
        self.assertEqual(self.run_esc().returncode, 0)
        self.assertEqual(
            self.marker.stat().st_mtime, old
        )  # the first observation is kept

    # 3
    def test_3_gone_too_long_reports_once(self):
        self.add_proc(OTHER)
        self.run_esc()
        self.age_marker(90)
        r = self.run_esc()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertTrue(self.flag.exists())
        self.assertIn("PROBLEM: resident-unresponsive", self.log())
        self.assertEqual(self.mail_count(), 1)
        self.assertIn("RESIDENT NOT RESPONDING", self.mails.read_text())
        self.assertIn(UNIT, self.mails.read_text())
        self.assertEqual(self.run_esc().returncode, 1)
        self.assertEqual(self.mail_count(), 1)  # throttled
        self.assertTrue(self.flag.exists())

    def test_3b_limit_is_configurable(self):
        self.add_proc(OTHER)
        self.run_esc()
        self.age_marker(10)
        self.assertEqual(self.run_esc().returncode, 0)
        self.assertEqual(
            self.run_esc(SENTINEL_RESIDENT_SENSOR_MAX_AGE="5").returncode, 1
        )

    def test_3c_polish_text(self):
        self.add_proc(OTHER)
        self.run_esc()
        self.age_marker(90)
        self.run_esc(SENTINEL_LANG="pl")
        self.assertNotIn("RESIDENT NOT RESPONDING", self.mails.read_text())
        self.assertNotIn("esc.resident_unresponsive", self.mails.read_text())
        self.assertIn(UNIT, self.mails.read_text())

    # 4
    def test_4_back_clears_marker_flag_and_throttle(self):
        self.add_proc(OTHER)
        self.run_esc()
        self.age_marker(90)
        self.run_esc()
        self.assertTrue((self.state / "sent-resident-unresponsive").exists())
        self.add_proc(SENSOR)
        r = self.run_esc()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.flag.exists())
        self.assertFalse((self.state / "sent-resident-unresponsive").exists())
        self.assertEqual(self.mail_count(), 1)

    # 5
    def _stale_state(self):
        self.state.mkdir(exist_ok=True)
        self.marker.touch()
        self.age_marker(500)
        self.flag.touch()

    def test_5_unit_inactive_is_resident_dead_only(self):
        self._stale_state()
        r = self.run_esc(STUB_UNIT_ACTIVE="0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("PROBLEM: resident-dead", self.log())
        self.assertNotIn("resident-unresponsive", self.log())
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.flag.exists())

    def test_5_resident_off(self):
        self._stale_state()
        (self.atlas / "RESIDENT-OFF").touch()
        self.assertEqual(self.run_esc().returncode, 0)
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.flag.exists())

    def test_5_limit_zero_disables(self):
        self._stale_state()
        self.assertEqual(
            self.run_esc(SENTINEL_RESIDENT_SENSOR_MAX_AGE="0").returncode, 0
        )
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.flag.exists())

    def test_5_screen_only_is_skipped(self):
        self._stale_state()
        (self.bin / "screen").write_text("#!/bin/bash\necho '\t12.agent\t(Detached)'\n")
        r = self.run_esc(SENTINEL_RESIDENT_UNIT="", SENTINEL_RESIDENT_SCREEN="agent")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.flag.exists())

    # 6
    def _assert_unmeasurable(self, **extra):
        self._stale_state()
        r = self.run_esc(**extra)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.log().count("resident sensor: not measurable ("), 1)
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.flag.exists())
        self.assertEqual(self.mail_count(), 0)

    def test_6_empty_controlgroup(self):
        self._assert_unmeasurable(STUB_CGROUP="")

    def test_6_missing_cgroup_procs(self):
        self._assert_unmeasurable()

    def test_6_unreadable_cgroup_procs(self):
        procs = self.cg_dir / "cgroup.procs"
        procs.write_text("1000\n")
        procs.chmod(0)
        if os.access(procs, os.R_OK):
            self.skipTest("running as root: chmod 0 stays readable")
        self._assert_unmeasurable()

    def test_6_every_cmdline_unreadable(self):
        self.add_proc("x", readable=False)
        self.add_proc("y", readable=False)
        self._assert_unmeasurable()

    def test_6_empty_procs_file(self):
        (self.cg_dir / "cgroup.procs").write_text("")
        self._assert_unmeasurable()

    def test_6_cgroup_path_escape_is_not_measurable(self):
        self._assert_unmeasurable(STUB_CGROUP="/../../etc")

    def test_6_invalid_limit_falls_back_to_60(self):
        self.add_proc(OTHER)
        for bad in ("abc", "", "5 min", "-3", "1e3"):
            with self.subTest(bad=bad):
                shutil.rmtree(self.state, True)
                self.run_esc()
                self.age_marker(30)
                r = self.run_esc(SENTINEL_RESIDENT_SENSOR_MAX_AGE=bad)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertNotIn("syntax error", r.stderr)
                self.assertIn("SENTINEL_RESIDENT_SENSOR_MAX_AGE", self.log())
                self.age_marker(90)
                self.assertEqual(
                    self.run_esc(SENTINEL_RESIDENT_SENSOR_MAX_AGE=bad).returncode, 1
                )

    # 7
    def test_7_process_outside_the_cgroup_does_not_count(self):
        self.add_proc(OTHER)
        self.add_proc(SENSOR, in_cgroup=False)
        self.run_esc()
        self.assertTrue(self.marker.exists())

    def test_7_other_words_containing_the_name_do_not_count(self):
        self.add_proc("grep\0session-sensor.sh\0notes\0")
        self.add_proc("vim\0notes-session-sensor.sh.txt\0")
        self.add_proc("sleep\0session-sensor.sh.bak\0")
        self.run_esc()
        self.assertTrue(self.marker.exists())

    def test_7_one_unreadable_cmdline_among_readable_is_absent_not_unmeasurable(self):
        self.add_proc("x", readable=False)
        self.add_proc(OTHER)
        self.run_esc()
        self.assertTrue(self.marker.exists())
        self.assertNotIn("not measurable", self.log())


if __name__ == "__main__":
    unittest.main()
