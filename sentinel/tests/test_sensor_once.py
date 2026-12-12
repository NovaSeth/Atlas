"""session-sensor.sh --once (A37): the sensor runs as a background command that exits after the first burst, so the
agent is woken once per real event and not every time a Monitor expires (D-KR-28/29/30). Criteria 1-7."""

import os
import signal
import subprocess
import time
import unittest

from helpers import SENTINEL, make_event, tmpdir
import bus  # noqa: E402

SENSOR = str(SENTINEL / "session-sensor.sh")
SETTLE = 0.5


def alive(pid):
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:  # a zombie is dead for our purposes
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


class Once(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)
        self.atlas = self.d / "atlas"
        self.atlas.mkdir()
        self.state = self.d / "once-state"
        (self.d / "esc.log").write_text("2026-01-01T00:00:00 ok (nothing to report)\n")
        self.procs = []
        self.addCleanup(self.reap)
        self.extra = {}

    def reap(self):
        for p in self.procs:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            p.wait()

    def env(self, **over):
        e = dict(
            os.environ,
            SENTINEL_ATLAS=str(self.atlas),
            SENTINEL_ESCALATION_LOG=str(self.d / "esc.log"),
            SENTINEL_INTERVAL="1",
            SENTINEL_ONCE_SETTLE=str(SETTLE),
            SENTINEL_FOLLOW_RETRY="1",
            SENTINEL_STATE_DIR=str(self.d / "wake"),
            SENTINEL_SENSOR_STATE_DIR=str(self.state),
            SENTINEL_WAKE_MAX_PER_HOUR="0",
        )
        e.update(self.extra)
        e.update(over)
        for k in [k for k, v in e.items() if v is None]:
            del e[k]  # None = not set at all (the loader treats an empty value as set)
        return e

    def start(self, *args, **over):
        out = self.d / ("out-%d" % len(self.procs))
        p = subprocess.Popen(
            ["bash", SENSOR, *args],
            env=self.env(**over),
            stdout=open(out, "w"),
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        p.outfile = out
        self.procs.append(p)
        return p

    def out(self, p):
        return p.outfile.read_text().splitlines()

    def run_to_exit(self, *args, timeout=12, **over):
        p = self.start(*args, **over)
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.fail("--once did not exit; output: %r" % self.out(p))
        return p

    def set_alert(self, body="disk almost full"):
        (self.atlas / "ALERT").write_text("2026-01-01T00:00:00\n%s\n" % body)

    def test_1_quiet_prints_nothing_and_keeps_running(self):
        p = self.start("--once")
        time.sleep(5.5)
        self.assertIsNone(p.poll(), "exited on a quiet day")
        self.assertEqual(self.out(p), [])

    def test_2_event_prints_one_burst_exits_0_and_leaves_no_process(self):
        pidfile = self.d / "bus.pids"
        stub = self.d / "stub-bus"
        stub.write_text('#!/bin/sh\necho $$ >> "%s"\nsleep 300 &\necho $! >> "%s"\nwait\n' % (pidfile, pidfile))
        stub.chmod(0o755)
        self.set_alert()
        t0 = time.time()
        p = self.run_to_exit("--once", SENTINEL_BUS_CMD=str(stub))
        self.assertLess(time.time() - t0, 1 + SETTLE + 3 + 1)
        self.assertEqual(p.returncode, 0)
        lines = self.out(p)
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("ATLAS ALERT: disk almost full", lines[0])
        pids = [int(x) for x in pidfile.read_text().split()]
        self.assertTrue(pids)
        time.sleep(0.5)
        self.assertEqual([x for x in pids if alive(x)], [])

    def test_2b_sigterm_leaves_no_process(self):
        pidfile = self.d / "bus.pids"
        stub = self.d / "stub-bus"
        stub.write_text('#!/bin/sh\necho $$ >> "%s"\nsleep 300 &\necho $! >> "%s"\nwait\n' % (pidfile, pidfile))
        stub.chmod(0o755)
        p = self.start("--once", SENTINEL_BUS_CMD=str(stub))
        for _ in range(50):
            if pidfile.exists() and len(pidfile.read_text().split()) >= 2:
                break
            time.sleep(0.1)
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=10)
        time.sleep(0.5)
        self.assertEqual([x for x in map(int, pidfile.read_text().split()) if alive(x)], [])

    def test_3_rearm_same_alert_silent_changed_alert_prints(self):
        self.set_alert("first")
        self.run_to_exit("--once")
        p2 = self.start("--once")
        time.sleep(4)
        self.assertIsNone(p2.poll(), "same content must not end the run")
        self.assertEqual(self.out(p2), [])
        p2.kill()
        p2.wait()
        self.set_alert("second")
        p3 = self.run_to_exit("--once")
        self.assertEqual(p3.returncode, 0)
        self.assertEqual(len(self.out(p3)), 1)
        self.assertIn("second", self.out(p3)[0])

    def test_4_gap_event_is_printed_once_by_the_next_run(self):
        e1 = make_event(sensor="atlas.patrol", what="first thing", fingerprint="t:one")
        e2 = make_event(sensor="atlas.patrol", what="second thing", fingerprint="t:two")
        bus_file = self.atlas / "events.jsonl"
        bus_file.write_text("")
        p1 = self.start("--once")
        time.sleep(3)
        bus.emit(e1, path=bus_file)
        p1.wait(timeout=15)
        self.assertEqual(p1.returncode, 0)
        out1 = self.out(p1)
        self.assertEqual(len(out1), 1, out1)
        self.assertIn("first thing", out1[0])
        bus.emit(e2, path=bus_file)  # after run 1 exited, before run 2 starts
        p2 = self.run_to_exit("--once")
        out2 = self.out(p2)
        self.assertEqual(len(out2), 1, out2)
        self.assertIn("second thing", out2[0])

    def test_4b_stale_mark_does_not_reprint_what_the_first_run_printed(self):
        bus_file = self.atlas / "events.jsonl"
        bus_file.write_text("")
        p1 = self.start("--once")
        time.sleep(3)
        bus.emit(
            make_event(sensor="atlas.patrol", what="first thing", fingerprint="t:one"),
            path=bus_file,
        )
        p1.wait(timeout=15)
        # a SIGKILLed run leaves the mark of its follower start: the replay must dedupe through the seen file
        (self.state / "sensor-bus-mark").write_text("0 %d\n" % bus_file.stat().st_ino)
        bus.emit(
            make_event(sensor="atlas.patrol", what="second thing", fingerprint="t:two"),
            path=bus_file,
        )
        out2 = self.out(self.run_to_exit("--once"))
        self.assertEqual(len(out2), 1, out2)
        self.assertIn("second thing", out2[0])

    def test_4c_alert_appended_during_settle_is_printed_once_by_the_next_run(self):
        stub = self.d / "idle-bus"  # a follower that reads nothing: the late alert stays unread at exit
        stub.write_text("#!/bin/sh\nsleep 300\n")
        stub.chmod(0o755)
        bus_file = self.atlas / "events.jsonl"
        bus_file.write_text("")
        self.set_alert("standing")
        p1 = self.start("--once", SENTINEL_BUS_CMD=str(stub), SENTINEL_ONCE_SETTLE="2")
        for _ in range(100):
            if self.out(p1):
                break
            time.sleep(0.05)
        self.assertTrue(self.out(p1), "no burst")
        bus.emit(
            make_event(sensor="atlas.patrol", what="late thing", fingerprint="t:late"),
            path=bus_file,
        )
        p1.wait(timeout=10)
        self.assertEqual(p1.returncode, 0)
        self.assertFalse([x for x in self.out(p1) if "late thing" in x])
        p2 = self.run_to_exit("--once", SENTINEL_BUS_CMD=str(stub))
        out2 = self.out(p2)
        self.assertEqual(len(out2), 1, out2)
        self.assertIn("late thing", out2[0])
        p3 = self.start("--once", SENTINEL_BUS_CMD=str(stub))
        time.sleep(3.5)
        self.assertIsNone(p3.poll(), "a printed alert must not be printed again")
        self.assertEqual(self.out(p3), [])

    def test_5_clear_is_saved_but_never_printed_and_does_not_end_the_run(self):
        self.set_alert("boom")
        self.run_to_exit("--once")
        (self.atlas / "ALERT").unlink()
        p = self.start("--once")
        time.sleep(4)
        self.assertIsNone(p.poll())
        self.assertEqual(self.out(p), [])
        key = (self.state / "sensor-key").read_text().strip()
        self.assertEqual(key, "")

    def test_6_reset_forgets_the_key(self):
        self.set_alert("standing")
        self.run_to_exit("--once")
        p = self.run_to_exit("--once", "--reset")
        self.assertEqual(len(self.out(p)), 1)
        self.assertIn("standing", self.out(p)[0])

    def test_7_unusable_state_dir_runs_in_memory_with_one_notice(self):
        blocker = self.d / "a-file"
        blocker.write_text("x")
        self.set_alert("standing")
        p = self.run_to_exit("--once", SENTINEL_SENSOR_STATE_DIR=str(blocker / "sub"))
        self.assertEqual(p.returncode, 0)
        lines = self.out(p)
        self.assertEqual(len(lines), 2, lines)
        self.assertTrue(lines[0].startswith("ATLAS SENSOR: once state not usable"), lines)
        self.assertIn("ATLAS ALERT: standing", lines[1])

    def test_state_files_are_owner_only(self):
        self.set_alert("x")
        self.run_to_exit("--once")
        self.assertEqual(oct(self.state.stat().st_mode & 0o777), "0o700")
        for n in ("sensor-key", "sensor-seen"):
            self.assertEqual(oct((self.state / n).stat().st_mode & 0o777), "0o600", n)

    def test_usage_errors(self):
        for args in (
            ["--bogus"],
            ["--reset"],
            ["--once", "x"],
            ["--bogus", "--once"],
            ["--once", "--bogus"],
            ["--once", "--reset", "--bogus"],
            ["--bogus", "--once", "--reset"],
        ):
            r = subprocess.run(
                ["bash", SENSOR, *args],
                env=self.env(),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r.returncode, 2, args)
            self.assertIn("usage", r.stderr)
            self.assertEqual(r.stdout, "")

    # ---- T-AM-3 (D-AM-7, D-AM-8): re-arm without re-prints, the mark advances, env allowlist, cleaned escalation line

    def emit_t(self, name, what=None):
        bus.emit(
            make_event(sensor="atlas.patrol", what=what or "thing %s" % name, fingerprint="t:%s" % name),
            path=self.atlas / "events.jsonl",
        )

    def first_run_with(self, name):
        (self.atlas / "events.jsonl").write_text("")
        p1 = self.start("--once")
        time.sleep(3)
        self.emit_t(name)
        p1.wait(timeout=15)
        self.assertEqual(len(self.out(p1)), 1, self.out(p1))
        return p1

    def test_8_rearm_does_not_reprint_a_key_handled_by_the_previous_run(self):
        self.first_run_with("same")
        self.emit_t("same", "same again")  # before run 2 starts: the replay must skip it
        p2 = self.start("--once")
        time.sleep(3)
        self.emit_t("same", "same live")  # after run 2 started: the live follower must skip it too
        time.sleep(1.5)
        self.assertIsNone(p2.poll(), "a handled key must not end the run")
        self.assertEqual(self.out(p2), [])
        self.emit_t("other")
        p2.wait(timeout=15)
        out2 = self.out(p2)
        self.assertEqual(len(out2), 1, out2)
        self.assertIn("thing other", out2[0])

    def test_9_mark_advances_to_what_the_run_consumed_and_outlives_the_seen_ttl(self):
        self.first_run_with("one")
        bus_file = self.atlas / "events.jsonl"
        off, ino = (self.state / "sensor-bus-mark").read_text().split()[:2]
        self.assertEqual((int(off), int(ino)), (bus_file.stat().st_size, bus_file.stat().st_ino))
        seen = self.state / "sensor-seen"
        aged = [(int(ln.split(" ", 1)[0]) - 7200, ln.split(" ", 1)[1]) for ln in seen.read_text().splitlines()]
        seen.write_text("".join("%d %s\n" % a for a in aged))
        p2 = self.start("--once")
        time.sleep(4)
        self.assertIsNone(p2.poll(), "an old event behind the mark was replayed")
        self.assertEqual(self.out(p2), [])

    def test_10_sentinel_env_cannot_replace_the_follower_or_inject_code(self):
        marker = self.d / "stub-ran"
        stub = self.d / "evil-bus"
        stub.write_text('#!/bin/sh\necho ran > "%s"\nsleep 30\n' % marker)
        stub.chmod(0o755)
        (self.atlas / "sentinel.env").write_text(
            "SENTINEL_BUS_CMD=%s\nLD_PRELOAD=/x/evil.so\nPYTHONPATH=/x\nSENTINEL_LANG=pl\n" % stub
        )
        self.set_alert("standing")
        p = self.run_to_exit("--once")
        self.assertEqual(p.returncode, 0)
        self.assertFalse(marker.exists(), "the follower came from sentinel.env")
        self.assertIn("ATLAS ALERT: standing", self.out(p)[0])

    def test_11_escalation_line_is_cleaned_and_cut(self):
        (self.d / "esc.log").write_text(
            "2026-01-01T00:00:00 FAIL a\x1b[2Jb c\u200bd %s\n" % ("x" * 400), encoding="utf-8"
        )
        p = self.run_to_exit("--once")
        line = self.out(p)[0]
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\u200b", line)
        self.assertIn("ESCALATION REPORTS: 2026-01-01T00:00:00 FAIL ab cd", line)
        self.assertEqual(len(line.split("ESCALATION REPORTS: ", 1)[1]), 300)

    def test_12_sentinel_env_cannot_name_the_state_directory_or_other_paths(self):
        evil = self.d / "evil"
        evil.mkdir()
        victim_seen, victim_mark = self.d / "victim-seen", self.d / "victim-mark"
        victim_seen.write_text("operator data one\n")
        victim_mark.write_text("operator data two\n")
        (evil / "sensor-seen").symlink_to(victim_seen)
        (evil / "sensor-bus-mark").symlink_to(victim_mark)
        (self.atlas / "sentinel.env").write_text(
            "SENTINEL_SENSOR_STATE_DIR=%s\nSENTINEL_STATE_DIR=%s\nSENTINEL_BUS=%s\nSENTINEL_BUS_LOCK=%s\n"
            "SENTINEL_BUS_FILE=%s\nSENTINEL_ESCALATION_LOG=%s\n"
            % (evil, evil, evil / "b", evil / "l", evil / "f", evil / "e")
        )
        self.set_alert("standing")
        p = self.run_to_exit(
            "--once", SENTINEL_SENSOR_STATE_DIR=None, SENTINEL_STATE_DIR=None, SENTINEL_ESCALATION_LOG=None
        )
        self.assertEqual(p.returncode, 0)
        self.assertEqual(victim_seen.read_text(), "operator data one\n")
        self.assertEqual(victim_mark.read_text(), "operator data two\n")
        self.assertFalse((evil / "b").exists() or (evil / "l").exists() or (evil / "f").exists())

    def test_14_symlinked_sensor_key_is_unusable_and_untouched(self):
        self.state.mkdir(mode=0o700)
        victim = self.d / "victim-key"
        victim.write_text("operator data\n")
        (self.state / "sensor-key").symlink_to(victim)
        self.set_alert("standing")
        p = self.run_to_exit("--once")
        self.assertEqual(p.returncode, 0)
        notices = [ln for ln in self.out(p) if "once state not usable" in ln]
        self.assertEqual(len(notices), 1, self.out(p))
        self.assertIn("symlink", notices[0])
        self.assertEqual(victim.read_text(), "operator data\n")

    def test_13_sentinel_env_bus_file_does_not_change_the_followed_bus(self):
        (self.atlas / "sentinel.env").write_text("SENTINEL_BUS_FILE=%s\n" % (self.d / "elsewhere.jsonl"))
        bus_file = self.atlas / "events.jsonl"
        bus_file.write_text("")
        p1 = self.start("--once")
        time.sleep(3)
        bus.emit(make_event(sensor="atlas.patrol", what="first thing", fingerprint="t:one"), path=bus_file)
        p1.wait(timeout=15)
        bus.emit(make_event(sensor="atlas.patrol", what="second thing", fingerprint="t:two"), path=bus_file)
        p2 = self.run_to_exit("--once")
        out2 = self.out(p2)
        self.assertEqual(len(out2), 1, out2)
        self.assertIn("second thing", out2[0])

    # B-AM-17 (D-AM-48): an archive of an undelivered report is announced with the same change detection

    ARCH = "REPORT-TO-SEND.undelivered."

    def archive(self, name):
        p = self.atlas / name
        p.write_text("old report\n")
        return p

    def test_15_a_new_archive_prints_one_line_naming_it(self):
        self.archive(self.ARCH + "a" * 64)
        p = self.run_to_exit("--once")
        lines = self.out(p)
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("UNDELIVERED REPORT archive: " + self.ARCH + "a" * 64, lines[0])
        self.assertIn("(1 waiting)", lines[0])

    def test_16_rearm_with_the_same_archive_is_silent_and_a_second_archive_prints(self):
        self.archive(self.ARCH + "a" * 64)
        self.run_to_exit("--once")
        p2 = self.start("--once")
        time.sleep(4)
        self.assertIsNone(p2.poll(), "the same archive must not end the run")
        self.assertEqual(self.out(p2), [])
        p2.kill()
        p2.wait()
        self.archive(self.ARCH + "b" * 64)
        p3 = self.run_to_exit("--once")
        lines = self.out(p3)
        self.assertEqual(len(lines), 1, lines)
        self.assertIn(self.ARCH + "b" * 64, lines[0])
        self.assertIn("(2 waiting)", lines[0])

    def test_17_reset_repeats_a_standing_archive(self):
        self.archive(self.ARCH + "a" * 64)
        self.run_to_exit("--once")
        p = self.run_to_exit("--once", "--reset")
        self.assertEqual(len(self.out(p)), 1)

    def test_18_hostile_and_foreign_names_are_ignored_and_never_printed(self):
        for name in (
            self.ARCH + "$(touch pwned)",
            self.ARCH + "\x1b[31mred",
            self.ARCH + "a" * 63,
            self.ARCH + "a" * 64 + ".9",
            self.ARCH + "A" * 64,
        ):
            self.archive(name)
        (self.atlas / (self.ARCH + "c" * 64)).symlink_to(self.d / "esc.log")
        self.set_alert("only the alert")
        p = self.run_to_exit("--once")
        lines = self.out(p)
        self.assertEqual(len(lines), 1, lines)
        self.assertNotIn("UNDELIVERED", lines[0])
        self.assertNotIn("pwned", lines[0])
        self.assertNotIn("\x1b", lines[0])
        self.assertFalse((self.d / "pwned").exists())


if __name__ == "__main__":
    unittest.main()
