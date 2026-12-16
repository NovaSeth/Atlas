#!/usr/bin/env python3
"""T-AM-21 (D-AM-55..D-AM-62): sentinel/revive.py restarts an active resident unit whose session sensor stays
absent, at most once per interval, whatever the atlas-writable files hold. A fake systemctl on PATH, temp dirs for the
state, the revive directory and the cgroup/proc roots: never the live host."""

import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REVIVE = ROOT / "sentinel" / "revive.py"
SENSOR_SH = ROOT / "sentinel" / "resident-sensor.sh"
UNIT = "atlas-resident.service"
CG = "/system.slice/atlas-resident.service"
SENSOR = "bash\0/opt/atlas/sentinel/session-sensor.sh\0--once\0"
OTHER = "sleep\0100\0"
INV0 = "a" * 32
LAST_RE = re.compile(
    r"^v1 [0-9a-f]{16} [0-9]{1,12} [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12} "
    r"[A-Za-z0-9@._:-]{1,120}[.]service [0-9]{1,6} (pending|ok|failed)$"
)
MIN = 60


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="revive-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = self.tmp / "state"
        self.rdir = self.tmp / "rev"
        self.bin = self.tmp / "bin"
        self.stub = self.tmp / "stub"
        self.cgroot, self.proc = self.tmp / "cgroup", self.tmp / "proc"
        for d in (self.state, self.bin, self.stub, self.cgroot, self.proc, self.state / "runtime"):
            d.mkdir()
        self.cg_dir = self.cgroot / CG.lstrip("/")
        self.cg_dir.mkdir(parents=True)
        self.pids = []
        s = self.stub
        (self.bin / "systemctl").write_text(
            "#!/bin/bash\n"
            f"S={s}\n"
            'echo "$*" >> "$S/calls"\n'
            'env | sort > "$S/env"\n'
            'case "$1" in\n'
            "  show)\n"
            '    if [ "$3" = ControlGroup ]; then\n'
            '      [ -e "$S/flip-inactive" ] && sed -i "s/^ActiveState=.*/ActiveState=inactive/" "$S/show"\n'
            '      [ -e "$S/flip-inv" ] && sed -i "s/^InvocationID=.*/InvocationID=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/" "$S/show"\n'
            '      cat "$S/cg" 2>/dev/null; exit 0\n'
            "    fi\n"
            '    cat "$S/show"; exit 0 ;;\n'
            "  restart | try-restart)\n"
            '    echo "$2" >> "$S/restarts"\n'
            '    [ -e "$S/kill-parent" ] && { kill -9 "$PPID"; exit 1; }\n'
            '    [ -e "$S/no-change" ] && exit 0\n'
            '    n=$(( $(cat "$S/counter") + 1 )); echo "$n" > "$S/counter"\n'
            '    sed -i "s/^InvocationID=.*/InvocationID=$(printf \'%032x\' "$n")/" "$S/show"\n'
            '    exit "$(cat "$S/restart-rc" 2>/dev/null || echo 0)" ;;\n'
            "esac\nexit 0\n"
        )
        (self.bin / "systemctl").chmod(0o755)
        (s / "counter").write_text("1\n")
        (s / "cg").write_text(CG + "\n")
        self.set_show()
        self.set_settings(AFTER="120", INTERVAL="360")
        self.sensor(False)

    # --- fixtures
    def set_show(self, load="loaded", active="active", sub="running", inv=INV0):
        (self.stub / "show").write_text(f"LoadState={load}\nActiveState={active}\nSubState={sub}\nInvocationID={inv}\n")

    def inv(self):
        for ln in (self.stub / "show").read_text().splitlines():
            if ln.startswith("InvocationID="):
                return ln.split("=", 1)[1]

    def set_settings(self, unit=UNIT, extra="", **kw):
        lines = []
        if unit is not None:
            lines.append(f"SENTINEL_RESIDENT_UNIT={unit}")
        for k, v in kw.items():
            if v is not None:
                name = (
                    k
                    if k.startswith("SENTINEL_")
                    else {
                        "AFTER": "SENTINEL_RESIDENT_REVIVE_AFTER",
                        "INTERVAL": "SENTINEL_RESIDENT_REVIVE_INTERVAL",
                        "MAX": "SENTINEL_RESIDENT_SENSOR_MAX_AGE",
                    }[k]
                )
                lines.append(f"{name}={v}")
        (self.state / "sentinel.env").write_text("\n".join(lines) + "\n" + extra)

    def add_proc(self, argv):
        pid = str(1000 + len(self.pids))
        self.pids.append(pid)
        d = self.proc / pid
        d.mkdir()
        (d / "cmdline").write_bytes(argv.encode())
        with open(self.cg_dir / "cgroup.procs", "a") as f:
            f.write(pid + "\n")

    def sensor(self, present):
        shutil.rmtree(self.cg_dir, True)
        shutil.rmtree(self.proc, True)
        self.cg_dir.mkdir(parents=True)
        self.proc.mkdir()
        self.pids = []
        self.add_proc(SENSOR if present else OTHER)

    def run_revive(self, *args, unit=UNIT, rdir=None, env=None, timeout=60):
        e = {
            "PATH": "%s:%s" % (self.bin, os.environ["PATH"]),
            "SENTINEL_CGROUP_ROOT": str(self.cgroot),
            "SENTINEL_PROC_ROOT": str(self.proc),
            "SENTINEL_REVIVE_TRUSTED_UID": str(os.getuid()),  # D-AM-56 (S-F5): the checkout is ours, not root's
        }
        if env:
            e.update(env)
        e = {k: v for k, v in e.items() if v is not None}
        cmd = ["python3", "-I", str(REVIVE), "--state", str(self.state), "--code", str(ROOT), "--unit", unit]
        cmd += ["--dir", str(rdir or self.rdir)]
        cmd += list(args)
        return subprocess.run(cmd, env=e, capture_output=True, text=True, timeout=timeout, cwd=self.tmp)

    def status(self):
        p = self.rdir / "status"
        if not p.exists():
            return None
        epoch, _, rest = p.read_text().strip().partition(" ")
        self.assertTrue(epoch.isdigit(), p.read_text())
        return rest

    def restarts(self):
        p = self.stub / "restarts"
        return p.read_text().split() if p.exists() else []

    def write_epoch_file(self, name, text):
        self.rdir.mkdir(exist_ok=True)
        (self.rdir / name).write_text(text)

    def set_absent_since(self, minutes_ago, inv=None):
        self.write_epoch_file("absent-since", "%s %d\n" % (inv or self.inv(), int(time.time()) - minutes_ago * MIN))

    def shift(self, minutes):
        """Move time forward by moving every own timestamp back."""
        d = minutes * MIN
        p = self.rdir / "absent-since"
        if p.exists():
            inv, ts = p.read_text().split()
            p.write_text("%s %d\n" % (inv, int(ts) - d))
        p = self.rdir / "backoff"
        if p.exists():
            p.write_text("%d\n" % (int(p.read_text()) - d))
        p = self.rdir / "last"
        if p.exists():
            f = p.read_text().split()
            f[2] = str(int(f[2]) - d)
            p.write_text(" ".join(f) + "\n")

    def assert_never(self, code, r=None):
        r = r or self.run_revive()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.restarts(), [], r.stdout)
        self.assertEqual(self.status(), code, r.stdout)
        self.assertEqual(r.stdout.strip(), "resident-revive: " + code)
        return r


class ReviveBackoff(Base):
    def test_rf1_absent_30_no_restart(self):
        self.set_absent_since(30)
        r = self.run_revive()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.restarts(), [])
        self.assertEqual(self.status(), "absent 30")
        self.assertEqual(r.stdout.strip(), "resident-revive: absent 30")

    def test_rf1_absent_130_one_restart(self):
        self.set_absent_since(130)
        t0 = int(time.time())
        r = self.run_revive()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.restarts(), [UNIT])
        self.assertEqual(self.status(), "revived")
        self.assertAlmostEqual(int(self.rdir.joinpath("backoff").read_text()), t0, delta=10)
        last = self.rdir.joinpath("last").read_text()
        self.assertRegex(last.strip(), LAST_RE)
        f = last.split()
        self.assertEqual(f[3], Path("/proc/sys/kernel/random/boot_id").read_text().strip())
        self.assertEqual((f[4], f[5], f[6]), (UNIT, "130", "ok"))
        self.assertFalse((self.rdir / "absent-since").exists())
        self.assertEqual(oct(stat.S_IMODE((self.rdir / "last").stat().st_mode)), "0o644")

    def test_rf1_runs_within_interval_no_restart(self):
        self.set_absent_since(130)
        self.run_revive()
        self.assertEqual(len(self.restarts()), 1)
        seen = []
        for minute in range(10, 360, 10):
            self.shift(10)
            r = self.run_revive()
            self.assertEqual(r.returncode, 0, r.stderr)
            seen.append((minute, self.status()))
        self.assertEqual(len(self.restarts()), 1, seen)
        for minute, st in seen:
            if minute < 130:
                self.assertEqual(st.split()[0], "absent", (minute, st))
            else:
                self.assertEqual(st.split()[0], "waiting-interval", (minute, st))
        self.assertEqual(seen[-1], (350, "waiting-interval 10"))

    def test_rf1_after_interval_one_more(self):
        self.set_absent_since(130)
        self.run_revive()
        for _ in range(35):
            self.shift(10)
            self.run_revive()
        self.shift(11)
        r = self.run_revive()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.restarts(), [UNIT, UNIT])
        self.assertEqual(self.status(), "revived")

    def test_rf1_absence_clock_is_keyed_by_invocation(self):
        self.set_absent_since(500, inv="b" * 32)  # an older invocation: the clock starts again
        r = self.run_revive()
        self.assertEqual(self.restarts(), [])
        self.assertEqual(self.status(), "absent 0", r.stdout)
        inv, ts = (self.rdir / "absent-since").read_text().split()
        self.assertEqual(inv, INV0)
        self.assertAlmostEqual(int(ts), time.time(), delta=10)

    def test_future_absent_since_restarts_the_clock(self):
        self.write_epoch_file("absent-since", "%s %d\n" % (INV0, int(time.time()) + 3600))
        self.run_revive()
        self.assertEqual(self.restarts(), [])
        self.assertEqual(self.status(), "absent 0")

    def test_present_sensor_clears_the_clock(self):
        self.set_absent_since(500)
        self.sensor(True)
        self.assert_never("present")
        self.assertFalse((self.rdir / "absent-since").exists())

    def test_backoff_malformed_or_future_is_a_clock_reset_without_restart(self):
        for bad in ("garbage\n", "%d\n" % (int(time.time()) + 3600), ""):
            with self.subTest(bad=bad):
                shutil.rmtree(self.rdir, True)
                self.set_absent_since(500)
                self.write_epoch_file("backoff", bad)
                r = self.run_revive()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.restarts(), [])
                self.assertEqual(self.status(), "clock-reset")
                self.assertAlmostEqual(int((self.rdir / "backoff").read_text()), time.time(), delta=10)


class ReviveNever(Base):
    def setUp(self):
        super().setUp()
        self.set_absent_since(500)

    def test_rf2_resident_off(self):
        (self.state / "RESIDENT-OFF").write_text("")
        self.assert_never("resident-off")

    def test_rf2_unit_not_active(self):
        for load, active, sub in (
            ("loaded", "inactive", "dead"),
            ("loaded", "activating", "start"),
            ("loaded", "failed", "failed"),
            ("loaded", "active", "exited"),
            ("not-found", "inactive", "dead"),
        ):
            with self.subTest(active=active, sub=sub, load=load):
                self.set_show(load, active, sub)
                self.set_absent_since(500)
                self.assert_never("not-active")
                self.assertFalse((self.rdir / "absent-since").exists())

    def test_rf2_unmeasurable(self):
        (self.stub / "cg").write_text("\n")  # empty ControlGroup
        self.assert_never("unmeasurable")
        self.assertFalse((self.rdir / "absent-since").exists())
        (self.stub / "cg").write_text(CG + "\n")
        self.set_absent_since(500)
        (self.cg_dir / "cgroup.procs").unlink()  # missing cgroup.procs
        self.assert_never("unmeasurable")
        self.sensor(False)
        self.set_absent_since(500)
        for p in self.proc.glob("*/cmdline"):  # no readable command line
            p.unlink()
        self.assert_never("unmeasurable")

    def test_rf2_setting_zero_or_garbage(self):
        for after, code in (
            ("0", "off"),
            (None, "off"),
            ("abc", "invalid-setting"),
            ("-5", "invalid-setting"),
            ("1e3", "invalid-setting"),
            ("12 3", "invalid-setting"),
            ("9999999", "invalid-setting"),
            ("", "invalid-setting"),
        ):
            with self.subTest(after=after):
                self.set_settings(AFTER=after, INTERVAL="360")
                self.set_absent_since(500)
                self.assert_never(code)
        self.set_settings(AFTER="120", INTERVAL="soon")
        self.assert_never("invalid-setting")
        self.set_settings(AFTER="120", INTERVAL="-1")
        self.assert_never("invalid-setting")

    def test_rf2_no_sentinel_env_is_off(self):
        (self.state / "sentinel.env").unlink()
        self.assert_never("off")

    def test_rf2_paused(self):
        (self.state / "pauses").mkdir()
        (self.state / "pauses" / "resident-revive").write_text("maintenance\n")
        self.assert_never("paused")

    def test_rf2_unit_mismatch(self):
        self.set_settings(unit="other.service", AFTER="120", INTERVAL="360")
        self.assert_never("unit-mismatch")

    def test_rf2_no_unit(self):
        self.set_settings(unit="", AFTER="120", INTERVAL="360")
        self.assert_never("no-unit")
        self.set_settings(unit=None, AFTER="120", INTERVAL="360")
        self.assert_never("no-unit")

    def test_rf2_no_invocation_id(self):
        for bad in ("", "abc", "g" * 32, "a" * 31, "a" * 33):
            with self.subTest(bad=bad):
                self.set_show(inv=bad)
                self.assert_never("no-invocation-id")


class ReviveForged(Base):
    def test_rf3_forged_atlas_files_ignored(self):
        rt = self.state / "runtime"
        marker = rt / "resident-sensor-absent-since"
        flag = rt / "resident-unresponsive"
        for kind in ("old", "future", "symlink"):
            with self.subTest(kind=kind):
                shutil.rmtree(self.rdir, True)
                for p in (marker, flag):
                    p.unlink(missing_ok=True)
                if kind == "symlink":
                    marker.symlink_to("/etc/passwd")
                    flag.symlink_to("/etc/passwd")
                else:
                    marker.write_text("")
                    flag.write_text("")
                    t = time.time() + (-1 if kind == "old" else 1) * 365 * 86400
                    os.utime(marker, (t, t))
                self.sensor(False)
                before = snapshot(self.state)
                r = self.run_revive()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.restarts(), [], kind)
                self.assertEqual(self.status(), "absent 0", kind)
                self.assertEqual(snapshot(self.state), before, kind)
                self.sensor(True)
                r = self.run_revive()
                self.assertEqual(self.status(), "present", kind)
                self.assertEqual(self.restarts(), [])

    def test_rf3_low_values_floored(self):
        self.set_settings(AFTER="1", INTERVAL="1", MAX="0")
        self.set_absent_since(10)
        self.run_revive()
        self.assertEqual(self.restarts(), [])  # floor 30 min, not AFTER=1
        self.assertEqual(self.status(), "absent 10")
        self.set_absent_since(31)
        self.run_revive()
        self.assertEqual(self.restarts(), [UNIT])
        self.shift(5)
        self.set_absent_since(5000)  # the new invocation, absent for ever
        self.run_revive()
        self.assertEqual(self.restarts(), [UNIT])  # floor 60 min, not INTERVAL=1
        self.assertEqual(self.status().split()[0], "waiting-interval")
        self.shift(56)
        self.run_revive()
        self.assertEqual(self.restarts(), [UNIT, UNIT])

    def test_rf3_sensor_max_age_raises_the_floor(self):
        self.set_settings(AFTER="35", INTERVAL="360", MAX="90")
        self.set_absent_since(60)
        self.run_revive()
        self.assertEqual(self.restarts(), [])
        self.set_absent_since(91)
        self.run_revive()
        self.assertEqual(self.restarts(), [UNIT])

    def test_rf3_env_file_cannot_inject_environment(self):
        evil = "LD_PRELOAD=/tmp/evil.so\nPATH=/evil/bin\nSENTINEL_CGROUP_ROOT=/evil\nSENTINEL_PROC_ROOT=/evil\n"
        self.set_settings(AFTER="120", INTERVAL="360", extra=evil + "BASH_ENV=/evil\n")
        self.set_absent_since(130)
        r = self.run_revive()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.restarts(), [UNIT])
        env = dict(ln.split("=", 1) for ln in (self.stub / "env").read_text().splitlines() if "=" in ln)
        self.assertNotIn("LD_PRELOAD", env)
        self.assertNotIn("BASH_ENV", env)
        self.assertEqual(env["PATH"], "%s:%s" % (self.bin, os.environ["PATH"]))
        self.assertEqual(env.get("LC_ALL"), "C")
        self.assertEqual(env.get("SENTINEL_CGROUP_ROOT"), str(self.cgroot))
        self.assertEqual(env.get("SENTINEL_PROC_ROOT"), str(self.proc))
        self.assertEqual({k for k in env if k.startswith("SENTINEL_")}, {"SENTINEL_CGROUP_ROOT", "SENTINEL_PROC_ROOT"})

    def test_rf3_environment_wins_over_the_file(self):
        self.set_absent_since(130)
        r = self.run_revive(env={"SENTINEL_RESIDENT_REVIVE_AFTER": "0"})
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.restarts(), [])
        self.assertEqual(self.status(), "off")

    def test_rf3_env_file_symlink_fifo_or_huge_is_off(self):
        good = (
            "SENTINEL_RESIDENT_UNIT=%s\nSENTINEL_RESIDENT_REVIVE_AFTER=120\nSENTINEL_RESIDENT_REVIVE_INTERVAL=360\n"
            % UNIT
        )
        env = self.state / "sentinel.env"
        real = self.tmp / "real.env"
        real.write_text(good)
        env.unlink()
        env.symlink_to(real)
        self.set_absent_since(500)
        self.assert_never("off")
        env.unlink()
        os.mkfifo(env)
        self.assert_never("off")  # must not block either (timeout in run_revive)
        env.unlink()
        env.write_text(good + "#" * (1 << 20))
        self.assert_never("off")
        env.write_text(good)  # control: the same bytes in a small regular file act
        self.run_revive()
        self.assertEqual(self.restarts(), [UNIT])

    def test_rf3_no_write_outside_own_dir(self):
        (self.state / "pauses").mkdir()
        (self.state / "runtime" / "resident-sensor-absent-since").write_text("")
        (self.state / "ALERT").write_text("x\n")
        before = snapshot(self.state)
        code_before = snapshot(ROOT / "sentinel")
        self.set_absent_since(130)
        r = self.run_revive()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(snapshot(self.state), before)
        self.assertEqual(snapshot(ROOT / "sentinel"), code_before)
        names = {p.name for p in self.rdir.iterdir()}
        self.assertLessEqual(names, {"absent-since", "backoff", "last", "status", "lock"})
        for p in self.rdir.iterdir():
            self.assertTrue(p.is_file() and not p.is_symlink())


class ReviveRestart(Base):
    def test_rf4_blocked_account_waits_interval(self):
        self.set_absent_since(130)
        self.run_revive()
        self.assertEqual(len(self.restarts()), 1)
        self.shift(30)
        self.set_absent_since(400)  # the new session never armed its sensor: still absent
        r = self.run_revive()
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(self.restarts()), 1)
        self.assertEqual(self.status(), "waiting-interval 330")

    def test_rf4_crash_after_backoff_no_second_restart(self):
        self.set_absent_since(130)
        (self.stub / "kill-parent").write_text("")
        r = self.run_revive()
        self.assertEqual(r.returncode, -9, r.stdout + r.stderr)
        self.assertEqual(self.restarts(), [UNIT])
        self.assertTrue((self.rdir / "backoff").exists())
        self.assertIn(" pending", (self.rdir / "last").read_text())
        (self.stub / "kill-parent").unlink()
        self.shift(10)
        r = self.run_revive()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.restarts(), [UNIT])  # no second restart within the interval
        self.assertEqual(self.status(), "waiting-interval 350")

    def test_rf4_restart_failure_exit_1_and_status(self):
        self.set_absent_since(130)
        (self.stub / "restart-rc").write_text("1\n")
        r = self.run_revive()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.restarts(), [UNIT])
        self.assertEqual(self.status(), "restart-failed")
        self.assertEqual(r.stdout.strip(), "resident-revive: restart-failed")
        f = (self.rdir / "last").read_text().split()
        self.assertEqual(f[-1], "failed")
        self.assertTrue((self.rdir / "backoff").exists())
        self.shift(10)
        self.set_absent_since(500)
        self.run_revive()
        self.assertEqual(self.restarts(), [UNIT])  # a failed restart also waits the interval

    def test_f7_try_restart_exit_0_without_a_new_invocation_is_a_failure(self):
        """Codex r3 F7: try-restart can exit 0 and do nothing (the unit stopped meanwhile): not a revive."""
        self.set_absent_since(130)
        (self.stub / "no-change").write_text("")
        r = self.run_revive()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.restarts(), [UNIT])
        self.assertEqual(self.status(), "restart-failed")
        self.assertIn("try-restart returned 0 but the unit did not restart", r.stderr)
        self.assertEqual((self.rdir / "last").read_text().split()[-1], "failed")
        self.assertTrue((self.rdir / "backoff").exists())
        self.shift(10)
        self.set_absent_since(500)
        self.run_revive()
        self.assertEqual(self.restarts(), [UNIT])  # the backoff holds either way

    def test_restart_command_is_exactly_systemctl_restart_unit(self):
        self.set_absent_since(130)
        self.run_revive()
        calls = (self.stub / "calls").read_text().splitlines()
        self.assertIn("try-restart %s" % UNIT, calls)  # D-AM-58 (C-F3): never starts an inactive unit
        self.assertIn("show -p LoadState -p ActiveState -p SubState -p InvocationID %s" % UNIT, calls)
        self.assertEqual([c for c in calls if "restart" in c], ["try-restart " + UNIT])


class FixRound1(Base):
    """Fix round 1 (T-AM-21 fix r1): C-F1..C-F4, C-F6, S-F1, S-F5."""

    def test_c_f6_s_f1_unset_or_invalid_sensor_max_age_counts_as_60(self):
        for key, value, hold, go in (
            ("MAX", None, 50, 61),
            ("MAX", "abc", 50, 61),
            ("MAX", "0", None, 46),
            ("MAX", "90", 80, 91),
        ):
            with self.subTest(value=value):
                shutil.rmtree(self.rdir, True)
                self.set_settings(AFTER="45", INTERVAL="360", **{key: value})
                if hold:
                    self.set_absent_since(hold)
                    self.run_revive()
                    self.assertEqual(self.restarts(), [], value)
                    self.assertEqual(self.status(), "absent %d" % hold)
                self.set_absent_since(go)
                self.run_revive()
                self.assertEqual(len(self.restarts()), 1, value)
                (self.stub / "restarts").unlink()

    def test_c_f1_symlinked_pauses_dir_counts_as_paused(self):
        real = self.tmp / "elsewhere"
        real.mkdir()
        (self.state / "pauses").symlink_to(real)
        self.set_absent_since(500)
        self.assert_never("paused")

    def test_c_f1_lookup_errors_count_as_switch_present(self):
        import errno
        from unittest import mock

        sys.path.insert(0, str(ROOT / "sentinel"))
        import revive

        self.assertIsNone(revive.switch_present(str(self.state)))
        (self.state / "RESIDENT-OFF").write_text("")
        self.assertEqual(revive.switch_present(str(self.state)), "resident-off")
        (self.state / "RESIDENT-OFF").unlink()
        real_lstat = os.lstat
        for err in (errno.EIO, errno.EACCES, errno.ELOOP, errno.ENOTDIR):

            def fake(path, *a, _err=err, **k):
                if path == "RESIDENT-OFF":
                    raise OSError(_err, "boom")
                return real_lstat(path, *a, **k)

            with mock.patch.object(os, "lstat", fake):
                self.assertEqual(revive.switch_present(str(self.state)), "resident-off", err)
        (self.state / "pauses").mkdir()
        self.assertIsNone(revive.switch_present(str(self.state)))
        real_lstat = os.lstat

        def fake2(path, *a, **k):
            if path == "resident-revive":
                raise OSError(errno.EIO, "boom")
            return real_lstat(path, *a, **k)

        with mock.patch.object(os, "lstat", fake2):
            self.assertEqual(revive.switch_present(str(self.state)), "paused")

    def test_c_f2_uninspectable_backoff_never_restarts(self):
        import errno
        from unittest import mock

        sys.path.insert(0, str(ROOT / "sentinel"))
        import revive

        self.set_absent_since(500)
        self.write_epoch_file("backoff", "%d\n" % (int(time.time()) - 99999))  # an old, harmless stamp
        od = revive.OwnDir(str(self.rdir))
        self.addCleanup(os.close, od.fd)
        real_lstat = os.lstat

        def fake(path, *a, **k):
            if path == "backoff":
                raise OSError(errno.EIO, "boom")
            return real_lstat(path, *a, **k)

        real_open = os.open

        def fake_open(path, *a, **k):
            if path == "backoff":
                raise OSError(errno.EIO, "boom")
            return real_open(path, *a, **k)

        with mock.patch.object(os, "lstat", fake), mock.patch.object(os, "open", fake_open):
            got = revive.backoff_gate(od, int(time.time()), 360)
        self.assertEqual(got, ("clock-reset", None))
        self.assertAlmostEqual(int((self.rdir / "backoff").read_text()), time.time(), delta=10)

    def test_c_f2_unreadable_backoff_file_never_restarts(self):
        self.set_absent_since(500)
        (self.rdir / "backoff").mkdir()  # exists, is not a regular file: unknown state
        r = self.run_revive()
        self.assertEqual(self.restarts(), [], r.stdout + r.stderr)
        self.assertEqual(self.status().split()[0] in ("clock-reset", "restart-failed"), True)

    def test_c_f3_unit_stopped_between_measurement_and_restart_is_not_restarted(self):
        self.set_absent_since(500)
        (self.stub / "flip-inactive").write_text("")
        r = self.run_revive()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.restarts(), [])
        self.assertEqual(self.status(), "not-active")

    def test_c_f3_new_invocation_between_measurement_and_restart_is_not_restarted(self):
        self.set_absent_since(500)
        (self.stub / "flip-inv").write_text("")
        r = self.run_revive()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.restarts(), [])
        self.assertEqual(self.status(), "not-active")

    def test_c_f3_switch_appearing_before_the_restart_is_honoured(self):
        from unittest import mock

        sys.path.insert(0, str(ROOT / "sentinel"))
        import revive

        class Args:
            state = str(self.state)
            unit = UNIT
            code = str(ROOT)

        self.set_absent_since(500)
        od = revive.OwnDir(str(self.rdir))
        self.addCleanup(os.close, od.fd)
        with mock.patch.dict(os.environ, {"PATH": "%s:%s" % (self.bin, os.environ["PATH"])}):
            self.assertIsNone(revive.recheck(Args, od, INV0))
            (self.state / "RESIDENT-OFF").write_text("")
            self.assertEqual(revive.recheck(Args, od, INV0), "resident-off")

    def test_s_f5_group_writable_code_is_refused(self):
        code = self.tmp / "code"
        shutil.copytree(ROOT / "sentinel", code / "sentinel", ignore=shutil.ignore_patterns("tests", "__pycache__"))
        (code / "atlas").mkdir()
        shutil.copy(ROOT / "atlas" / "envfile.py", code / "atlas" / "envfile.py")
        self.set_absent_since(500)

        def go(**kw):
            cmd = [
                "python3",
                "-I",
                str(code / "sentinel" / "revive.py"),
                "--state",
                str(self.state),
                "--code",
                str(code),
            ]
            cmd += ["--unit", UNIT, "--dir", str(self.rdir)]
            e = {
                "PATH": "%s:%s" % (self.bin, os.environ["PATH"]),
                "SENTINEL_REVIVE_TRUSTED_UID": str(os.getuid()),
                "SENTINEL_CGROUP_ROOT": str(self.cgroot),
                "SENTINEL_PROC_ROOT": str(self.proc),
            }
            e.update(kw)
            return subprocess.run(cmd, env=e, capture_output=True, text=True, timeout=60)

        r = go()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)  # control: owned by the trusted uid, not writable
        self.assertEqual(self.restarts(), [UNIT])
        (self.stub / "restarts").unlink()
        shutil.rmtree(self.rdir, True)
        self.set_absent_since(500)
        for victim, mode in (
            (code / "sentinel" / "revive.py", 0o775),
            (code / "sentinel" / "resident-sensor.sh", 0o757),
            (code / "atlas" / "envfile.py", 0o666),
            (code / "sentinel", 0o775),
            (code / "atlas", 0o777),
            (code, 0o777),
        ):
            with self.subTest(victim=str(victim.relative_to(self.tmp))):
                old = stat.S_IMODE(victim.stat().st_mode)
                victim.chmod(mode)
                try:
                    r = go()
                finally:
                    victim.chmod(old)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertEqual(self.restarts(), [])
                self.assertEqual(self.status(), "unsafe-code")
        r = go(SENTINEL_REVIVE_TRUSTED_UID=str(os.getuid() + 1))  # foreign owner
        self.assertEqual(r.returncode, 2)
        self.assertEqual(self.restarts(), [])

    def test_s_f5_symlinked_code_file_is_refused(self):
        code = self.tmp / "code2"
        shutil.copytree(ROOT / "sentinel", code / "sentinel", ignore=shutil.ignore_patterns("tests", "__pycache__"))
        (code / "atlas").mkdir()
        real = self.tmp / "real-envfile.py"
        shutil.copy(ROOT / "atlas" / "envfile.py", real)
        (code / "atlas" / "envfile.py").symlink_to(real)
        cmd = ["python3", "-I", str(code / "sentinel" / "revive.py"), "--state", str(self.state), "--code", str(code)]
        cmd += ["--unit", UNIT, "--dir", str(self.rdir)]
        e = {
            "PATH": "%s:%s" % (self.bin, os.environ["PATH"]),
            "SENTINEL_REVIVE_TRUSTED_UID": str(os.getuid()),
            "SENTINEL_CGROUP_ROOT": str(self.cgroot),
            "SENTINEL_PROC_ROOT": str(self.proc),
        }
        r = subprocess.run(cmd, env=e, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.status(), "unsafe-code")

    def test_s_f5_default_trusted_uid_is_root(self):
        if os.getuid() == 0:
            self.skipTest("running as root")
        r = self.run_revive(env={"SENTINEL_REVIVE_TRUSTED_UID": None})  # the checkout belongs to us, not to uid 0
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.status(), "unsafe-code")


class ReviveUsage(Base):
    def test_bad_unit_names_exit_2(self):
        for bad in ("bad name.service", "foo.timer", "a/b.service", "-x.service", ".service", "a" * 130 + ".service"):
            with self.subTest(bad=bad):
                r = self.run_revive(unit=bad)
                self.assertEqual(r.returncode, 2, r.stdout)
        self.assertEqual(self.restarts(), [])

    def test_unsafe_dir_exits_2(self):
        d = self.tmp / "wide"
        d.mkdir()
        d.chmod(0o775)
        self.assertEqual(self.run_revive(rdir=d).returncode, 2)
        d.chmod(0o757)
        self.assertEqual(self.run_revive(rdir=d).returncode, 2)
        link = self.tmp / "link"
        real = self.tmp / "realdir"
        real.mkdir()
        link.symlink_to(real)
        self.assertEqual(self.run_revive(rdir=link).returncode, 2)
        self.assertEqual(list(real.iterdir()), [])
        f = self.tmp / "afile"
        f.write_text("")
        self.assertEqual(self.run_revive(rdir=f).returncode, 2)

    def test_dir_is_created_0755_and_default_from_state_directory(self):
        d = self.tmp / "fresh"
        r = subprocess.run(
            ["python3", "-I", str(REVIVE), "--state", str(self.state), "--code", str(ROOT), "--unit", UNIT],
            env={
                "PATH": "%s:%s" % (self.bin, os.environ["PATH"]),
                "STATE_DIRECTORY": str(d),
                "SENTINEL_REVIVE_TRUSTED_UID": str(os.getuid()),
            },
            capture_output=True,
            text=True,
            timeout=60,
            # the unit runs it with UMask=0022; an in-process atlas.py main() earlier in the suite leaves 027 (D-AM-71)
            preexec_fn=lambda: os.umask(0o022),
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(oct(stat.S_IMODE(d.stat().st_mode)), "0o755")
        self.assertTrue((d / "status").exists())

    def test_every_run_prints_one_journal_line(self):
        r = self.run_revive()
        self.assertEqual(len(r.stdout.splitlines()), 1)
        self.assertRegex(r.stdout, r"^resident-revive: [a-z-]+( [0-9]+)?\n$")


class SharedMeasurement(Base):
    def run_sh(self, *args):
        e = {
            "PATH": "%s:%s" % (self.bin, os.environ["PATH"]),
            "SENTINEL_CGROUP_ROOT": str(self.cgroot),
            "SENTINEL_PROC_ROOT": str(self.proc),
        }
        return subprocess.run(["bash", str(SENSOR_SH), *args], env=e, capture_output=True, text=True, timeout=60)

    def test_script_prints_the_state_line(self):
        r = self.run_sh(UNIT)
        self.assertEqual((r.returncode, r.stdout), (0, "absent\n"), r.stderr)
        self.sensor(True)
        r = self.run_sh(UNIT)
        self.assertEqual(r.returncode, 0)
        self.assertRegex(r.stdout, r"^found( [0-9]+)?\n$")
        (self.stub / "cg").write_text("\n")
        r = self.run_sh(UNIT)
        self.assertEqual(r.stdout, "unmeasurable:no control group for the unit\n")

    def test_script_without_a_valid_unit(self):
        for args in ((), ("",), ("bad name",), ("a;b.service",), ("foo.timer",)):
            with self.subTest(args=args):
                r = self.run_sh(*args)
                self.assertEqual((r.returncode, r.stdout), (0, "unmeasurable:no unit\n"), r.stderr)


def snapshot(root):
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for n in dirnames + filenames:
            p = os.path.join(dirpath, n)
            st = os.lstat(p)
            body = None
            if stat.S_ISREG(st.st_mode):
                body = Path(p).read_bytes()
            elif stat.S_ISLNK(st.st_mode):
                body = os.readlink(p)
            out[os.path.relpath(p, root)] = (st.st_mode, st.st_mtime_ns, st.st_size, body)
    return out


if __name__ == "__main__":
    unittest.main()
