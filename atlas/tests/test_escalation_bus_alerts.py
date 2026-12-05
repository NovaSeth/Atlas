"""T-AM-8 (D-AM-20, A47): escalation order and budget (SE-10), heartbeat line order (SE-9), bus alerts (SE-8).
Everything runs in a temp dir with PATH stubs and fake /proc roots; never the live host."""

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ESC = ROOT / "sentinel" / "escalation.sh"
UNIT_FILE = ROOT / "sentinel" / "units" / "sentinel-escalation.service"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="esc-bus-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.atlas, self.state, self.bin = self.tmp / "atlas", self.tmp / "state", self.tmp / "bin"
        for d in (self.atlas, self.bin, self.atlas / "pauses"):
            d.mkdir()
        self.state.mkdir(mode=0o750)
        self.mails = self.tmp / "mails.txt"
        (self.bin / "mail").write_text('#!/bin/bash\necho "MAIL $*" >> %s; cat >/dev/null\n' % self.mails)
        (self.bin / "screen").write_text("#!/bin/bash\nexit 0\n")
        (self.bin / "systemctl").write_text("#!/bin/bash\nexit 0\n")
        for p in self.bin.iterdir():
            p.chmod(0o755)
        (self.atlas / "heartbeat.log").write_text("x ok\n")
        self.hb = self.tmp / "stream.heartbeat"
        self.extra_env = {}

    def run_esc(self, **extra):
        self.hb.touch()
        env = dict(
            os.environ,
            SENTINEL_ATLAS=str(self.atlas),
            SENTINEL_STATE=str(self.state),
            SENTINEL_STATE_DIR=str(self.state),
            SENTINEL_STREAM_HEARTBEAT=str(self.hb),
            SENTINEL_EMAIL="nobody@example.com",
            SENTINEL_NOTIFY_CMD="",
            SENTINEL_LANG="en",
            SENTINEL_RESIDENT_UNIT="",
            SENTINEL_RESIDENT_SCREEN="",
            SENTINEL_DIGEST_HOUR="25",
            PATH="%s:%s" % (self.bin, os.environ["PATH"]),
        )
        env.update(self.extra_env)
        env.update(extra)
        return subprocess.run(["bash", str(ESC)], env=env, capture_output=True, text=True, timeout=90)

    def log(self):
        f = self.state / "escalation.log"
        return f.read_text() if f.exists() else ""

    def mail_lines(self):
        return self.mails.read_text().splitlines() if self.mails.exists() else []

    def add_event(self, sensor="auth.sudo.command", severity="alert", what="sudo by ops", fp=None, age_s=60, **extra):
        ev = {
            "ts": datetime.fromtimestamp(time.time() - age_s, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sensor": sensor,
            "severity": severity,
            "confidence": "measured",
            "what": what,
            "fingerprint": fp or "%s:one" % sensor,
        }
        ev.update(extra)
        with open(self.atlas / "events.jsonl", "a") as f:
            f.write(json.dumps(ev) + "\n")


class OrderAndBudget(Base):
    def test_alarms_are_sent_before_drain_and_digest(self):  # acceptance 11
        (self.atlas / "heartbeat.log").unlink()  # patrol-missing: a problem kind
        box = self.state / "outbox"
        box.mkdir(mode=0o750)
        entry = {"v": 1, "kind": "router", "subject": "OUTBOXNOTICE", "body": "b", "created": time.time()}
        (box / "1-router.json").write_text(json.dumps(entry))
        r = self.run_esc(SENTINEL_DIGEST_HOUR="0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        lines = self.mail_lines()
        self.assertTrue(any("SERVER needs attention" in x for x in lines), lines)
        shout = next(i for i, x in enumerate(lines) if "SERVER needs attention" in x)
        outbox = next(i for i, x in enumerate(lines) if "OUTBOXNOTICE" in x)
        self.assertLess(shout, outbox, lines)

    def test_alarm_precedes_digest(self):  # acceptance 11 (digest half)
        (self.atlas / "heartbeat.log").unlink()
        self.add_event(sensor="atlas.ack", severity="info", what="ack")
        self.run_esc(SENTINEL_DIGEST_HOUR="0")
        lines = self.mail_lines()
        shout = next(i for i, x in enumerate(lines) if "SERVER needs attention" in x)
        digest = next(i for i, x in enumerate(lines) if "daily digest" in x)
        self.assertLess(shout, digest, lines)

    def test_budget_spent_skips_retry_safe_steps(self):  # acceptance 12
        (self.atlas / "heartbeat.log").unlink()
        self.add_event(sensor="atlas.ack", severity="info", what="ack")
        counter = self.tmp / "date-calls"
        (self.bin / "date").write_text(
            "#!/bin/bash\n"
            'if [ "$*" = "+%%s" ]; then\n'
            "  n=$(cat %s 2>/dev/null || echo 0); echo $((n + 1)) > %s\n"
            '  if [ "$n" -ge 1 ]; then echo $(( $(/bin/date +%%s) + 1000 * n )); exit 0; fi\n'
            "fi\n"
            'exec /bin/date "$@"\n' % (counter, counter)
        )
        (self.bin / "date").chmod(0o755)
        r = self.run_esc(SENTINEL_DIGEST_HOUR="0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertTrue(any("SERVER needs attention" in x for x in self.mail_lines()), self.mail_lines())
        log = self.log()
        self.assertIn("skipped: outbox drain", log)
        self.assertIn("skipped: digest", log)
        self.assertIn("skipped: bus alerts", log)
        self.assertIn("run budget spent", log)
        self.assertTrue(self.log().splitlines()[-1].endswith("PROBLEM: patrol-missing"), log)

    def test_unit_timeout_covers_the_worst_case(self):  # acceptance 13
        text = ESC.read_text()
        const = {k: int(v) for k, v in re.findall(r"^([A-Z_]+_(?:TIMEOUT|BUDGET|MIN))=(\d+)", text, re.M)}
        for k in ("MAIL_TIMEOUT", "NOTIFY_TIMEOUT", "PROBE_TIMEOUT", "RUN_BUDGET", "STEP_MIN"):
            self.assertIn(k, const)
        unit = int(re.search(r"^TimeoutStartSec=(\d+)", UNIT_FILE.read_text(), re.M).group(1))
        worst = max(
            4 * const["PROBE_TIMEOUT"] + 4 * (const["MAIL_TIMEOUT"] + const["NOTIFY_TIMEOUT"]), const["RUN_BUDGET"]
        )
        self.assertLessEqual(worst + 60, unit)
        self.assertLess(unit, 600)
        self.assertIn("# D-AM-20", UNIT_FILE.read_text())
        self.assertIsNone(re.search(r"timeout [0-9]", text), "a literal timeout survives in escalation.sh")


class BusStep(Base):
    CG = "/system.slice/atlas-resident.service"
    UNIT = "atlas-resident.service"

    def systemctl(self, active):
        (self.bin / "systemctl").write_text(
            "#!/bin/bash\n"
            'case "$1" in\n'
            "  is-active) exit %d ;;\n"
            '  show) printf "%%s\\n" "%s"; exit 0 ;;\n'
            "esac\nexit 0\n" % (0 if active else 3, self.CG)
        )
        (self.bin / "systemctl").chmod(0o755)

    def bus_mails(self):
        return [x for x in self.mail_lines() if "alert-level event" in x]

    def test_dead_resident_mails_bus_alert(self):  # acceptance 9
        self.systemctl(False)
        self.add_event(what="sudo by ops: /usr/bin/id")
        r = self.run_esc(SENTINEL_RESIDENT_UNIT=self.UNIT)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(len(self.bus_mails()), 1, self.mail_lines())
        log = self.log()
        self.assertIn("bus alerts: sent 1", log)
        self.assertLess(log.index("bus alerts: sent 1"), log.index("PROBLEM:"))
        self.run_esc(SENTINEL_RESIDENT_UNIT=self.UNIT)
        self.assertEqual(len(self.bus_mails()), 1)  # the second run sends nothing

    def fake_proc(self, started_epoch):
        import math

        cgroot, proc = self.tmp / "cgroup", self.tmp / "proc"
        cg = cgroot / self.CG.lstrip("/")
        cg.mkdir(parents=True)
        (cg / "cgroup.procs").write_text("1000\n")
        (proc / "1000").mkdir(parents=True)
        (proc / "1000" / "cmdline").write_bytes(b"bash\0/opt/atlas/sentinel/session-sensor.sh\0--once\0")
        btime = int(time.time()) - 7200
        clk = os.sysconf("SC_CLK_TCK")
        ticks = math.floor((started_epoch - btime) * clk)
        # field 2 holds a ") " on purpose: the start time is read after the LAST one
        (proc / "1000" / "stat").write_text("1000 (se) ns) S " + " ".join(["0"] * 18) + " %d 0 0\n" % ticks)
        (proc / "stat").write_text("cpu 1 2 3\nbtime %d\nprocesses 5\n" % btime)
        return {
            "SENTINEL_CGROUP_ROOT": str(cgroot),
            "SENTINEL_PROC_ROOT": str(proc),
            "SENTINEL_RESIDENT_UNIT": self.UNIT,
        }

    def test_sensor_rearm_after_event_counts_as_handled(self):  # acceptance 10
        self.systemctl(True)
        t0 = int(time.time()) - 3000
        self.add_event(age_s=3000)
        env = self.fake_proc(t0 + 60)
        r = self.run_esc(**env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.bus_mails(), [], self.mail_lines())
        (self.state / "bus-alerts.json").unlink(missing_ok=True)
        shutil.rmtree(self.tmp / "proc")
        shutil.rmtree(self.tmp / "cgroup")
        env = self.fake_proc(t0 - 60)
        r = self.run_esc(**env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(self.bus_mails()), 1, self.mail_lines())
        self.assertIn("bus alerts: sent 1", self.log())

    def test_sensor_start_unreadable_falls_back_to_age(self):  # U1
        self.systemctl(True)
        self.add_event(age_s=3000)
        env = self.fake_proc(int(time.time()))
        (self.tmp / "proc" / "1000" / "stat").unlink()
        r = self.run_esc(**env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("resident sensor: start time not readable", self.log())
        self.assertEqual(len(self.bus_mails()), 1)

    def test_no_recipient_skips_bus_alerts(self):  # acceptance 14
        self.add_event()
        r = self.run_esc(SENTINEL_EMAIL="", SENTINEL_NOTIFY_CMD="")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("bus alerts", self.log())
        self.assertFalse((self.state / "bus-alerts.json").exists())
        self.assertEqual(self.mail_lines(), [])

    def test_bad_max_age_value_is_reported_and_defaults(self):
        self.add_event(age_s=3000)
        self.systemctl(True)
        r = self.run_esc(
            SENTINEL_BUS_ALERT_MAX_AGE="abc", SENTINEL_RESIDENT_UNIT=self.UNIT, SENTINEL_RESIDENT_SENSOR_MAX_AGE="0"
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SENTINEL_BUS_ALERT_MAX_AGE is not a number of minutes, using 45", self.log())
        self.assertEqual(len(self.bus_mails()), 1)  # present resident, age rule 45 min, 50 min old
        (self.state / "bus-alerts.json").unlink()
        self.mails.unlink()
        self.run_esc(
            SENTINEL_BUS_ALERT_MAX_AGE="0", SENTINEL_RESIDENT_UNIT=self.UNIT, SENTINEL_RESIDENT_SENSOR_MAX_AGE="0"
        )
        self.assertEqual(self.bus_mails(), [])  # 0 = the age rule is off
