"""T-AM-8 (D-AM-20): the notifier takes the escalation run budget (8a); bus alerts selection and delivery (8b)."""

import contextlib
import fcntl
import io
import json
import os
import re
import stat
import time
import unicodedata
import unittest
from unittest import mock

# helpers puts sentinel/ on sys.path: it must be imported before the modules below
from helpers import tmpdir
import bus  # noqa: E402
import bus_alerts  # noqa: E402
import notify  # noqa: E402


class NotifyBudget(unittest.TestCase):
    def setUp(self):
        d = tmpdir(self)
        p = mock.patch.dict(os.environ, {"SENTINEL_ATLAS": str(d), "SENTINEL_NOTIFY_CMD": "", "SENTINEL_EMAIL": ""})
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop("SENTINEL_STATE_DIR", None)

    def test_send_or_queue_passes_its_timeout_to_the_one_attempt(self):
        with mock.patch.object(notify, "send", return_value=True) as send:
            self.assertEqual(notify.send_or_queue("s", "b", "bus-alert", timeout=7), "sent")
            notify.send_or_queue("s", "b", "bus-alert")
        self.assertEqual(send.call_args_list[0].kwargs, {"timeout": 7})
        self.assertEqual(send.call_args_list[1].kwargs, {"timeout": notify.NOTIFY_TIMEOUT})

    def test_drain_takes_a_bounded_integer_of_seconds(self):
        ok = ({"sent": 0, "failed": 0, "dropped": 0}, "")
        for argv, seconds in (
            (["drain"], 60.0),
            (["drain", "1"], 1.0),
            (["drain", "45"], 45.0),
            (["drain", "60"], 60.0),
        ):
            with mock.patch.object(notify, "_drain", return_value=ok) as drain:
                self.assertEqual(notify.main(argv), 0)
            drain.assert_called_once_with(seconds)

    def test_drain_rejects_everything_else_with_usage(self):
        for argv in (
            ["drain", "0"],
            ["drain", "61"],
            ["drain", "-3"],
            ["drain", "1.5"],
            ["drain", "x"],
            ["drain", "1", "2"],
            ["bogus"],
            ["drain", "٣"],
        ):
            with mock.patch.object(notify, "_drain") as drain:
                self.assertEqual(notify.main(argv), 2, argv)
            drain.assert_not_called()


class Base(unittest.TestCase):
    """The CLI in-process: bus in a temp ATLAS dir, a recording notify command, state in a temp dir."""

    def setUp(self):
        self.d = tmpdir(self)
        self.state = self.d / "state"
        self.state.mkdir(mode=0o750)
        self.calls = self.d / "calls"
        stub = self.d / "notify-stub"
        stub.write_text(
            "#!/bin/sh\n"
            '[ -e "%s/fail" ] && exit 1\n'
            "{ printf 'SUBJECT: %%s\\n' \"$1\"; printf '%%s\\n' \"$2\"; echo '--END--'; } >> \"%s\"\n"
            % (self.d, self.calls)
        )
        stub.chmod(0o755)
        p = mock.patch.dict(
            os.environ,
            {
                "SENTINEL_ATLAS": str(self.d),
                "SENTINEL_STATE_DIR": str(self.state),
                "SENTINEL_NOTIFY_CMD": str(stub),
                "SENTINEL_EMAIL": "",
            },
        )
        p.start()
        self.addCleanup(p.stop)
        self.bus = self.d / "events.jsonl"

    def add(self, sensor="auth.sudo.command", severity="alert", what="sudo by ops", fp=None, age=60, path=None, **x):
        epoch = int(time.time()) - age
        ev = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch)),
            "sensor": sensor,
            "severity": severity,
            "confidence": "measured",
            "what": what,
            "fingerprint": fp or sensor + ":one",
        }
        ev.update(x)
        with open(path or self.bus, "a") as f:
            f.write(json.dumps(ev) + "\n")
        return epoch

    def send(self, resident="absent", max_age=45, since=None, state=None, extra=()):
        argv = ["send", "--state-dir", str(state or self.state), "--resident", resident, "--max-age", str(max_age)]
        if since is not None:
            argv += ["--sensor-since", str(since)]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = bus_alerts.main(list(argv) + list(extra))
        return rc, buf.getvalue().strip()

    def notices(self):
        if not self.calls.exists():
            return []
        return [n for n in self.calls.read_text().split("--END--\n") if n.strip()]

    def state_file(self):
        return self.state / "bus-alerts.json"


class Selection(Base):
    def test_absent_resident_notifies_once(self):  # acceptance 1
        self.add()
        rc, out = self.send()
        self.assertEqual((rc, out), (0, "bus alerts: sent 1"))
        self.assertEqual(len(self.notices()), 1)
        self.assertIn("auth.sudo.command", self.notices()[0])
        self.assertIn("auth.sudo.command:one", self.notices()[0])
        self.assertEqual(self.send(), (0, ""))
        self.assertEqual(len(self.notices()), 1)

    def test_present_resident_handled_rules(self):  # acceptance 2
        def fresh(name):
            s = self.d / name
            s.mkdir(mode=0o750)
            return s

        t0 = self.add(age=3000)
        self.assertEqual(self.send("present", since=t0 + 60, state=fresh("a"))[1], "")
        self.assertEqual(len(self.notices()), 0)
        self.assertEqual(self.send("present", since=t0 - 60, state=fresh("b"))[1], "bus alerts: sent 1")
        self.assertEqual(len(self.notices()), 1)
        self.assertEqual(self.send("present", max_age=0, state=fresh("c"))[1], "")
        self.assertEqual(self.send("present", state=fresh("d"))[1], "bus alerts: sent 1")  # age rule alone
        self.assertEqual(len(self.notices()), 2)
        self.add(sensor="atlas.ack", severity="info", what="ack", fp="atlas.ack:x", age=3000 - 60)
        self.assertEqual(self.send("present", state=fresh("e"))[1], "")
        self.assertEqual(len(self.notices()), 2)

    def test_present_resident_young_event_is_not_due(self):  # acceptance 2
        self.add(age=600)
        self.assertEqual(self.send("present")[1], "")
        self.assertEqual(self.notices(), [])

    def test_patrol_warning_and_router_told_are_skipped(self):  # acceptance 3
        self.add(sensor="atlas.patrol", severity="alert", fp="atlas.patrol:x")
        self.add(sensor="auth.sudo.command", severity="warning", fp="w:1")
        self.add(sensor="x.crit", severity="critical", fp="x.crit:told", what="told")
        (self.state / "router-sent.json").write_text(json.dumps({"x.crit:told": time.time() - 100}))
        self.assertEqual(self.send(), (0, ""))
        self.assertEqual(self.notices(), [])
        (self.state / "router-sent.json").write_text(json.dumps({"x.crit:told": time.time() - 7 * 3600}))
        self.assertEqual(self.send()[1], "bus alerts: sent 1")  # the router's mail is older than 6 h
        (self.state / "router-sent.json").write_text("not json")  # unusable router state: treated as empty
        self.add(sensor="x.crit", severity="critical", fp="x.crit:other", what="other")
        self.assertEqual(self.send(state=self._fresh())[1], "bus alerts: sent 2")

    def _fresh(self):
        s = self.d / "s2"
        s.mkdir(mode=0o750)
        return s

    def test_cap_interval_and_unrecorded_rest(self):  # acceptance 4
        for i in range(25):
            self.add(fp="auth.sudo.command:f%02d" % i, what="cmd %02d" % i, age=100 + i)
        rc, out = self.send()
        self.assertEqual((rc, out), (0, "bus alerts: sent 20, 5 more waiting"))
        body = self.notices()[0]
        self.assertEqual(len(re.findall(r"^\d\d:\d\d ", body, re.M)), 20)
        self.assertRegex(body, r"\b5 more")
        self.assertEqual(self.send(), (0, ""))  # inside the 30-minute gap
        st = json.loads(self.state_file().read_text())
        self.assertEqual(len(st["sent"]), 20)
        st["last_mail"] -= 31 * 60
        self.state_file().write_text(json.dumps(st))
        self.assertEqual(self.send()[1], "bus alerts: sent 5")
        self.assertEqual(len(re.findall(r"^\d\d:\d\d ", self.notices()[1], re.M)), 5)

    def test_untrusted_text_is_cleaned_and_bounded(self):  # acceptance 5
        nasty = "\x1b[31mred\u202e evil\nline {bus} " + "x" * 1000
        self.add(what=nasty, message=nasty, fp="auth.sudo.command:z")
        self.assertEqual(self.send()[1], "bus alerts: sent 1")
        n = self.notices()[0]
        subject, body = n.split("\n", 1)
        self.assertNotIn("evil", subject)
        self.assertNotIn("{bus}", subject)
        line = next(x for x in body.splitlines() if "auth.sudo.command:" in x and re.match(r"\d\d:\d\d ", x))
        self.assertFalse([c for c in line if unicodedata.category(c) in ("Cc", "Cf")])
        text = re.match(r"\d\d:\d\d ALERT auth\.sudo\.command: (.*) \[auth\.sudo\.command:z\]$", line).group(1)
        self.assertLessEqual(len(text), 200)
        self.assertIn("{bus}", text)
        self.assertIn("evil line", text)

    def test_invalid_sensor_name_is_shown_as_invalid(self):  # P8
        self.add(sensor="Bad Sensor!", fp="bad:1")
        self.assertEqual(self.send()[1], "bus alerts: sent 1")
        self.assertIn("invalid-sensor", self.notices()[0])
        self.assertNotIn("Bad Sensor", self.notices()[0])


class State(Base):
    def test_hostile_or_corrupt_state(self):  # acceptance 6
        now = time.time()
        good = bus.fp_digest("x")
        cases = {
            "non-dict": "[1, 2]",
            "path-key": json.dumps({"v": 1, "last_mail": 0, "sent": {"../x": now, good: now}}),
            "6000-keys": json.dumps(
                {"v": 1, "last_mail": 0, "sent": {bus.fp_digest(str(i)): now for i in range(6000)}}
            ),
            "nan": '{"v": 1, "last_mail": NaN, "sent": {"%s": NaN}}' % good,
            "garbage": "\x00\x01 not json",
        }
        for name, text in cases.items():
            p = self.d / ("state-%s.json" % name)
            p.write_text(text)
            state, problem = bus_alerts.load_state(p, now)
            self.assertTrue(problem, name)
            self.assertLessEqual(len(state["sent"]), bus_alerts.STATE_MAX_KEYS, name)
            self.assertTrue(all(re.fullmatch(r"[a-p]{12}", k) for k in state["sent"]), name)
            self.assertTrue(all(isinstance(v, float) and v == v for v in state["sent"].values()), name)
        self.assertEqual(bus_alerts.load_state(self.d / "missing.json", now)[1], "")
        old = self.d / "old.json"
        old.write_text(json.dumps({"v": 1, "last_mail": 0, "sent": {good: now - 7 * 3600}}))
        self.assertEqual(bus_alerts.load_state(old, now), ({"v": 1, "last_mail": 0.0, "sent": {}}, ""))
        self.add()  # the notice is still sent with a hostile state
        self.state_file().write_text("[1, 2]")
        rc, out = self.send()
        self.assertEqual(rc, 0)
        self.assertIn("sent 1", out)
        self.assertIn("state unreadable", out)
        self.assertEqual(len(self.notices()), 1)
        self.assertTrue(all(re.fullmatch(r"[a-p]{12}", k) for k in json.loads(self.state_file().read_text())["sent"]))

    def test_huge_and_mistyped_values_never_crash_the_loader(self):  # fix r1 F1
        now = time.time()
        good = bus.fp_digest("x")
        big = "1" + "0" * 400  # a valid JSON integer too large for a float
        raw = {
            "last-mail-huge": '{"sent": {}, "last_mail": %s}' % big,
            "sent-huge": '{"sent": {"%s": %s}, "last_mail": 0}' % (good, big),
            "sent-string": '{"sent": {"%s": "12"}, "last_mail": 0}' % good,
            "sent-list": '{"sent": {"%s": [1]}, "last_mail": 0}' % good,
        }
        for name, text in raw.items():
            p = self.d / ("s-%s.json" % name)
            p.write_text(text)
            state, problem = bus_alerts.load_state(p, now)
            self.assertTrue(problem, name)
            self.assertEqual(state["sent"], {}, name)
            self.assertEqual(state["last_mail"], 0.0, name)
            self.state_file().write_text(text)
            self.calls.unlink(missing_ok=True)
            self.add(fp="auth.sudo.command:%s" % name)
            rc, out = self.send()
            self.assertEqual(rc, 0, name)
            self.assertIn("state unreadable", out)
            self.assertEqual(len(self.notices()), 1, name)
        (self.state / "router-sent.json").write_text('{"a": %s, "b": "x", "c": 5}' % big)
        self.assertEqual(bus_alerts._router_sent(self.state), {"c": 5.0})

    def test_future_router_entries_never_silence_a_critical(self):  # fix r2 F1
        now = time.time()
        crit = {
            "sensor": "x.crit",
            "severity": "critical",
            "fingerprint": "x.crit:fp",
            "what": "w",
            "ts": "2026-01-01T00:00:00Z",
        }
        for name, value in (("huge", 1e300), ("future", now + 10**7), ("string", "9"), ("list", [1])):
            (self.state / "router-sent.json").write_text(json.dumps({"x.crit:fp": value}))
            told = bus_alerts._router_sent(self.state)
            due = bus_alerts.select_due([crit], now, "absent", 0, None, told, {})
            self.assertEqual(len(due), 1, name)
        (self.state / "router-sent.json").write_text(json.dumps({"x.crit:fp": now - 60}))
        told = bus_alerts._router_sent(self.state)
        self.assertEqual(bus_alerts.select_due([crit], now, "absent", 0, None, told, {}), [])

    def test_state_file_mode_and_no_temp_left(self):
        self.add()
        self.send()
        self.assertEqual(stat.S_IMODE(self.state_file().stat().st_mode) & 0o027, 0)
        self.assertEqual([p.name for p in self.state.glob("*.tmp")], [])

    def test_lost_delivery_is_retried(self):  # acceptance 7
        self.add()
        (self.d / "fail").write_text("")
        (self.state / "outbox").write_text("a file, not a directory")
        rc, out = self.send()
        self.assertEqual((rc, out), (1, "bus alerts: lost 1 (retried next run)"))
        self.assertFalse(self.state_file().exists() and json.loads(self.state_file().read_text())["sent"])
        (self.d / "fail").unlink()
        (self.state / "outbox").unlink()
        self.assertEqual(self.send(), (0, "bus alerts: sent 1"))
        self.assertEqual(len(self.notices()), 1)

    def test_busy_lock(self):  # acceptance 7
        self.add()
        fd = os.open(str(self.state / "bus-alerts.lock"), os.O_CREAT | os.O_RDWR, 0o640)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with mock.patch.object(bus_alerts, "LOCK_WAIT_S", 0.3):
            self.assertEqual(self.send(), (0, "bus alerts: busy (another run)"))
        self.assertEqual(self.notices(), [])

    def test_usage_errors_exit_2(self):
        for argv in (
            ["send"],
            ["send", "--state-dir", str(self.state), "--resident", "maybe", "--max-age", "1"],
            ["send", "--state-dir", str(self.state), "--resident", "absent", "--max-age", "-1"],
            ["send", "--state-dir", str(self.state), "--resident", "absent", "--max-age", "x"],
            ["nothing"],
        ):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                bus_alerts.main(argv)
            self.assertEqual(cm.exception.code, 2, argv)

    def test_unsafe_state_dir_exits_1(self):
        self.state.chmod(0o777)
        self.add()
        rc, out = self.send()
        self.assertEqual(rc, 1)
        self.assertTrue(out.startswith("bus alerts: "))
        self.assertEqual(self.notices(), [])


class SendThenSave(Base):
    """D-AM-41 (B-AM-13): the order is send, then save (at-least-once). These tests pin the current behaviour."""

    def test_the_state_is_saved_only_after_the_send(self):
        self.add()
        seen = []
        real = notify.send_or_queue

        def spy(*a, **k):
            seen.append(self.state_file().read_text() if self.state_file().exists() else None)
            return real(*a, **k)

        with mock.patch.object(notify, "send_or_queue", spy):
            self.assertEqual(self.send(), (0, "bus alerts: sent 1"))
        self.assertEqual(len(seen), 1)
        if seen[0] is not None:  # a file may exist, but it holds neither this notice's fingerprint nor a last_mail
            st = json.loads(seen[0])
            self.assertEqual((st.get("sent"), st.get("last_mail")), ({}, 0))
        saved = json.loads(self.state_file().read_text())
        self.assertEqual(len(saved["sent"]), 1)
        self.assertGreater(saved["last_mail"], 0)

    def test_a_kill_between_the_send_and_the_save_sends_the_notice_again(self):
        self.add()
        with mock.patch.object(bus_alerts, "save_state", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.send()
        self.assertEqual(len(self.notices()), 1)
        self.assertFalse(self.state_file().exists() and json.loads(self.state_file().read_text())["sent"])
        self.assertEqual(self.send(), (0, "bus alerts: sent 1"))  # the next run mails it again, never silence
        self.assertEqual(len(self.notices()), 2)
        self.assertEqual(self.send(), (0, ""))  # and then it is recorded: nothing due, nothing sent
        self.assertEqual(len(self.notices()), 2)


class Scan(Base):
    def test_rotated_generation_and_prefilter(self):  # acceptance 8
        self.add(path=str(self.bus) + ".2", fp="auth.sudo.command:rot")
        self.assertEqual(self.send()[1], "bus alerts: sent 1")
        self.assertIn("auth.sudo.command:rot", self.notices()[0])
        for i in range(1000):
            self.add(sensor="stream.noise", severity="info", fp="stream.noise:i%d" % i)
        for i in range(3):
            self.add(fp="auth.sudo.command:a%d" % i)
        self.add(sensor="atlas.ack", severity="info", what="ack", fp="atlas.ack:x")
        real = json.loads
        with mock.patch("json.loads", side_effect=real) as loads:
            events = bus.scan_recent(time.time(), 6 * 3600, bus_alerts.PREFILTER)
        self.assertEqual(loads.call_count, 5)  # 3 alerts + the ack + the rotated one: never an info line
        self.assertEqual(len(events), 5)

    def test_scan_window_order_dedup_and_missing_generations(self):
        now = time.time()
        self.add(fp="auth.sudo.command:old", age=7 * 3600)
        self.add(fp="auth.sudo.command:b", age=100)
        self.add(fp="auth.sudo.command:a", age=200)
        self.add(fp="auth.sudo.command:a", age=200)  # a duplicate line
        self.add(fp="auth.sudo.command:future", age=-100)
        self.add(fp="auth.sudo.command:far", age=-3600)
        with open(self.bus, "a") as f:
            f.write("not json\n[1]\n{}\n")
        got = bus.scan_recent(now, 6 * 3600)
        self.assertEqual(
            [e["fingerprint"] for e in got], ["auth.sudo.command:a", "auth.sudo.command:b", "auth.sudo.command:future"]
        )
        self.assertEqual(bus.scan_recent(now, 60, paths=[self.d / "missing"]), [])
        with self.assertRaises(OSError):
            bus.scan_recent(now, 60, paths=[self.d])  # a directory: not a missing file, it propagates


if __name__ == "__main__":
    unittest.main()
