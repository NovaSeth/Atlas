import json
import os
import subprocess
import sys
import threading
import time
import unittest

# helpers puts sentinel/ on sys.path: it must be imported before the modules below
from helpers import SENTINEL, make_event, read_bus, tmpdir, wait_for
import bus  # noqa: E402

BUS_PY = SENTINEL / "bus.py"


class BusBase(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)
        self.env = dict(
            os.environ, SENTINEL_BUS=str(self.d / "events.jsonl"), SENTINEL_BUS_LOCK=str(self.d / "events.lock")
        )
        for k, v in self.env.items():
            if k.startswith("SENTINEL_"):
                os.environ[k] = v
                self.addCleanup(os.environ.pop, k, None)

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, str(BUS_PY), *args], env=self.env, capture_output=True, text=True, timeout=20
        )


class EmitTests(BusBase):
    def test_emit_valid_fills_ts_and_appends(self):
        r = self.cli("emit", "--json", json.dumps(make_event()))
        self.assertEqual(r.returncode, 0, r.stderr)
        evs = read_bus(self.d / "events.jsonl")
        self.assertEqual(len(evs), 1)
        self.assertRegex(evs[0]["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_invalid_events_exit_2_and_write_nothing(self):
        bad = [
            "not json",
            json.dumps(make_event(severity="loud")),
            json.dumps(make_event(confidence="sure")),
            json.dumps({k: v for k, v in make_event().items() if k != "what"}),
            json.dumps(make_event(fingerprint="ssh:2026-10-22T10:00:00")),
            json.dumps(make_event(fingerprint="x:12:34")),
            json.dumps(make_event(fingerprint="x:1761120000")),
            json.dumps(make_event(fingerprint="")),
        ]
        for b in bad:
            r = self.cli("emit", "--json", b)
            self.assertEqual(r.returncode, 2, (b, r.stderr))
        self.assertEqual(read_bus(self.d / "events.jsonl"), [])

    def test_digits_inside_a_hex_word_are_not_a_timestamp(self):
        # seen in production: the patrol's section fingerprint carries a 16-hex sha prefix and
        # "224e3684913817bd" holds 10 consecutive digits; the epoch pattern rejected it and the ALERT section never
        # reached the bus ("bus emit failed" in drift.log). A digit run embedded in a longer hex word is not a timestamp.
        ok = [
            "atlas.patrol:ATLAS DRIFT:224e3684913817bd",
            "web.sensitive-hit:1234567890ab:/x",
            "x:ab1234567890",
        ]
        for fp in ok:
            r = self.cli("emit", "--json", json.dumps(make_event(fingerprint=fp)))
            self.assertEqual(r.returncode, 0, (fp, r.stderr))
        self.assertEqual([e["fingerprint"] for e in read_bus(self.d / "events.jsonl")], ok)
        # A bare epoch (not part of a hex word) is still rejected.
        r = self.cli("emit", "--json", json.dumps(make_event(fingerprint="x:1761120000:y")))
        self.assertEqual(r.returncode, 2)

    def test_concurrent_emits_do_not_interleave(self):
        procs = [
            subprocess.Popen(
                [sys.executable, str(BUS_PY), "emit", "--json", json.dumps(make_event(fingerprint="c:%d" % i))],
                env=self.env,
            )
            for i in range(12)
        ]
        for p in procs:
            self.assertEqual(p.wait(timeout=20), 0)
        self.assertEqual(len(read_bus(self.d / "events.jsonl")), 12)

    def test_rotation_keeps_three(self):
        os.environ["SENTINEL_BUS_MAX_BYTES"] = "400"
        self.addCleanup(os.environ.pop, "SENTINEL_BUS_MAX_BYTES", None)
        for i in range(40):
            bus.emit(make_event(fingerprint="r:%d" % i))
        names = sorted(p.name for p in self.d.glob("events.jsonl*"))
        self.assertEqual(names, ["events.jsonl", "events.jsonl.1", "events.jsonl.2", "events.jsonl.3"])
        self.assertFalse((self.d / "events.jsonl.4").exists())


class FollowTests(BusBase):
    def _collect(self, **kw):
        got, stop = [], threading.Event()

        def run():
            for ev in bus.follow_events(stop=stop.is_set, poll=0.05, **kw):
                got.append(ev)

        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(stop.set)
        return got

    def test_follow_across_rotation_loses_and_duplicates_nothing(self):
        # 2000 bytes: ~30 events rotate about 3 times, within the KEEP=3 generations a lagging follower can still drain.
        # With 500 bytes there were ~12 rotations; on a loaded CI runner the follower (0.5 s poll) fell more than KEEP
        # generations behind and the oldest files were already gone (seen 2026-10-25: 26 of 30). That is a test-setup
        # artefact (production rotates at 5 MB), not a follower defect.
        os.environ["SENTINEL_BUS_MAX_BYTES"] = "2000"
        self.addCleanup(os.environ.pop, "SENTINEL_BUS_MAX_BYTES", None)
        got = self._collect(from_end=True)
        time.sleep(0.3)
        for i in range(30):
            bus.emit(make_event(fingerprint="f:%d" % i))
            if i % 7 == 0:
                time.sleep(0.1)
        self.assertTrue(wait_for(lambda: len(got) >= 30, 30), len(got))
        self.assertEqual([e["fingerprint"] for e in got], ["f:%d" % i for i in range(30)])
        self.assertTrue((self.d / "events.jsonl.1").exists(), "rotation did not happen")

    def test_from_end_skips_history(self):
        bus.emit(make_event(fingerprint="old:1"))
        got = self._collect(from_end=True)
        time.sleep(0.3)
        bus.emit(make_event(fingerprint="new:1"))
        self.assertTrue(wait_for(lambda: got, 5))
        self.assertEqual([e["fingerprint"] for e in got], ["new:1"])

    def test_without_from_end_reads_history(self):
        bus.emit(make_event(fingerprint="old:1"))
        got = self._collect(from_end=False)
        self.assertTrue(wait_for(lambda: got, 5))
        self.assertEqual(got[0]["fingerprint"], "old:1")

    def test_cli_follow_dedup_min_severity_and_new_fingerprint(self):
        p = subprocess.Popen(
            [sys.executable, str(BUS_PY), "follow", "--min-severity", "alert", "--dedup-seconds", "3600", "--from-end"],
            env=self.env,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(p.kill)
        time.sleep(0.8)
        bus.emit(make_event(fingerprint="dup:1", what="first"))
        bus.emit(make_event(fingerprint="dup:1", what="second"))
        bus.emit(make_event(fingerprint="low:1", severity="info", what="quiet"))
        bus.emit(make_event(fingerprint="dup:2", severity="critical", what="third", sensor="a.b"))
        l1, l2 = p.stdout.readline(), p.stdout.readline()
        self.assertRegex(l1, r"^\d\d:\d\d ALERT test\.sensor: first \[dup:1\]$")
        # the NEW fingerprint must not be suppressed by the dedup of the old one
        self.assertRegex(l2, r"^\d\d:\d\d CRITICAL a\.b: third \[dup:2\]$")


class ReplayRotation(BusBase):
    """T-AM-3 criterion 4: replay follows the inode chain across a rotation (D-AM-7), like follow_events."""

    def replay(self, off, ino):
        env = dict(self.env, SENTINEL_STATE_DIR=str(self.d / "state"), SENTINEL_WAKE_MAX_PER_HOUR="0")
        seen = self.d / "seen"
        seen.write_text("")
        return subprocess.run(
            [sys.executable, str(BUS_PY), "replay", str(self.d / "events.jsonl"), str(off), str(ino), str(seen)],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        ).stdout.splitlines()

    def ev(self, name):
        bus.emit(make_event(sensor="atlas.patrol", what="thing %s" % name, fingerprint="t:%s" % name))

    def rotate(self):
        os.rename(self.d / "events.jsonl", self.d / "events.jsonl.1")

    def test_4_events_written_to_the_old_generation_are_replayed_then_the_live_file(self):
        path = self.d / "events.jsonl"
        self.ev("A")
        mark = (path.stat().st_size, path.stat().st_ino)
        self.ev("B")
        self.rotate()
        self.ev("C")
        out = self.replay(*mark)
        self.assertEqual(len(out), 2, out)
        self.assertIn("thing B", out[0])
        self.assertIn("thing C", out[1])

    def test_4_two_rotations_replay_every_newer_generation_in_order(self):
        path = self.d / "events.jsonl"
        self.ev("A")
        mark = (path.stat().st_size, path.stat().st_ino)
        self.ev("B")
        self.rotate()
        self.ev("C")
        os.rename(path, self.d / "events.jsonl.1.new")
        os.rename(self.d / "events.jsonl.1", self.d / "events.jsonl.2")
        os.rename(self.d / "events.jsonl.1.new", self.d / "events.jsonl.1")
        self.ev("D")
        out = self.replay(*mark)
        self.assertEqual(len(out), 3, out)
        for name, line in zip("BCD", out, strict=True):
            self.assertIn("thing %s" % name, line)

    def test_4_the_marked_generation_is_gone_says_so_and_reads_the_live_file(self):
        path = self.d / "events.jsonl"
        self.ev("A")
        mark = (path.stat().st_size, path.stat().st_ino)
        self.ev("B")
        self.rotate()
        self.ev("C")
        (self.d / "events.jsonl.1").unlink()
        out = self.replay(*mark)
        self.assertEqual(len(out), 2, out)
        self.assertEqual(
            out[0], "ATLAS SENSOR: bus rotated past the mark; events before the rotation were not replayed"
        )
        self.assertIn("thing C", out[1])

    def test_2_follower_records_the_key_before_the_line_appears(self):
        bus.emit(make_event(sensor="atlas.patrol", what="thing R", fingerprint="t:R"))
        seen = self.d / "seen"
        env = dict(self.env, SENTINEL_STATE_DIR=str(self.d / "state"), SENTINEL_WAKE_MAX_PER_HOUR="0")
        p = subprocess.Popen(
            [sys.executable, str(BUS_PY), "follow", "--seen-file", str(seen)],
            env=env,
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            first = p.stdout.readline()
            p.kill()
        finally:
            p.kill()
            p.wait()
        self.assertIn("thing R", first)
        self.assertRegex(seen.read_text(), r"^\d+ t:R\n$")

    def test_follower_writes_the_mark_and_survives_unwritable_state(self):
        path = self.d / "events.jsonl"
        bus.emit(make_event(sensor="atlas.patrol", what="thing M", fingerprint="t:M"))
        mark = self.d / "mark"
        env = dict(self.env, SENTINEL_STATE_DIR=str(self.d / "state"), SENTINEL_WAKE_MAX_PER_HOUR="0")
        args = ["follow", "--seen-file", str(self.d / "nodir" / "seen"), "--mark-file", str(mark)]
        p = subprocess.Popen([sys.executable, str(BUS_PY), *args], env=env, stdout=subprocess.PIPE, text=True)
        try:
            lines = [p.stdout.readline(), p.stdout.readline()]
            self.assertTrue(wait_for(lambda: mark.exists()))
        finally:
            p.kill()
            p.wait()
        self.assertEqual(lines[0].strip(), "ATLAS SENSOR: sensor state not saved (FileNotFoundError)")
        self.assertIn("thing M", lines[1])
        self.assertEqual(mark.read_text().split(), [str(path.stat().st_size), str(path.stat().st_ino)])


if __name__ == "__main__":
    unittest.main()
