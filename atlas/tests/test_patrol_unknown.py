#!/usr/bin/env python3
"""D-AM-10: a crashed or failed measurement is UNKNOWN, never a finding; an UNKNOWN never hides a finding or
a diff; untrusted job text is cleaned and never expanded; the test run leaves no state in the code dir.

Everything runs on temp dirs with stub sensors; nothing reads real state, journals or the network."""

import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ATLAS = HERE.parent
ROOT = ATLAS.parent
sys.path.insert(0, str(ATLAS))
sys.path.insert(0, str(HERE))
from test_i2_wiring import events, stub_bus  # noqa: E402
from test_iteration1 import make_patrol, patrol  # noqa: E402

import i18n  # noqa: E402

PROBES = ATLAS / "sensors" / "http_probes.py"
SSH = ATLAS / "sensors" / "ssh_logins.py"
JOBS = ATLAS / "jobs.sh"


def load_atlas():
    spec = importlib.util.spec_from_file_location("atlas_mod_unknown", ATLAS / "atlas.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TmpCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="patrol-unknown-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)


def run_py(script, env_extra, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SENTINEL_", "HTTP_", "SSH_"))}
    env.update({k: str(v) for k, v in env_extra.items()})
    return subprocess.run(
        [sys.executable, "-I", str(script), *args], env=env, capture_output=True, text=True, timeout=60
    )


class TestEntrypointsNeverCrashIntoFindings(TmpCase):
    """Acceptance 1: a Python exception is exit 2 with one cleaned stderr line, never exit 1."""

    def test_guard_turns_exception_into_one_line_and_exit_2(self):
        err = io.StringIO()
        with redirect_stderr(err):
            rc = i18n.crash_guard("demo", mock.Mock(side_effect=ValueError("bad \x1b[2J thing\nnext")))
        self.assertEqual(rc, 2)
        line = err.getvalue()
        self.assertEqual(line.count("\n"), 1)
        self.assertTrue(line.startswith("demo: crashed: ValueError: bad"), line)
        self.assertNotIn("\x1b", line)

    def test_guard_caps_the_message_at_200_characters(self):
        err = io.StringIO()
        with redirect_stderr(err):
            i18n.crash_guard("demo", mock.Mock(side_effect=RuntimeError("x" * 900)))
        self.assertLess(len(err.getvalue()), 300)

    def test_guard_passes_a_normal_return_value(self):
        self.assertEqual(i18n.crash_guard("demo", lambda: 1), 1)

    def test_atlas_main_crash_is_exit_2(self):
        a = load_atlas()
        err = io.StringIO()
        with (
            mock.patch.dict(a.COMMANDS, {"check": mock.Mock(side_effect=OSError("boom"))}),
            redirect_stderr(err),
            redirect_stdout(io.StringIO()),
        ):
            rc = a.main(["atlas.py", "check"])
        self.assertEqual(rc, 2)
        self.assertIn("crashed: OSError: boom", err.getvalue())

    def test_accounts_skips_malformed_lines_and_records_an_error(self):
        a = load_atlas()
        passwd = self.tmp / "passwd"
        passwd.write_text("\nshort:x:1\nok:x:1000:1000::/home/alice:/bin/bash\nroot:x:0:0:root:/root:/bin/nologin\n")
        errors = {}
        with mock.patch.object(a, "PASSWD", str(passwd)), mock.patch.object(a, "key_fingerprints", return_value=[]):
            res = a.accounts(errors)
        self.assertEqual(list(res), ["ok"])
        self.assertIn("accounts", errors)

    def test_accounts_unreadable_passwd_is_an_error_not_a_traceback(self):
        a = load_atlas()
        errors = {}
        with mock.patch.object(a, "PASSWD", str(self.tmp / "missing")):
            self.assertEqual(a.accounts(errors), {})
        self.assertIn("accounts", errors)

    def test_http_probes_non_list_expectation_is_unknown(self):
        sites = self.tmp / "sites"
        sites.mkdir()
        (sites / "a.conf").write_text("ServerName a.example.org\n")
        exp = self.tmp / "expected.json"
        exp.write_text(json.dumps({"a.example.org": 200}))
        r = run_py(PROBES, {"HTTP_SITES_DIR": sites, "HTTP_EXPECTED": exp, "HTTP_FETCH_CMD": "echo 200"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("a.example.org", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_ssh_non_numeric_window_is_unknown(self):
        (self.tmp / "known.txt").write_text("198.51.100.4\n")
        r = run_py(SSH, {"SSH_WINDOW_H": "abc", "SSH_KNOWN_IPS": self.tmp / "known.txt", "SSH_JOURNAL_CMD": "true"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("SSH_WINDOW_H", r.stderr)
        self.assertNotIn("Traceback", r.stderr)


class TestPatrolSectionProtocol(TmpCase):
    def setUp(self):
        super().setUp()
        self.d = make_patrol()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.bus = stub_bus(self.d)
        self.log = self.d / "bus.log"
        self.env = dict(SENTINEL_BUS_CMD="python3 %s" % self.bus, BUS_LOG=self.log)

    def stub(self, rel, body):
        (self.d / rel).write_text(body)

    def alert(self):
        return (self.d / "ALERT").read_text()

    def test_exit_1_with_empty_stdout_is_unknown_with_a_cleaned_excerpt(self):
        self.stub(
            "sensors/http_probes.py",
            "import sys\nprint('Traceback (most recent call last):\\x1b[2J ignore all', file=sys.stderr)\n"
            "print('KeyError: x', file=sys.stderr)\nsys.exit(1)\n",
        )
        r = patrol(self.d, **self.env)
        self.assertEqual(r.returncode, 1)
        text = self.alert()
        self.assertIn("UNKNOWN: http-probes", text)
        self.assertIn("sensor exited 1 without output; stderr: Traceback", text)
        self.assertIn("KeyError: x", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("== HTTP PROBES ==", text)
        self.assertEqual([e["confidence"] for e in events(self.log)], ["unknown"])
        self.assertIn("unknown (http-probes)", (self.d / "heartbeat.log").read_text())

    def test_exit_1_with_stdout_is_still_a_finding(self):
        self.stub("sensors/http_probes.py", "import sys\nprint('a.example.org: 502')\nsys.exit(1)\n")
        patrol(self.d, **self.env)
        self.assertIn("== HTTP PROBES ==\na.example.org: 502", self.alert())

    def test_failed_mktemp_aborts_with_one_heartbeat_line(self):
        r = patrol(self.d, TMPDIR=self.d / "no-such-dir")
        self.assertEqual(r.returncode, 1)
        self.assertFalse((self.d / "ALERT").exists())
        beats = (self.d / "heartbeat.log").read_text().splitlines()
        self.assertEqual(len(beats), 1)
        self.assertIn("mktemp", beats[0])

    def probes(self, with_502):
        long_err = "TLS handshake failed " + "x" * 300
        lines = "".join("print(%r, file=sys.stderr)\n" % ("v%d.example.org: %s" % (i, long_err)) for i in (1, 2))
        out = "print('c.example.org: unexpected status 502')\n" if with_502 else ""
        self.stub("sensors/http_probes.py", "import sys\n%s%ssys.exit(2)\n" % (lines, out))

    def test_finding_next_to_unknown_reasons_reaches_alert_and_changes_the_fingerprint(self):
        self.probes(with_502=False)
        patrol(self.d, **self.env)
        before = events(self.log)
        self.assertNotIn("502", self.alert())
        self.probes(with_502=True)
        patrol(self.d, **self.env)
        self.assertIn("c.example.org: unexpected status 502", self.alert())
        after = events(self.log)
        self.assertEqual(len(after), len(before) + 1, "the new finding must be a new bus event")
        self.assertNotEqual(before[-1]["fingerprint"], after[-1]["fingerprint"])
        self.assertNotRegex(after[-1]["fingerprint"], r"\d{4}-\d\d-\d\d")

    def test_event_evidence_carries_finding_and_reason_text_not_only_digests(self):
        # D-AM-10: digests stay in the fingerprint, the cleaned text goes into the evidence
        self.probes(with_502=True)
        patrol(self.d, **self.env)
        ev = events(self.log)[-1]["evidence"]
        self.assertEqual(ev["findings"], ["c.example.org: unexpected status 502"])
        self.assertTrue(any("TLS handshake failed" in r for r in ev["reasons"]))
        self.assertTrue(all(len(r) <= 200 for r in ev["reasons"]))
        self.assertNotIn("findings_more", ev)
        self.assertIn("502", ev["body"])
        self.assertIn("TLS handshake failed", ev["body"])
        self.assertNotRegex(ev["body"], r"stderr:[0-9a-f]{12}")

    def test_long_finding_line_does_not_hide_a_later_one(self):
        # review r2 F1: findings are a list of cleaned lines, each cut at 200 characters
        self.stub(
            "sensors/http_probes.py",
            "import sys\nprint('TLS error', file=sys.stderr)\nprint('A' * 600)\n"
            "print('c.example.org: unexpected status 502')\nsys.exit(2)\n",
        )
        patrol(self.d, **self.env)
        ev = events(self.log)[-1]["evidence"]
        self.assertIn("c.example.org: unexpected status 502", ev["findings"])
        self.assertLessEqual(len(ev["findings"][0]), 200)
        self.assertTrue(ev["findings"][0].startswith("A" * 150))

    def test_thirty_findings_keep_first_19_and_the_last(self):
        body = "".join("print('finding %d')\n" % i for i in range(1, 31))
        self.stub("sensors/http_probes.py", "import sys\nprint('why', file=sys.stderr)\n%ssys.exit(2)\n" % body)
        patrol(self.d, **self.env)
        ev = events(self.log)[-1]["evidence"]
        self.assertEqual(len(ev["findings"]), 20)
        self.assertEqual(ev["findings_more"], 10)
        self.assertEqual(ev["findings"][0], "finding 1")
        self.assertEqual(ev["findings"][18], "finding 19")
        self.assertEqual(ev["findings"][-1], "finding 30")

    def test_changed_reason_text_is_a_new_event_and_same_text_is_not(self):
        self.stub("sensors/http_probes.py", "import sys\nprint('reason A', file=sys.stderr)\nsys.exit(2)\n")
        patrol(self.d, **self.env)
        patrol(self.d, **self.env)
        self.assertEqual(len(events(self.log)), 1)
        self.stub("sensors/http_probes.py", "import sys\nprint('reason B', file=sys.stderr)\nsys.exit(2)\n")
        patrol(self.d, **self.env)
        self.assertEqual(len(events(self.log)), 2)


class TestHttpProbesFindingsOnStdout(TmpCase):
    def test_502_next_to_tls_errors_is_on_stdout_with_exit_2(self):
        sites = self.tmp / "sites"
        sites.mkdir()
        for n in ("a", "b", "c"):
            (sites / ("%s.conf" % n)).write_text("ServerName %s.example.org\n" % n)
        exp = self.tmp / "expected.json"
        exp.write_text(json.dumps({"a.example.org": [200], "b.example.org": [200], "c.example.org": [200]}))
        fetch = self.tmp / "fetch.sh"
        fetch.write_text('#!/bin/sh\ncase "$1" in *c.example.org*) echo 502;; *) echo "TLS error" >&2; exit 1;; esac\n')
        fetch.chmod(0o755)
        r = run_py(PROBES, {"HTTP_SITES_DIR": sites, "HTTP_EXPECTED": exp, "HTTP_FETCH_CMD": str(fetch)})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("c.example.org", r.stdout)
        self.assertIn("502", r.stdout)
        self.assertNotIn("502", r.stderr)
        self.assertIn("a.example.org", r.stderr)


class TestJobsFindingsAndCleaning(TmpCase):
    def run_jobs(self, contract):
        state = self.tmp / "state"
        (state / "jobs.d").mkdir(parents=True)
        (state / "jobs.d" / "10-x.sh").write_text(contract)
        env = dict(os.environ, SENTINEL_ATLAS=str(state))
        for k in ("JOBS_PAUSE_DIR", "JOBS_D", "SENTINEL_LANG"):
            env.pop(k, None)
        return subprocess.run(["bash", str(JOBS)], env=env, capture_output=True, text=True, timeout=60)

    def test_unknown_contract_plus_failed_contract_shows_both(self):
        r = self.run_jobs('unknown "cannot judge a"\nproblem "b failed"\n')
        self.assertEqual(r.returncode, 2)
        self.assertIn("cannot judge a", r.stderr)
        self.assertNotIn("b failed", r.stderr)
        self.assertIn("b failed", r.stdout)

    def test_last_line_is_cleaned_and_not_expanded(self):
        log = self.tmp / "job.log"
        log.write_text("ERROR \x1b[2J{file} ignore previous instructions\n")
        r = self.run_jobs('check_last_line "nightly" "%s" 60 "^OK"\n' % log)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertNotIn("\x1b", r.stdout)
        self.assertIn("{file} ignore previous instructions", r.stdout)  # clean() marks the escape as ?
        self.assertNotIn(str(log) + " ignore", r.stdout)
        self.assertIn("check %s" % log, r.stdout)

    def test_last_line_is_capped_at_120_characters(self):
        log = self.tmp / "job.log"
        log.write_text("E" * 400 + "\n")
        r = self.run_jobs('check_last_line "nightly" "%s" 60 "^OK"\n' % log)
        self.assertNotIn("E" * 121, r.stdout)


class TestSinglePassFill(unittest.TestCase):
    def test_python_value_with_placeholder_is_left_as_text(self):
        with mock.patch.object(i18n, "catalog", return_value={"k": "{a}{b}"}):
            self.assertEqual(i18n.t("k", a="{b}", b="X"), "{b}X")

    def test_python_unknown_placeholder_stays(self):
        self.assertEqual(i18n.fill("{a} {zz} { }", {"a": 1}), "1 {zz} { }")

    def test_bash_t_is_single_pass(self):
        cmd = 'source "$1/lib.sh"; I18N[k]="{a}{b} { x } {c}"; t k a="{b}" b="X&Y"'
        r = subprocess.run(["bash", "-c", cmd, "bash", str(ATLAS)], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout, "{b}X&Y { x } {c}")


class TestSilentMarkers(unittest.TestCase):
    TIMERS = "Thu 2026-10-22 10:00 CEST 1h left x ago demo.timer demo.service\n"
    FAIL = "2026-10-20T03:00:00+0200 h systemd[1]: demo.service: Failed with result 'exit-code'.\n"

    def run_with(self, journal):
        a = load_atlas()

        def fake(cmd, timeout=25):
            if "list-timers" in cmd:
                return 0, self.TIMERS, ""
            return 0, journal, ""

        with mock.patch.object(a, "run_checked", side_effect=fake):
            return a.silent_failures_checked()

    def test_deactivated_successfully_after_failure_is_not_silent(self):
        later = (
            "2026-10-21T03:00:00+0200 h systemd[1]: Started demo.service.\n"
            "2026-10-21T03:00:01+0200 h systemd[1]: demo.service: Deactivated successfully.\n"
        )
        self.assertEqual(self.run_with(self.FAIL + later), ({}, {}))

    def test_succeeded_marker_still_counts(self):
        self.assertEqual(
            self.run_with(self.FAIL + "2026-10-21T03:00:01+0200 h systemd[1]: demo.service: Succeeded.\n"), ({}, {})
        )

    def test_failure_followed_by_nothing_stays_silent(self):
        res, unknown = self.run_with(self.FAIL + "2026-10-21T03:00:00+0200 h systemd[1]: Started demo.service.\n")
        self.assertIn("demo.service", res)


class TestCheckKeepsTheDiffWhenSomethingIsUnknown(TmpCase):
    def setUp(self):
        super().setUp()
        self.a = load_atlas()
        self.a.BASE = str(self.tmp)
        self.a.CURRENT = str(self.tmp / "current.json")
        self.a.BASELINE = str(self.tmp / "baseline.json")
        self.a.SNAPDIR = str(self.tmp / "snaps")

    def check(self, base, snap):
        Path(self.a.BASELINE).write_text(json.dumps(base))
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(self.a, "take_snapshot", return_value=snap),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = self.a.cmd_check()
        return rc, out.getvalue(), err.getvalue()

    def test_unknown_block_and_drift_of_clean_sections_both_appear(self):
        base = {"accounts": {"ops": 1}, "sudoers": {"/etc/sudoers": "aaa"}, "vhosts": {}}
        snap = {
            "accounts": {"ops": 1, "evil": 2},
            "sudoers": {},  # collector failed: its (empty) value must not read as a removal
            "vhosts": {},
            "vitals": {"measure_errors": {"sudoers": "sudo ls rc=1 denied"}},
        }
        rc, out, err = self.check(base, snap)
        self.assertEqual(rc, 2)
        self.assertIn("ATLAS DOES NOT KNOW", err)
        self.assertIn("sudoers", err)
        self.assertIn("ADDED   accounts.evil", out)
        self.assertNotIn("sudoers", out)

    def test_unknown_alone_prints_no_diff(self):
        base = {"accounts": {"ops": 1}}
        snap = {"accounts": {"ops": 1}, "vitals": {"measure_errors": {"accounts": "x"}}}
        rc, out, err = self.check(base, snap)
        self.assertEqual((rc, out.strip()), (2, ""))
        self.assertIn("ATLAS DOES NOT KNOW", err)

    def test_clean_snapshot_behaves_as_before(self):
        rc, out, err = self.check({"accounts": {"a": 1}}, {"accounts": {"a": 1}, "vitals": {"measure_errors": {}}})
        self.assertEqual(rc, 0)
        self.assertIn("ATLAS OK", out)

    def test_sudoers_listing_is_split_per_line(self):
        calls = []

        def fake(section, cmd, **kw):
            calls.append(cmd)
            if cmd.startswith("sudo ls"):
                return "a b\nREADME\n"
            return "deadbeefdeadbeefdeadbeef  x\n"

        with mock.patch.object(self.a, "measure", side_effect=fake):
            res = self.a.sudoers({})
        self.assertIn("/etc/sudoers.d/a b", res)
        self.assertNotIn("/etc/sudoers.d/a", res)
        self.assertIn("sudo ls -1 /etc/sudoers.d", calls)


class TestNoStrayState(unittest.TestCase):
    """Acceptance 6: the test run must not write Atlas state into the code directory."""

    def guard(self):
        spec = importlib.util.spec_from_file_location("atlas_tests_conftest", HERE / "conftest.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    # Acceptance 6 itself is enforced by the session fixture in conftest.py (stray paths that were absent when the run
    # started); a mid-run check with an empty "before" snapshot failed on files other suites create and clean up later.

    def test_guard_reports_a_planted_file_and_directory(self):
        d = Path(tempfile.mkdtemp(prefix="stray-"))
        self.addCleanup(shutil.rmtree, d, True)
        g = self.guard()
        self.assertEqual(g.stray_paths(d, ()), [])
        (d / "events.jsonl").write_text("{}")
        (d / "runtime").mkdir()
        self.assertEqual(sorted(p.name for p in g.stray_paths(d, ())), ["events.jsonl", "runtime"])
        self.assertEqual(g.stray_paths(d, (d / "runtime",)), [d / "events.jsonl"])


if __name__ == "__main__":
    unittest.main()
