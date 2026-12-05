#!/usr/bin/env python3
"""D-AM-24 (A48, AT-7): the snapshot covers /etc/group membership, unit drop-ins, watched directory contents,
/etc/crontab and authorized_keys2. Everything runs on tmp_path fixtures with `run_checked` mocked; nothing
reads /etc, /var/lib/atlas or /opt/atlas and nothing calls sudo."""

import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ATLAS = Path(__file__).resolve().parent.parent


def load_atlas(state):
    with mock.patch.dict(os.environ, {"SENTINEL_ATLAS": str(state), "SENTINEL_LANG": "en"}):
        spec = importlib.util.spec_from_file_location("atlas_cov", ATLAS / "atlas.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="atlas-cov-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.m = load_atlas(self.tmp / "state")
        self.calls = []
        self.answers = {}

        def run_checked(cmd, timeout=25):
            self.calls.append(cmd)
            if cmd in self.answers:
                return self.answers[cmd]
            return 127, "", "no stub for: " + cmd

        self.m.run_checked = run_checked

    def put(self, name, text):
        p = self.tmp / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return str(p)


class Groups(Base):
    PASSWD = (
        "root:x:0:0:root:/root:/bin/bash\n"
        "ops:x:1000:1000:ops:/home/ops:/bin/bash\n"
        "mallory:x:1001:27:m:/home/mallory:/bin/bash\n"
    )

    def collect(self, group_text, passwd=None):
        self.m.GROUP_FILE = self.put("group", group_text)
        self.m.PASSWD = self.put("passwd", self.PASSWD if passwd is None else passwd)
        errors = {}
        return self.m.groups(errors), errors

    def test_member_and_primary_gid_listed(self):
        res, errors = self.collect("root:x:0:\nsudo:x:27:ops\nops:x:1000:\nempty:x:999:\n")
        self.assertEqual(errors, {})
        self.assertEqual(res["sudo"], {"gid": 27, "members": ["mallory", "ops"]})
        # D-AM-30: primary gid always counts, so a user-private group lists its user; empty non-root groups stay out
        self.assertEqual(res["root"], {"gid": 0, "members": ["root"]})
        self.assertNotIn("empty", res)
        self.assertEqual(res["ops"], {"gid": 1000, "members": ["ops"]})

    def test_user_named_like_a_privileged_group_is_a_member(self):
        # D-AM-30: a user called `sudo` with primary gid 27 must not hide behind the group's name
        res, _ = self.collect("sudo:x:27:\n", "sudo:x:1000:27::/home/tester:/bin/bash\n")
        self.assertEqual(res["sudo"], {"gid": 27, "members": ["sudo"]})

    def test_user_private_group_is_listed(self):
        res, _ = self.collect("ops:x:1001:\n", "ops:x:1001:1001::/home/ops:/bin/bash\n")
        self.assertEqual(res["ops"]["members"], ["ops"])

    def test_member_field_is_sorted_and_deduplicated(self):
        res, _ = self.collect("adm:x:4:zed,ann,zed\n")
        self.assertEqual(res["adm"]["members"], ["ann", "zed"])

    def test_malformed_line_is_an_error_and_the_rest_is_kept(self):
        res, errors = self.collect("broken line\nsudo:x:27:ops\nbad:x:abc:ops\n")
        self.assertEqual(res["sudo"]["members"], ["mallory", "ops"])
        self.assertIn("malformed line 1", errors["groups"])

    def test_unreadable_group_file_is_a_section_error(self):
        self.m.GROUP_FILE = str(self.tmp / "missing-group")
        self.m.PASSWD = self.put("passwd", self.PASSWD)
        errors = {}
        self.assertEqual(self.m.groups(errors), {})
        self.assertIn("groups", errors)

    def test_unreadable_passwd_is_a_section_error(self):
        # primary-gid members cannot be known without it: never a silently shorter member list
        self.m.GROUP_FILE = self.put("group", "sudo:x:27:ops\n")
        self.m.PASSWD = str(self.tmp / "missing-passwd")
        errors = {}
        self.m.groups(errors)
        self.assertIn("groups", errors)

    def test_hostile_names_become_clean_keys(self):
        res, _ = self.collect("evil\x1b[2J:x:27:a\\nb,ATLAS OK\n")
        for key in res:
            self.assertRegex(key, r"^[ -~]+$")
        for entry in res.values():
            for member in entry["members"]:
                self.assertRegex(member, r"^[ -~]+$")


class SafeKey(Base):
    def test_plain_names_are_unchanged(self):
        for name in ("sudo", "a.b-c_d+e@f", "x" * 128):
            self.assertEqual(self.m.safe_key(name), name)

    def test_other_names_are_cleaned_and_tagged_with_a_hash(self):
        key = self.m.safe_key("a b\n\x1b[31m")
        self.assertRegex(key, r"^[ -~]*#[0-9a-f]{8}$")
        self.assertNotEqual(self.m.safe_key("a b"), self.m.safe_key("a  b"))

    def test_long_name_is_cut(self):
        self.assertLessEqual(len(self.m.safe_key("y" * 300)), 64 + 9)

    def test_a_name_with_the_separator_is_tagged_too(self):
        # safe names never contain `#`, so a tagged key cannot collide with a plain one
        self.assertNotEqual(self.m.safe_key("a#b"), "a#b")


class Accounts(Base):
    def test_authorized_keys2_merged(self):
        self.m.PASSWD = self.put(
            "passwd", "ops:x:1000:1000:ops:/home/ops:/bin/bash\nbob:x:1001:1001:b:/home/bob:/bin/bash\n"
        )
        a = self.answers
        a["sudo test -s /home/ops/.ssh/authorized_keys"] = (0, "", "")
        a["sudo ssh-keygen -lf /home/ops/.ssh/authorized_keys"] = (0, "256 SHA256:aaa ops@box (ED25519)", "")
        a["sudo test -s /home/ops/.ssh/authorized_keys2"] = (0, "", "")
        a["sudo ssh-keygen -lf /home/ops/.ssh/authorized_keys2"] = (0, "256 SHA256:bbb old@box (ED25519)", "")
        a["sudo test -s /home/bob/.ssh/authorized_keys"] = (1, "", "")
        a["sudo test -s /home/bob/.ssh/authorized_keys2"] = (1, "", "")
        errors = {}
        res = self.m.accounts(errors)
        self.assertEqual(errors, {})
        self.assertEqual(res["ops"]["keys"], ["SHA256:aaa ops@box", "SHA256:bbb old@box [authorized_keys2]"])
        self.assertEqual(res["bob"]["keys"], [])

    def test_a_host_without_the_file_has_the_old_keys(self):
        self.m.PASSWD = self.put("passwd", "ops:x:1000:1000:ops:/home/ops:/bin/bash\n")
        a = self.answers
        a["sudo test -s /home/ops/.ssh/authorized_keys"] = (0, "", "")
        a["sudo ssh-keygen -lf /home/ops/.ssh/authorized_keys"] = (0, "256 SHA256:aaa ops@box (ED25519)", "")
        a["sudo test -s /home/ops/.ssh/authorized_keys2"] = (1, "", "")
        self.assertEqual(self.m.accounts({})["ops"]["keys"], ["SHA256:aaa ops@box"])


class PersistBase(Base):
    """A fixture tree under tmp: the six watched directories, a crontab file and one unit directory."""

    DIR_NAMES = ("sshd_config.d", "profile.d", "cron.hourly", "cron.daily", "cron.weekly", "cron.monthly")

    def setUp(self):
        super().setUp()
        etc = self.tmp / "etc"
        self.dirs = [etc / n for n in self.DIR_NAMES]
        for d in self.dirs:
            d.mkdir(parents=True)
        self.crontab = etc / "crontab"
        self.units = self.tmp / "units"
        self.units.mkdir()
        self.m.PERSIST_DIRS = tuple(str(d) for d in self.dirs)
        self.m.PERSIST_SINGLE = (str(self.crontab),)
        self.m.UNIT_DIRS = (str(self.units),)

    def collect(self):
        errors = {}
        return self.m.persist_files(errors), errors


class PersistFiles(PersistBase):
    def test_dropin_hashed_and_unit_symlink_recorded(self):
        drop = self.units / "a.service.d" / "override.conf"
        drop.parent.mkdir()
        drop.write_text("[Service]\nExecStart=/bin/true\n")
        (self.units / "a.service.d" / "notes.txt").write_text("not a drop-in\n")
        (self.units / "b.service").symlink_to("/dev/null")
        (self.units / "c.service").write_text("[Unit]\n")  # a regular unit stays with unit_hashes
        (self.units / "d.txt").symlink_to("/dev/null")  # not a unit suffix
        res, errors = self.collect()
        self.assertEqual(errors, {})
        self.assertRegex(res[str(drop)]["sha"], r"^[0-9a-f]{16}$")
        self.assertEqual(res[str(self.units / "b.service")]["link"], "/dev/null")
        self.assertNotIn(str(self.units / "c.service"), res)
        self.assertNotIn(str(self.units / "d.txt"), res)
        self.assertNotIn(str(self.units / "a.service.d" / "notes.txt"), res)
        before = res[str(drop)]["sha"]
        drop.write_text("[Service]\nExecStart=/bin/false\n")
        self.assertNotEqual(self.collect()[0][str(drop)]["sha"], before)

    def test_symlinked_dropin_directory_is_recorded_as_a_link(self):
        (self.units / "x.service.d").symlink_to("/tmp")
        res, _ = self.collect()
        self.assertEqual(res[str(self.units / "x.service.d")]["link"], "/tmp")

    def test_content_and_mode_change_drift(self):
        paths = [d / "job" for d in self.dirs] + [self.crontab]
        for p in paths:
            p.write_text("one\n")
            p.chmod(0o644)
        first, _ = self.collect()
        for p in paths:
            self.assertEqual(set(first[str(p)]), {"mode", "owner", "sha"})
            self.assertEqual(first[str(p)]["mode"], "0644")
        for p in paths:
            p.write_text("two\n")
        second, _ = self.collect()
        for p in paths:
            self.assertNotEqual(second[str(p)]["sha"], first[str(p)]["sha"], p)
            self.assertEqual(second[str(p)]["mode"], first[str(p)]["mode"])
            p.chmod(0o755)
        third, _ = self.collect()
        for p in paths:
            self.assertEqual(third[str(p)]["mode"], "0755")
            self.assertEqual(third[str(p)]["sha"], second[str(p)]["sha"])
        self.assertEqual(set(third), set(second))  # the names stay

    def test_dotfiles_and_odd_names_are_listed(self):
        (self.dirs[3] / ".placeholder").write_text("")
        res, _ = self.collect()
        self.assertIn(str(self.dirs[3] / ".placeholder"), res)

    def test_no_sudo_when_readable(self):
        (self.dirs[3] / "job").write_text("x\n")
        self.crontab.write_text("y\n")
        self.collect()
        self.m.GROUP_FILE = self.put("group", "sudo:x:27:ops\n")
        self.m.PASSWD = self.put("passwd", "ops:x:1000:1000:o:/home/ops:/bin/bash\n")
        self.m.groups({})
        self.assertEqual(self.calls, [])

    def test_eacces_falls_back_to_sudo_only_for_safe_names(self):
        d = self.dirs[3]
        (d / "ok.sh").write_text("x\n")
        (d / "a b.sh").write_text("x\n")
        (d / ".hidden").write_text("x\n")
        # the sample sudoers class, applied to the fixture directory
        self.m.SUDO_HASH_RE = re.compile(re.escape(str(d)) + "/" + self.m.SUDO_NAME)

        def denied(path, st):
            raise PermissionError(13, "Permission denied")

        self.m.hash_nofollow = denied
        self.answers[f"sudo sha256sum {d}/ok.sh"] = (0, "ab" * 32 + "  " + str(d) + "/ok.sh", "")
        res, errors = self.collect()
        self.assertEqual(self.calls, [f"sudo sha256sum {d}/ok.sh"])
        self.assertEqual(res[f"{d}/ok.sh"]["sha"], "ab" * 8)
        unsafe = [k for k in errors if k.startswith(f"persist_files:{d}/")]
        self.assertEqual(len(unsafe), 2, errors)
        self.assertNotIn(f"{d}/a b.sh", res)
        self.assertNotIn(f"{d}/.hidden", res)

    def test_sudo_refusal_is_unknown_for_that_path_only(self):
        d = self.dirs[3]
        (d / "ok.sh").write_text("x\n")
        (d / "two.sh").write_text("x\n")
        self.m.SUDO_HASH_RE = re.compile(re.escape(str(d)) + "/" + self.m.SUDO_NAME)

        def denied(path, st):
            raise PermissionError(13, "Permission denied")

        self.m.hash_nofollow = denied
        self.answers[f"sudo sha256sum {d}/ok.sh"] = (1, "", "sudo: a password is required")
        self.answers[f"sudo sha256sum {d}/two.sh"] = (0, "cd" * 32 + "  x", "")
        res, errors = self.collect()
        self.assertIn(f"persist_files:{d}/ok.sh", errors)
        self.assertNotIn(f"{d}/ok.sh", res)
        self.assertEqual(res[f"{d}/two.sh"]["sha"], "cd" * 8)

    def test_dir_over_limit_is_unknown_and_stable(self):
        big = self.dirs[2]
        for n in range(self.m.MAX_DIR_ENTRIES + 1):
            (big / f"f{n}").write_text("")
        (self.dirs[3] / "job").write_text("x\n")
        res1, err1 = self.collect()
        res2, err2 = self.collect()
        self.assertEqual(self.m.MAX_DIR_ENTRIES, 500)
        self.assertEqual([k for k in res1 if k.startswith(str(big) + "/")], [])
        self.assertIn(str(self.dirs[3] / "job"), res1)
        self.assertEqual(err1, {f"persist_files:{big}": "more than 500 entries, not hashed"})
        self.assertEqual((res1, err1), (res2, err2))

    def test_a_file_over_the_size_limit_is_unknown_for_that_path(self):
        self.m.MAX_HASH_BYTES = 10
        (self.dirs[3] / "big").write_text("x" * 11)
        (self.dirs[3] / "ok").write_text("x" * 10)
        res, errors = self.collect()
        self.assertEqual(errors, {f"persist_files:{self.dirs[3]}/big": "larger than 64 MiB, not hashed"})
        self.assertIn(f"{self.dirs[3]}/ok", res)

    def test_absent_directories_and_crontab_are_empty_not_errors(self):
        shutil.rmtree(self.dirs[0])
        res, errors = self.collect()
        self.assertEqual((res, errors), ({}, {}))

    def test_unlistable_directory_is_unknown(self):
        (self.dirs[3] / "job").write_text("x\n")
        self.dirs[3].chmod(0)
        self.addCleanup(self.dirs[3].chmod, 0o755)
        if os.access(self.dirs[3], os.R_OK):
            self.skipTest("running as a user that ignores permissions")
        res, errors = self.collect()
        self.assertIn(f"persist_files:{self.dirs[3]}", errors)
        self.assertEqual(res, {})

    def test_sudo_hash_regex_mirrors_the_sample_sudoers_rules(self):
        rx = self.m.SUDO_HASH_RE
        for good in (
            "/etc/crontab",
            "/etc/cron.daily/logrotate",
            "/etc/ssh/sshd_config.d/50-cloud-init.conf",
            "/etc/profile.d/x.sh",
            "/etc/systemd/system/a.service.d/override.conf",
            "/usr/local/lib/systemd/system/a.service",
        ):
            self.assertIsNotNone(rx.fullmatch(good), good)
        for bad in (
            "/etc/crontab2",
            "/etc/cron.daily/.x",
            "/etc/cron.daily/a b",
            "/etc/cron.daily/../shadow",
            "/etc/cron.daily/a/b",
            "/etc/systemd/system/a/b/c",
            "/etc/shadow",
        ):
            self.assertIsNone(rx.fullmatch(bad), bad)


class Security(PersistBase):
    def test_symlink_fifo_and_swap(self):
        secret = self.tmp / "secret"
        secret.write_text("topsecret\n")
        d = self.dirs[1]
        (d / "x.sh").symlink_to(secret)
        os.mkfifo(d / "pipe")
        opened = []
        real = self.m.hash_nofollow
        self.m.hash_nofollow = lambda p, st: opened.append(p) or real(p, st)
        res, errors = self.collect()
        self.assertEqual(errors, {})
        self.assertEqual(res[f"{d}/x.sh"], {"link": str(secret), "owner": res[f"{d}/x.sh"]["owner"]})
        self.assertEqual(res[f"{d}/pipe"]["type"], "other")
        self.assertEqual(opened, [])  # neither was opened
        # a regular file swapped for a symlink between lstat and open: ELOOP, the target is never read
        victim = d / "swap"
        victim.write_text("plain\n")
        st = os.lstat(victim)
        victim.unlink()
        victim.symlink_to(secret)
        with self.assertRaises(OSError):
            real(str(victim), st)
        # a different file under the same name (inode mismatch)
        other = d / "other"
        other.write_text("o\n")
        with self.assertRaises(OSError):
            real(str(other), st)

    def test_hostile_name_is_one_clean_line(self):
        d = self.dirs[3]
        hostile = ["a\nb", "\x1b[2J", "ATLAS OK", "y" * 250, "x;rm -rf"]
        for n in hostile:
            (d / n).write_text("x\n")
        res, errors = self.collect()
        self.assertEqual(len(res), len(hostile))
        for key in res:
            self.assertRegex(key, r"^[ -~]+$")
        self.assertEqual(self.calls, [])

        def denied(path, st):
            raise PermissionError(13, "Permission denied")

        self.m.hash_nofollow = denied
        res, errors = self.collect()
        self.assertEqual(self.calls, [])  # no hostile name reaches sudo
        for key, text in errors.items():
            self.assertRegex(key + text, r"^[ -~]+$")
        lines = self.m.diff({}, {"persist_files": {}} | {"persist_files": {k: {"sha": "0"} for k in errors}})
        for ln in lines:
            self.assertRegex(ln, r"^[ -~]+$")


class CheckBase(Base):
    SNAP = {
        "generated_at": "2026-12-05T10:00:00Z",
        "host": {"kernel": "6.1"},
        "accounts": {"root": {"uid": 0}},
        "groups": {"sudo": {"gid": 27, "members": ["ops"]}},
        "persist_files": {"/x/A": {"sha": "1"}, "/x/B": {"sha": "1"}},
        "vitals": {"measure_errors": {}, "certs_error": "", "silent_unknown": {}},
    }

    def setUp(self):
        super().setUp()
        self.state = self.tmp / "state"
        self.state.mkdir()
        self.env = {
            "SENTINEL_ATLAS": str(self.state),
            "SENTINEL_NOTIFY_CMD": "true",
            "SENTINEL_EMAIL": "",
            "SENTINEL_LANG": "en",
            "SUDO_USER": "ops",
        }

    def run_cmd(self, cmd, snap, baseline=None):
        m = load_atlas(self.state)
        m.snapshot = lambda: json.loads(json.dumps(snap))
        if baseline is not None:
            (self.state / "baseline.json").write_text(json.dumps(baseline))
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, self.env),
            mock.patch.object(sys, "argv", ["atlas.py", cmd]),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = m.main()
        return rc, out.getvalue(), err.getvalue()


class CheckPerPath(CheckBase):
    def test_unknown_path_hides_only_itself(self):
        baseline = json.loads(json.dumps(self.SNAP))
        current = json.loads(json.dumps(self.SNAP))
        current["persist_files"] = {"/x/A": {"sha": "2"}}  # B could not be read: absent from the measurement
        current["vitals"]["measure_errors"] = {"persist_files:/x/B": "read /x/B: Permission denied"}
        rc, out, err = self.run_cmd("check", current, baseline)
        self.assertEqual(rc, 2, out + err)
        self.assertIn("CHANGED persist_files./x/A.sha", out)
        self.assertNotIn("/x/B", out)  # an unknown path never reads as REMOVED
        self.assertIn("persist_files:/x/B", err)

    def test_a_plain_section_key_still_drops_the_whole_section(self):
        current = json.loads(json.dumps(self.SNAP))
        current["persist_files"] = {}
        current["vitals"]["measure_errors"] = {"persist_files": "boom"}
        rc, out, _ = self.run_cmd("check", current, json.loads(json.dumps(self.SNAP)))
        self.assertEqual(rc, 2)
        self.assertNotIn("persist_files", out)

    def test_a_directory_key_hides_every_path_below_it(self):
        current = json.loads(json.dumps(self.SNAP))
        baseline = json.loads(json.dumps(self.SNAP))
        baseline["persist_files"] = {"/d/a": {"sha": "1"}, "/d/sub/b": {"sha": "1"}, "/dd/c": {"sha": "1"}}
        current["persist_files"] = {"/dd/c": {"sha": "2"}}
        current["vitals"]["measure_errors"] = {"persist_files:/d": "more than 500 entries, not hashed"}
        rc, out, _ = self.run_cmd("check", current, baseline)
        self.assertEqual(rc, 2)
        self.assertIn("CHANGED persist_files./dd/c.sha", out)  # a sibling prefix is not below /d
        self.assertNotIn("/d/", out)

    def test_first_run_is_two_added_lines(self):
        baseline = json.loads(json.dumps(self.SNAP))
        del baseline["groups"], baseline["persist_files"]
        rc, out, err = self.run_cmd("check", self.SNAP, baseline)
        added = [ln for ln in out.splitlines() if "+ ADDED" in ln]
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(len(added), 2, out)
        self.assertTrue(added[0].startswith("  + ADDED   groups = "), added)
        self.assertTrue(added[1].startswith("  + ADDED   persist_files = "), added)
        for ln in added:
            self.assertLessEqual(len(ln), len("  + ADDED   persist_files = ") + 160)
        self.assertNotIn("UNKNOWN", out + err)
        rc, _, err = self.run_cmd("bless", self.SNAP)
        self.assertEqual(rc, 0, err)
        rc, out, err = self.run_cmd("check", self.SNAP)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("ATLAS OK", out)


class SilentVerdict(Base):
    """D-AM-24 (AT-4b): only systemd's own journal lines are a verdict, never a service's stdout."""

    FAIL = "2026-12-01T03:00:00+0000 h systemd[1]: certbot.service: Failed with result 'exit-code'.\n"

    def verdicts(self, journal):
        a = self.answers
        a["systemctl list-timers --all --no-legend --plain"] = (
            0,
            "x 1h left y 1h ago certbot.timer certbot.service",
            "",
        )
        a["sudo journalctl -u certbot.service --since -14d -o short-iso --no-pager"] = (0, journal, "")
        a["sudo journalctl -u certbot.service --since -7d --no-pager"] = (0, journal, "")
        res, unknown = self.m.silent_failures_checked()
        self.assertEqual(unknown, {})
        return res

    def test_service_stdout_is_not_a_verdict(self):
        stdout = "2026-12-02T03:00:00+0000 h certbot[42]: systemd[1]: Finished x\n"
        self.assertIn("certbot.service", self.verdicts(self.FAIL + stdout))

    def test_a_real_systemd_success_after_a_failure_clears_it(self):
        ok = "2026-12-02T03:00:00+0000 h systemd[1]: Finished certbot.service - Certbot.\n"
        self.assertEqual(self.verdicts(self.FAIL + ok), {})

    def test_a_real_systemd_failure_is_a_verdict(self):
        self.assertIn("certbot.service", self.verdicts(self.FAIL))


if __name__ == "__main__":
    unittest.main()
