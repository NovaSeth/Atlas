#!/usr/bin/env python3
"""D-AM-24 (A48, AT-7): the snapshot covers /etc/group membership, unit drop-ins, watched directory contents,
/etc/crontab and authorized_keys2. Everything runs on tmp_path fixtures with `run_checked` mocked; nothing
reads /etc, /var/lib/atlas or /opt/atlas and nothing calls sudo."""

import importlib.util
import os
import shutil
import tempfile
import unittest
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
        # every gid-0 group is kept even when empty; empty non-root groups and user-private groups are not
        self.assertEqual(res["root"], {"gid": 0, "members": []})
        self.assertNotIn("empty", res)
        self.assertNotIn("ops", res)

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


if __name__ == "__main__":
    unittest.main()
