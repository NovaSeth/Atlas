#!/usr/bin/env python3
"""D-AM-24 (A48, AT-8): the ssh_logins sensor reads the `ssh` AND the `sshd` unit; a denied sudo is UNKNOWN."""

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ATLAS = Path(__file__).resolve().parent.parent
ROOT = ATLAS.parent
SENSOR = ATLAS / "sensors" / "ssh_logins.py"
SUDOERS = ROOT / "examples" / "sudoers.d" / "atlas"


def load_sensor(state):
    with mock.patch.dict(os.environ, {"SENTINEL_ATLAS": state, "SENTINEL_LANG": "en"}):
        os.environ.pop("SSH_JOURNAL_CMD", None)
        spec = importlib.util.spec_from_file_location("ssh_logins_units", SENSOR)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod


class SshUnits(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ssh-units-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_default_reads_both_units(self):
        cmd = load_sensor(self.tmp).COMMAND
        self.assertIn("-u ssh -u sshd", cmd)
        fixed = re.search(r"^\s*/usr/bin/(journalctl -u ssh -u sshd .*)$", SUDOERS.read_text(), re.M)
        self.assertIsNotNone(fixed)
        self.assertEqual(cmd.removeprefix("sudo -n "), fixed.group(1))

    def test_evidence_command_names_both_units(self):
        self.assertIn("-u ssh -u sshd", SENSOR.read_text().split('"command"')[-1])

    def test_denied_sudo_is_unknown(self):
        # D-AM-24: new code with an old sudoers file: sudo refuses the new argument list -> UNKNOWN, never clean
        Path(self.tmp, "known-ips.txt").write_text("")
        deny = Path(self.tmp, "deny.sh")
        deny.write_text("#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n")
        deny.chmod(0o755)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SENTINEL_", "SSH_"))}
        env.update(SENTINEL_ATLAS=self.tmp, SENTINEL_LANG="en", SSH_JOURNAL_CMD=str(deny))
        p = subprocess.run([sys.executable, "-I", str(SENSOR)], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("password is required", p.stderr)


if __name__ == "__main__":
    unittest.main()
