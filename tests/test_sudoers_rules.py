#!/usr/bin/env python3
"""sudoers rules mean what the docs say (audit 11) and the agent example is narrow (audit 1a). sudo's ^...$
arguments are POSIX EREs; the classes used here behave the same in Python's re."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ATLAS = ROOT / "examples" / "sudoers.d" / "atlas"
RESIDENT = ROOT / "examples" / "sudoers.d" / "atlas-resident"


def rules(path):
    return "\n".join(ln for ln in path.read_text().splitlines() if not ln.lstrip().startswith("#"))


def ak_patterns():
    # D-AM-24: authorized_keys2 is read by sshd
    return [m.group(1) for m in re.finditer(r"(\^-[sl]f? /\S*authorized_keys2\?\$)", rules(ATLAS))]


def visudo():
    for p in ("/usr/sbin/visudo", "/sbin/visudo", shutil.which("visudo") or ""):
        if p and os.path.exists(p):
            return p
    return None


class AuthorizedKeysRules(unittest.TestCase):
    def test_both_rules_found(self):
        self.assertEqual(len(ak_patterns()), 2)

    def test_dot_dot_never_matches(self):
        for pat in ak_patterns():
            flag = pat.split()[0].lstrip("^")
            for bad in (
                "/home/../root/.ssh/authorized_keys",
                "/home/./ops/.ssh/authorized_keys",
                "//.ssh/authorized_keys",
                "/home/ops/../../etc/.ssh/authorized_keys",
            ):
                self.assertIsNone(re.fullmatch(pat, "%s %s" % (flag, bad)), (pat, bad))

    def test_real_homes_still_match(self):
        for pat in ak_patterns():
            flag = pat.split()[0].lstrip("^")
            for good in (
                "/home/ops/.ssh/authorized_keys",
                "/root/.ssh/authorized_keys",
                "/var/lib/git-user/.ssh/authorized_keys",
                "/srv/a.b/.ssh/authorized_keys",
            ):
                self.assertIsNotNone(re.fullmatch(pat, "%s %s" % (flag, good)), (pat, good))

    def test_no_class_mixes_dot_and_slash(self):
        self.assertNotRegex(rules(ATLAS), r"\[[^\]]*\.[^\]]*/[^\]]*\]|\[[^\]]*/[^\]]*\.[^\]]*\]")


class ResidentExample(unittest.TestCase):
    def rendered(self):
        return (
            RESIDENT.read_text()
            .replace("@RESIDENT_USER@", "ops")
            .replace("@ATLAS_USER@", "atlas")
            .replace("@ATLAS_CODE@", "/opt/atlas")
            .replace("@ATLAS_STATE@", "/var/lib/atlas")
        )

    def test_is_narrow(self):
        r = rules(RESIDENT)
        self.assertNotRegex(r, r"NOPASSWD:\s*ALL\b")
        self.assertNotIn("ALL=(ALL)", r)
        self.assertNotIn("*", r)
        for bad in ("/bash", "/sh ", "/sh,", "/vi", "/less", "/tee", "/cp ", "chmod", "chown", "-exec", "/su "):
            self.assertNotIn(bad, r)

    def test_atlas_commands_run_as_the_atlas_user_only(self):
        self.assertRegex(rules(RESIDENT), r"(?m)^@RESIDENT_USER@ ALL=\(@ATLAS_USER@\) NOPASSWD: RESIDENT_ATLAS$")

    def atlas_rule_regex(self):
        m = re.search(r"(?m)^Cmnd_Alias RESIDENT_ATLAS = /usr/bin/env \^(.*)\$$", self.rendered())
        self.assertIsNotNone(m)
        return m.group(1)

    def documented_atlas_commands(self):
        text = (ROOT / "AGENTS.md").read_text()
        cmds = re.findall(r"`sudo -u atlas env (SENTINEL_ATLAS=\S+ /usr/bin/python3 \S+atlas\.py (?:bless|ack))`", text)
        self.assertEqual(len(cmds), 2, cmds)
        return cmds

    def test_documented_bless_and_ack_lines_match_the_rule(self):
        # D-AM-13 (A43, supersedes D-AM-11): only `/usr/bin/python3` is accepted and documented.
        rx = self.atlas_rule_regex()
        for cmd in self.documented_atlas_commands():
            self.assertIsNotNone(re.fullmatch(rx, cmd), cmd)
            self.assertIsNone(re.fullmatch(rx, cmd.replace(" /usr/bin/python3 ", " python3 ")), cmd)

    def test_rule_refuses_extra_arguments_and_other_interpreters(self):
        rx = self.atlas_rule_regex()
        base = "SENTINEL_ATLAS=/var/lib/atlas /usr/bin/python3 /opt/atlas/atlas/atlas.py"
        for bad in (
            base + " bless --force",
            base + " ack extra",
            base + " bless ",
            base.replace("/usr/bin/python3", "python3") + " bless",  # D-AM-13: env would search PATH
            base.replace("/usr/bin/python3", "/tmp/python3") + " bless",
            base.replace("/usr/bin/python3", "/usr/bin/python3.12") + " bless",
            base.replace("/var/lib/atlas", "/tmp/x") + " bless",
        ):
            self.assertIsNone(re.fullmatch(rx, bad), bad)

    @unittest.skipUnless(visudo(), "visudo not installed")
    def test_rendered_example_parses(self):
        d = Path(tempfile.mkdtemp(prefix="sudoers-res-"))
        self.addCleanup(shutil.rmtree, d, True)
        f = d / "atlas-resident"
        f.write_text(self.rendered())
        r = subprocess.run([visudo(), "-cf", str(f)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


def sudo_rules(path):
    """[(program, args)] of every Cmnd_Alias entry; args are an exact string or a `^...$` ERE (fullmatch)."""
    lines = [ln for ln in path.read_text().splitlines() if not ln.lstrip().startswith("#")]
    text = re.sub(r"\\\n", " ", "\n".join(lines))
    out = []
    for body in re.findall(r"(?m)^Cmnd_Alias \w+ = (.*)$", text):
        for item in re.split(r",\s+", body.strip()):
            prog, _, args = item.strip().partition(" ")
            out.append((prog, args))
    return out


def sudo_allows(path, command):
    prog, _, args = command.partition(" ")
    for rprog, rargs in sudo_rules(path):
        if rprog != prog:
            continue
        if rargs.startswith("^") and rargs.endswith("$"):
            if re.fullmatch(rargs[1:-1], args):
                return True
        elif rargs == args:
            return True
    return False


class AtlasCommandsAllowed(unittest.TestCase):
    """D-AM-24: the new commands of A48 are allowed exactly, and the near misses are not."""

    GOOD = (
        "/usr/bin/journalctl -u ssh -u sshd --since -24h -o short-iso --no-pager",
        "/usr/bin/test -s /root/.ssh/authorized_keys2",
        "/usr/bin/test -s /home/ops/.ssh/authorized_keys2",
        "/usr/bin/ssh-keygen -lf /root/.ssh/authorized_keys2",
        "/usr/bin/ssh-keygen -lf /home/ops/.ssh/authorized_keys2",
        "/usr/bin/test -s /home/ops/.ssh/authorized_keys",
        "/usr/bin/sha256sum /etc/crontab",
        "/usr/bin/sha256sum /etc/ssh/sshd_config.d/50-cloud-init.conf",
        "/usr/bin/sha256sum /etc/profile.d/x.sh",
        "/usr/bin/sha256sum /etc/cron.hourly/job",
        "/usr/bin/sha256sum /etc/cron.daily/logrotate",
        "/usr/bin/sha256sum /etc/cron.weekly/man-db",
        "/usr/bin/sha256sum /etc/cron.monthly/job",
        "/usr/bin/sha256sum /etc/systemd/system/a.service.d/override.conf",
    )
    BAD = (
        "/usr/bin/test -s /home/ops/.ssh/authorized_keys22",
        "/usr/bin/ssh-keygen -lf /home/ops/.ssh/authorized_keys22",
        "/usr/bin/sha256sum /etc/cron.daily/../shadow",
        "/usr/bin/sha256sum /etc/cron.daily/.x",
        "/usr/bin/sha256sum /etc/cron.daily/a b",
        "/usr/bin/sha256sum /etc/crontab2",
        "/usr/bin/sha256sum /etc/crontab /etc/shadow",
        "/usr/bin/sha256sum /etc/cron.daily/a/b",
        "/usr/bin/journalctl -u sshd --since -24h -o short-iso --no-pager",
        "/usr/bin/journalctl -u ssh --since -24h -o short-iso --no-pager",
        "/usr/bin/journalctl -u ssh -u sshd -u cron --since -24h -o short-iso --no-pager",
    )

    def test_new_commands_allowed_and_bounded(self):
        for cmd in self.GOOD:
            self.assertTrue(sudo_allows(ATLAS, cmd), cmd)
        for cmd in self.BAD:
            self.assertFalse(sudo_allows(ATLAS, cmd), cmd)


class DeliveredRule(unittest.TestCase):
    """D-AM-23 + fix r1: the fifth verb takes the sha of the delivered report; nothing else is accepted."""

    BASE = "SENTINEL_ATLAS=/var/lib/atlas /usr/bin/python3 /opt/atlas/atlas/atlas.py"
    HEX = "0123456789abcdef" * 4

    def rx(self):
        return ResidentExample("rendered").atlas_rule_regex()

    def test_five_verbs_are_pinned(self):
        self.assertIn("(show|check|bless|ack|delivered [0-9a-f]{12,64})$", RESIDENT.read_text())

    def test_delivered_with_a_sha_is_allowed_and_everything_else_is_refused(self):
        rx = self.rx()
        for ok in (" delivered " + self.HEX[:12], " delivered " + self.HEX):
            self.assertIsNotNone(re.fullmatch(rx, self.BASE + ok), ok)
        for verb in ("show", "check", "bless", "ack"):
            self.assertIsNotNone(re.fullmatch(rx, self.BASE + " " + verb), verb)
        for bad in (
            " delivered",
            " delivered x",
            " delivered " + self.HEX[:11],
            " delivered " + self.HEX + "0",
            " delivered " + self.HEX[:12] + " extra",
            " delivered " + self.HEX[:12].upper(),
            " rm",
        ):
            self.assertIsNone(re.fullmatch(rx, self.BASE + bad), bad)
