"""Unit hardening (audit 10) without breaking mail. Measured on Debian 13 (2026-10-29, systemd-run as a normal
user, `sendmail -odq`): NoNewPrivileges=yes, an empty CapabilityBoundingSet= and ProtectSystem=strict each made a
setuid MTA (exim) fail; ProtectSystem=full + ProtectHome=read-only + PrivateTmp + ProtectControlGroups kept it working."""

import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import SENTINEL

UNITS = SENTINEL / "units"
# D-AM-1: SuccessExitStatus is a base key, not hardening (exit 1 = problem reported)
BASE_KEYS = {
    "Type",
    "User",
    "Environment",
    "EnvironmentFile",
    "ExecStart",
    "SuccessExitStatus",
    "TimeoutStartSec",
    "MemoryMax",
    "Nice",
}
ESC_HARDENING = {
    "ProtectSystem=full",
    "ProtectHome=read-only",
    "ReadWritePaths=@ATLAS_STATE@",
    "PrivateTmp=yes",
    "ProtectControlGroups=yes",
    "UMask=0027",
}
STREAM_REQUIRED = [
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ReadWritePaths=@ATLAS_STATE@",
    "ProtectHome=read-only",
    "PrivateTmp=yes",
    "CapabilityBoundingSet=",
    "SystemCallFilter=@system-service",
    "SystemCallArchitectures=native",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    "PrivateDevices=yes",
    "UMask=0027",
]


def service_lines(name):
    text = (UNITS / name).read_text()
    body = text.split("[Service]", 1)[1].split("\n[", 1)[0]
    return [ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def render(name, d):
    t = (UNITS / name).read_text().replace("@ATLAS_CODE@", "/opt/atlas").replace("@ATLAS_STATE@", "/var/lib/atlas")
    p = d / name
    p.write_text(t.replace("@ATLAS_USER@", "atlas"))
    return p


def exposure(path):
    r = subprocess.run(
        ["systemd-analyze", "security", "--offline=true", "--no-pager", str(path)],
        capture_output=True,
        text=True,
        cwd=str(path.parent),
    )
    m = re.search(r"Overall exposure level for \S+: ([0-9.]+)", r.stdout + r.stderr)
    return float(m.group(1)) if m else None


class Hardening(unittest.TestCase):
    def test_stream_has_the_full_set(self):
        lines = service_lines("sentinel-stream.service")
        for want in STREAM_REQUIRED:
            self.assertIn(want, lines)
        self.assertNotIn("ProtectSystem=full", lines)

    def test_escalation_has_no_option_that_breaks_setuid_mail(self):
        lines = service_lines("sentinel-escalation.service")
        extra = {ln for ln in lines if ln.split("=", 1)[0] not in BASE_KEYS}
        self.assertEqual(extra, ESC_HARDENING)

    def test_verify_script_prints_commands_without_root(self):
        r = subprocess.run(
            [
                "bash",
                str(UNITS / "verify-hardening.sh"),
                "--code",
                "/opt/atlas",
                "--state",
                "/var/lib/atlas",
                "--user",
                "atlas",
                "--print",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        esc = [ln for ln in r.stdout.splitlines() if "escalation" in ln and "systemd-run" in ln]
        self.assertTrue(esc)
        self.assertFalse([ln for ln in esc if "NoNewPrivileges" in ln])

    def test_printed_probes_use_the_unit_properties_and_queue_mail(self):
        r = subprocess.run(
            [
                "bash",
                str(UNITS / "verify-hardening.sh"),
                "--code",
                "/opt/atlas",
                "--state",
                "/var/lib/atlas",
                "--user",
                "atlas",
                "--mail-to",
                "ops",
                "--print",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        commands = [shlex.split(line) for line in r.stdout.splitlines() if line.startswith("systemd-run ")]
        self.assertEqual(len(commands), 3)
        for command, expected in zip(commands, (set(STREAM_REQUIRED), ESC_HARDENING, ESC_HARDENING)):  # noqa: B905 - lengths are fixed by the test data
            props = {command[i + 1] for i, arg in enumerate(command) if arg == "-p"}
            self.assertEqual(props, {p.replace("@ATLAS_STATE@", "/var/lib/atlas") for p in expected} | {"User=atlas"})
        self.assertIn("journalctl -n 1 -q --no-pager", commands[0][-3])
        self.assertNotIn("journalctl", commands[1][-3])
        self.assertIn("sendmail -v -odq", commands[2][-3])
        self.assertEqual(commands[2][-1], "ops")

    def test_invalid_arguments_fail_before_printing_actions(self):
        base = ["bash", str(UNITS / "verify-hardening.sh")]
        for args in (
            ["--code"],
            ["--unknown"],
            ["--code", "/opt/%n", "--state", "/var/lib/atlas", "--user", "atlas"],
            ["--code", "/opt/atlas", "--state", "/var/lib/atlas", "--user", "-root"],
            ["--code", "/opt/atlas", "--state", "/var/lib/atlas", "--user", "atlas", "--mail-to", "-q"],
        ):
            with self.subTest(args=args):
                r = subprocess.run(base + args + ["--print"], capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 2)
                self.assertEqual(r.stdout, "")

    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd-analyze not installed")
    def test_exposure_scores(self):
        d = Path(tempfile.mkdtemp(prefix="units-"))
        self.addCleanup(shutil.rmtree, d, True)
        s, e = exposure(render("sentinel-stream.service", d)), exposure(render("sentinel-escalation.service", d))
        if s is None or e is None:
            self.skipTest("systemd-analyze --offline not supported here")
        self.assertLessEqual(s, 2.5)
        self.assertLessEqual(e, 8.6)


# T-AM-21 (D-AM-55, D-AM-56, D-AM-61): the revive unit runs as root, so every property is pinned.
REVIVE_PROPS = [
    "Type=oneshot",
    "Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin PYTHONDONTWRITEBYTECODE=1",
    "ExecStart=/usr/bin/python3 -I @ATLAS_CODE@/sentinel/revive.py --state @ATLAS_STATE@ --code @ATLAS_CODE@ "
    "--unit atlas-resident.service",
    "SyslogIdentifier=atlas-resident-revive",
    "TimeoutStartSec=300",
    "MemoryMax=64M",
    "StateDirectory=atlas-revive",
    "StateDirectoryMode=0755",
    "UMask=0022",
    "CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=read-only",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "PrivateNetwork=yes",
    "RestrictAddressFamilies=AF_UNIX",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
]
# the measured score of `systemd-analyze security --offline` for the unit above (systemd 257, 2026-12-15) + 0.3
REVIVE_EXPOSURE_MEASURED = 0.0  # replaced with the measured value in the feat commit


class ReviveUnit(unittest.TestCase):
    def test_revive_unit_root_hardening(self):
        lines = service_lines("atlas-resident-revive.service")
        self.assertEqual(sorted(lines), sorted(REVIVE_PROPS))
        keys = {ln.split("=", 1)[0] for ln in lines}
        self.assertNotIn("User", keys)  # root: the unit file, not atlas-writable state, fixes what it may do
        self.assertNotIn("Group", keys)
        self.assertNotIn("EnvironmentFile", keys)  # D-AM-56: no atlas-controlled value reaches root's environment
        text = (UNITS / "atlas-resident-revive.service").read_text()
        self.assertIn("Documentation=file://@ATLAS_CODE@/docs/resident.md", text)
        self.assertEqual(text.count("--unit atlas-resident.service"), 1)

    def test_rf4_revive_timer_offset_from_escalation(self):
        def cal(name):
            for ln in (UNITS / name).read_text().splitlines():
                if ln.startswith("OnCalendar="):
                    return ln.split("=", 1)[1]

        self.assertEqual(cal("sentinel-escalation.timer"), "*-*-* *:00/10:00 UTC")
        self.assertEqual(cal("atlas-resident-revive.timer"), "*-*-* *:05/10:00 UTC")
        timer = (UNITS / "atlas-resident-revive.timer").read_text()
        for needle in ("AccuracySec=30s", "Persistent=false", "WantedBy=timers.target"):
            self.assertIn(needle, timer)
        self.assertNotIn("Unit=", timer)  # the timer activates its same-named service

    def test_revive_units_render_completely(self):
        d = Path(tempfile.mkdtemp(prefix="units-"))
        self.addCleanup(shutil.rmtree, d, True)
        for name in ("atlas-resident-revive.service", "atlas-resident-revive.timer"):
            self.assertNotRegex(render(name, d).read_text(), r"@[A-Z_]+@")

    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd-analyze not installed")
    def test_revive_exposure_score(self):
        d = Path(tempfile.mkdtemp(prefix="units-"))
        self.addCleanup(shutil.rmtree, d, True)
        score = exposure(render("atlas-resident-revive.service", d))
        if score is None:
            self.skipTest("systemd-analyze --offline not supported here")
        self.assertLessEqual(score, REVIVE_EXPOSURE_MEASURED + 0.3)
        self.assertLessEqual(score, 3.5)
