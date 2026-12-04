"""Tests never see the host's Sentinel/Atlas/resident environment.

A resident session inherits SENTINEL_ATLAS and RESIDENT_ENV from its service unit. The conftest files remove every
SENTINEL_*, ATLAS_* and RESIDENT_* variable at import time, so a test run cannot touch a live install.
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PREFIXES = ("SENTINEL_", "ATLAS_", "RESIDENT_")


def snapshot(d: Path) -> dict:
    return {p.name: p.read_bytes() for p in sorted(d.iterdir())}


class TestEnvIsolation(unittest.TestCase):
    def test_no_host_variables_in_process(self):
        leaked = sorted(
            k
            for k in os.environ
            if k.startswith(PREFIXES) and k != "SENTINEL_SENDMAIL_CMD"
        )
        self.assertEqual(leaked, [])

    def test_inherited_live_state_is_never_touched(self):
        with tempfile.TemporaryDirectory() as tmp:
            live = Path(tmp) / "live"
            live.mkdir()
            (live / "sentinel.env").write_text("SENTINEL_LANG=pl\n")
            (live / "heartbeat.log").write_text("2000-01-01T00:00:00Z patrol ok\n")
            before = snapshot(live)
            env = dict(os.environ)
            for k in [k for k in env if k.startswith(PREFIXES)]:
                del env[k]
            env["SENTINEL_ATLAS"] = str(live)
            env["RESIDENT_ENV"] = str(live / "r.env")
            cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
            cmd += ["atlas/tests/test_iteration1.py", "-k", "TestStableAlert"]
            r = subprocess.run(
                cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=300
            )
            self.assertEqual(r.returncode, 0, r.stdout[-1500:] + r.stderr[-500:])
            self.assertEqual(snapshot(live), before)


class TestRestrictedEnvLoader(unittest.TestCase):
    """T-AM-3 criterion 6 (D-AM-8): the operator-side sensor imports only SENTINEL_* settings, never *_CMD."""

    ENV = (
        "SENTINEL_BUS_CMD=/x/stub\nSENTINEL_NOTIFY_CMD=/x/n\nLD_PRELOAD=/x/evil.so\nPYTHONPATH=/x\n"
        'BASH_ENV=/x/b\nPATH=/x\nSENTINEL_LANG=pl\nexport SENTINEL_WAKE_MAX_PER_HOUR="5"\nSENTINEL_KEEP=file\n'
    )
    NAMES = (
        "SENTINEL_BUS_CMD SENTINEL_NOTIFY_CMD LD_PRELOAD PYTHONPATH BASH_ENV "
        "SENTINEL_LANG SENTINEL_WAKE_MAX_PER_HOUR SENTINEL_KEEP"
    )

    def run_loader(self, func, **extra):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "sentinel.env").write_text(self.ENV)
            script = '. "$1/atlas/lib.sh"; %s "$2"; ' % func
            script += 'for v in %s; do printf "%%s=%%s\\n" "$v" "${!v-<unset>}"; done; ' % self.NAMES
            script += 'printf "PATH=%s\\n" "$PATH"'
            env = {k: v for k, v in os.environ.items() if not k.startswith(PREFIXES)}
            env.update(extra)
            r = subprocess.run(
                ["bash", "-c", script, "bash", str(ROOT), tmp], env=env, capture_output=True, text=True, timeout=30
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            return dict(ln.split("=", 1) for ln in r.stdout.splitlines())

    def test_restricted_loader_imports_only_sentinel_names_without_cmd(self):
        got = self.run_loader("atlas_load_env_restricted")
        for k in ("SENTINEL_BUS_CMD", "SENTINEL_NOTIFY_CMD", "LD_PRELOAD", "PYTHONPATH", "BASH_ENV"):
            self.assertEqual(got[k], "<unset>", k)
        self.assertNotIn("/x", got["PATH"])
        self.assertEqual(got["SENTINEL_LANG"], "pl")
        self.assertEqual(got["SENTINEL_WAKE_MAX_PER_HOUR"], "5")

    def test_restricted_loader_takes_value_settings_only_never_paths(self):
        names = (
            "SENTINEL_SENSOR_STATE_DIR SENTINEL_STATE_DIR SENTINEL_BUS SENTINEL_BUS_LOCK "
            "SENTINEL_BUS_FILE SENTINEL_ESCALATION_LOG"
        ).split()
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "sentinel.env").write_text("".join("%s=/x/%s\n" % (k, k) for k in names))
            script = '. "$1/atlas/lib.sh"; atlas_load_env_restricted "$2"; '
            script += 'for v in %s; do printf "%%s=%%s\\n" "$v" "${!v-<unset>}"; done' % " ".join(names)
            env = {k: v for k, v in os.environ.items() if not k.startswith(PREFIXES)}
            r = subprocess.run(
                ["bash", "-c", script, "bash", str(ROOT), tmp], env=env, capture_output=True, text=True, timeout=30
            )
            got = dict(ln.split("=", 1) for ln in r.stdout.splitlines())
        for k in names:
            self.assertEqual(got[k], "<unset>", k)

    def test_the_environment_still_wins_over_the_file(self):
        got = self.run_loader("atlas_load_env_restricted", SENTINEL_LANG="en")
        self.assertEqual(got["SENTINEL_LANG"], "en")

    def test_unrestricted_loader_keeps_importing_everything(self):
        got = self.run_loader("atlas_load_env")
        self.assertEqual(got["SENTINEL_BUS_CMD"], "/x/stub")
        self.assertEqual(got["PYTHONPATH"], "/x")
        self.assertEqual(got["SENTINEL_LANG"], "pl")


if __name__ == "__main__":
    unittest.main()
