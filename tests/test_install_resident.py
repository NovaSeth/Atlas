#!/usr/bin/env python3
"""install.sh --resident-user / --permission-mode / --resident-name: the trust level is the operator's explicit
choice; the installer renders the resident files but never enables or starts the unit. uninstall.sh removes them."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "install.sh"
UNINSTALL = ROOT / "uninstall.sh"


class InstallResident(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="atlas-install-res-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = self.tmp / "state"
        self.etc = self.tmp / "etc" / "atlas"  # private config dir: tests never read the real /etc

    def run_install(self, *args):
        return subprocess.run(
            [
                "bash",
                str(INSTALL),
                "--dry-run",
                "--code",
                "/opt/atlas",
                "--state",
                str(self.state),
                "--user",
                "atlas-test-nobody",
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
            env={**os.environ, "ATLAS_ETC_DIR": str(self.etc)},
        )

    def test_resident_user_without_mode_is_refused(self):
        r = self.run_install("--resident-user", "ops-test")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        for word in ("--permission-mode", "default", "acceptEdits", "plan", "bypassPermissions"):
            self.assertIn(word, r.stderr)
        self.assertNotIn("[dry-run]", r.stdout)

    def test_resident_user_without_mode_is_refused_even_with_yes(self):
        r = self.run_install("--resident-user", "ops-test", "--yes")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_invalid_mode_is_refused(self):
        r = self.run_install("--resident-user", "ops-test", "--permission-mode", "yolo")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("bypassPermissions", r.stderr)

    def test_invalid_resident_name_is_refused(self):
        r = self.run_install("--resident-user", "ops-test", "--permission-mode", "default", "--resident-name", "a b|c")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_dry_run_renders_both_files(self):
        r = self.run_install(
            "--resident-user", "ops-test", "--permission-mode", "acceptEdits", "--resident-name", "atlas-box"
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = r.stdout
        self.assertRegex(out, r"install -m 0644 -o root -g root \S+ \S*/atlas/resident\.env")
        self.assertRegex(out, r"install -m 0644 \S+ /etc/systemd/system/atlas-resident\.service")
        self.assertIn('RESIDENT_PERMISSION_MODE="acceptEdits"', out)
        self.assertIn('RESIDENT_NAME="atlas-box"', out)
        self.assertIn('SENTINEL_ATLAS="%s"' % self.state, out)
        self.assertIn('ATLAS_CODE="/opt/atlas"', out)
        self.assertIn("User=ops-test", out)
        self.assertIn("ExecStart=/opt/atlas/examples/resident/start-resident.sh", out)
        self.assertIn("<home of ops-test>/.local/bin:/usr/local/bin", out)
        self.assertNotIn("/ho" + "me/ops-test", out)
        self.assertNotRegex(out, r"@[A-Z_]+@")
        self.assertNotIn("--allow-dangerously-skip-permissions", out)
        self.assertNotRegex(
            out, r"\[dry-run\].*sed.*SENTINEL_RESIDENT_UNIT"
        )  # set after the enable step (first_run tests)
        # never enabled or started by the installer
        self.assertNotRegex(out, r"\[dry-run\].*(enable|start).*atlas-resident")
        self.assertIn("claude auth login", out)
        self.assertIn("systemctl enable --now atlas-resident", out)

    def test_model_and_effort_are_rendered_and_summarised(self):
        r = self.run_install(
            "--resident-user", "ops-test", "--permission-mode", "plan", "--model", "claude-opus-5-5", "--effort", "high"
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('RESIDENT_MODEL="claude-opus-5-5"', r.stdout)
        self.assertIn('RESIDENT_EFFORT="high"', r.stdout)
        self.assertIn("model claude-opus-5-5", r.stdout)
        self.assertIn("effort high", r.stdout)

    def test_without_model_and_effort_summary_says_account_default(self):
        r = self.run_install("--resident-user", "ops-test", "--permission-mode", "plan")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("model account default", r.stdout)
        self.assertIn("effort account default", r.stdout)

    def test_bad_effort_and_model_are_refused(self):
        for flag, bad in (("--effort", "ultra"), ("--model", "Bad Model")):
            r = self.run_install("--resident-user", "ops-test", "--permission-mode", "plan", flag, bad)
            self.assertEqual(r.returncode, 2, flag)
            self.assertIn(flag, r.stderr)

    def test_model_and_effort_need_resident_user(self):
        for flag, val in (("--effort", "high"), ("--model", "opus")):
            r = self.run_install(flag, val)
            self.assertEqual(r.returncode, 2, flag)

    def test_existing_env_upgrade_prints_how_to_change_keys(self):
        self.etc.mkdir(parents=True)
        (self.etc / "resident.env").write_text("RESIDENT_PERMISSION_MODE=plan\n")
        r = self.run_install("--resident-user", "ops-test", "--permission-mode", "plan")
        self.assertIn("RESIDENT_MODEL", r.stdout)
        self.assertIn("RESIDENT_EFFORT", r.stdout)

    def test_docs_name_both_keys(self):
        root = Path(__file__).resolve().parents[1]
        for f in ("docs/resident.md", "docs/quickstart.md"):
            t = (root / f).read_text()
            self.assertIn("RESIDENT_MODEL", t, f)
            self.assertIn("RESIDENT_EFFORT", t, f)
        readme = (root / "README.md").read_text()
        self.assertIn("--model", readme)
        self.assertIn("--effort", readme)
        self.assertIn("## Model and effort", (root / "docs/resident.md").read_text())

    def test_upgrade_without_resident_user_reports_configured_resident(self):
        self.etc.mkdir(parents=True)
        env = self.etc / "resident.env"
        env.write_text('RESIDENT_PERMISSION_MODE="plan"\nRESIDENT_MODEL="opus"\nRESIDENT_EFFORT=\n')
        before = env.read_text()
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(
            f"AI resident: configured (trust level plan, model opus, effort account default); edit {env} to change",
            r.stdout,
        )
        self.assertNotIn("not set up", r.stdout)
        self.assertEqual(env.read_text(), before)

    def test_existing_resident_env_is_kept(self):
        self.etc.mkdir(parents=True)
        (self.etc / "resident.env").write_text("RESIDENT_PERMISSION_MODE=plan\n")
        r = self.run_install("--resident-user", "ops-test", "--permission-mode", "acceptEdits")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"keeping existing {self.etc}/resident.env", r.stdout)
        self.assertNotRegex(r.stdout, r"install -m 0644 -o root -g root \S+ \S*/atlas/resident\.env")

    def kept(self, text, *flags):
        self.etc.mkdir(parents=True)
        (self.etc / "resident.env").write_text(text)
        return self.run_install("--resident-user", "ops-test", *flags)

    def test_kept_env_reports_the_file_not_the_flags(self):
        # D-AM-25 (IN-8): the summary names what is on disk, and says which flags were not applied
        r = self.kept("RESIDENT_PERMISSION_MODE=plan\n", "--permission-mode", "acceptEdits", "--model", "opus")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"keeping existing {self.etc}/resident.env; flags ignored (the file decides):", r.stdout)
        self.assertIn("--permission-mode acceptEdits (file: plan)", r.stdout)
        self.assertIn("--model opus (file: account default)", r.stdout)
        self.assertIn("AI resident for ops-test (trust level: plan, from the existing resident.env)", r.stdout)
        summary = next(ln for ln in r.stdout.splitlines() if ln.startswith("==> AI resident: trust level"))
        self.assertEqual(summary, "==> AI resident: trust level plan, model account default, effort account default")
        self.assertIn(f"WARNING: flags not applied: {self.etc}/resident.env exists and is kept", r.stderr)
        self.assertIn("rendered resident.env (not installed: the existing file is kept):", r.stdout)

    def test_kept_env_with_matching_flags_has_no_warning(self):
        r = self.kept(
            'RESIDENT_PERMISSION_MODE="plan"\nRESIDENT_MODEL="opus"\n', "--permission-mode", "plan", "--model", "opus"
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("flags ignored", r.stdout)
        self.assertNotIn("flags not applied", r.stderr)
        self.assertIn("==> AI resident: trust level plan, model opus, effort account default", r.stdout)

    def test_kept_env_lists_a_differing_resident_name(self):
        r = self.kept(
            'RESIDENT_PERMISSION_MODE=plan\nRESIDENT_NAME="box"\n',
            "--permission-mode",
            "plan",
            "--resident-name",
            "other",
        )
        self.assertIn("--resident-name other (file: box)", r.stdout)

    def test_kept_env_that_cannot_be_read_lists_every_flag(self):
        self.etc.mkdir(parents=True)
        env = self.etc / "resident.env"
        env.write_text("RESIDENT_PERMISSION_MODE=plan\n")
        env.chmod(0)
        self.addCleanup(env.chmod, 0o600)
        if os.access(env, os.R_OK):
            self.skipTest("the file is readable anyway (root)")
        r = self.run_install("--resident-user", "ops-test", "--permission-mode", "plan", "--model", "opus")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("--permission-mode plan (file: unknown (not readable))", r.stdout)
        self.assertIn("--model opus (file: unknown (not readable))", r.stdout)
        self.assertIn("trust level unknown (not readable)", r.stdout)

    def test_kept_env_last_assignment_wins_like_the_launcher(self):
        # T-AM-9 fix r1 (F1): start-resident.sh applies the LAST assignment of a key, so the report must too
        text = (
            "RESIDENT_PERMISSION_MODE=plan\n# RESIDENT_PERMISSION_MODE=default\nRESIDENT_MODEL=opus\n"
            '  RESIDENT_PERMISSION_MODE="bypassPermissions"  \nRESIDENT_MODEL="claude-opus-5-5"\n'
        )
        r = self.kept(text, "--permission-mode", "plan")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("==> AI resident: trust level bypassPermissions, model claude-opus-5-5, effort", r.stdout)
        self.assertIn("WITHOUT asking", r.stdout + r.stderr)
        self.assertIn("--permission-mode plan (file: bypassPermissions)", r.stdout)

    def test_kept_env_last_assignment_mirror_case(self):
        r = self.kept(
            'RESIDENT_PERMISSION_MODE=bypassPermissions\nRESIDENT_PERMISSION_MODE="plan"\n', "--permission-mode", "plan"
        )
        self.assertIn("==> AI resident: trust level plan,", r.stdout)
        self.assertNotIn("WITHOUT asking", r.stdout + r.stderr)

    def test_kept_env_the_launcher_would_refuse_is_reported_as_invalid(self):
        r = self.kept("RESIDENT_PERMISSION_MODE=plan\nRESIDENT_MODEL=a b\n", "--permission-mode", "plan")
        self.assertIn("invalid (the launcher refuses this file)", r.stdout)

    def test_kept_bypass_env_still_warns(self):
        r = self.kept("RESIDENT_PERMISSION_MODE=bypassPermissions\n", "--permission-mode", "plan")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("WITHOUT asking", r.stdout + r.stderr)
        self.assertIn("trust level: bypassPermissions, from the existing resident.env", r.stdout)

    def test_kept_plan_env_with_bypass_flag_does_not_warn(self):
        r = self.kept("RESIDENT_PERMISSION_MODE=plan\n", "--permission-mode", "bypassPermissions")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("WITHOUT asking", r.stdout + r.stderr)

    def test_bypass_adds_allow_flag_and_warning(self):
        r = self.run_install("--resident-user", "ops-test", "--permission-mode", "bypassPermissions")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('RESIDENT_EXTRA_ARGS="--allow-dangerously-skip-permissions"', r.stdout)
        self.assertIn("WITHOUT asking", r.stdout + r.stderr)

    def test_without_resident_user_prints_hint_and_no_files(self):
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("AI resident (optional)", r.stdout)
        self.assertIn("quickstart.md", r.stdout)
        # D-AM-64: the revive units are always installed, so their lines (and only theirs) name atlas-resident-revive
        no_revive = "\n".join(ln for ln in r.stdout.splitlines() if "atlas-resident-revive" not in ln)
        self.assertNotIn("atlas-resident", no_revive.replace("AI resident (optional)", ""))
        self.assertNotIn("resident.env", r.stdout.split("AI resident (optional)")[0])

    def broken_tree(self, template_text):
        """A copy of the installer with its examples, and the resident.env template replaced (None = removed)."""
        tree = self.tmp / "tree"
        shutil.copytree(ROOT / "examples", tree / "examples")
        shutil.copytree(ROOT / "sentinel", tree / "sentinel", ignore=shutil.ignore_patterns("tests", "__pycache__"))
        shutil.copy(INSTALL, tree / "install.sh")
        env = tree / "examples" / "resident" / "resident.env"
        env.unlink(missing_ok=True)
        if template_text is not None:
            env.write_text(template_text)
        return tree

    def run_tree(self, tree):
        return subprocess.run(
            [
                "bash",
                str(tree / "install.sh"),
                "--dry-run",
                "--code",
                "/opt/atlas",
                "--state",
                str(self.state),
                "--user",
                "atlas-test-nobody",
                "--resident-user",
                "ops-test",
                "--permission-mode",
                "default",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
            env={**os.environ, "ATLAS_ETC_DIR": str(self.etc)},
        )

    def test_missing_template_is_refused(self):
        r = self.run_tree(self.broken_tree(None))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("resident.env", r.stderr)

    def test_template_without_permission_line_is_refused(self):
        r = self.run_tree(self.broken_tree("RESIDENT_NAME=x\n"))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("RESIDENT_PERMISSION_MODE", r.stderr)

    def test_empty_template_is_refused(self):
        r = self.run_tree(self.broken_tree(""))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_uninstall_removes_resident_unit_and_env(self):
        r = subprocess.run(
            ["bash", str(UNINSTALL), "--dry-run", "--state", str(self.state), "--user", "atlas-test-nobody"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("atlas-resident.service", r.stdout)
        self.assertRegex(r.stdout, r"rm -f \S*/atlas/resident\.env")


class ReviveInstall(unittest.TestCase):
    """T-AM-21 (D-AM-64): the revive unit and timer are rendered and installed with the other units; the timer is
    enabled only when sentinel.env names the fixed resident unit; uninstall removes both and the directory."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="atlas-install-revive-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = self.tmp / "state"
        self.state.mkdir()
        self.etc = self.tmp / "etc" / "atlas"

    def install(self, env_text=None, symlink=False):
        p = self.state / "sentinel.env"
        if env_text is not None:
            if symlink:
                real = self.tmp / "real.env"
                real.write_text(env_text)
                p.symlink_to(real)
            else:
                p.write_text(env_text)
        return subprocess.run(
            [
                "bash",
                str(INSTALL),
                "--dry-run",
                "--code",
                "/opt/atlas",
                "--state",
                str(self.state),
                "--user",
                "atlas-test-nobody",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
            env={**os.environ, "ATLAS_ETC_DIR": str(self.etc)},
        )

    def test_dry_run_renders_and_installs_both_units(self):
        r = self.install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = r.stdout
        for u in ("atlas-resident-revive.service", "atlas-resident-revive.timer"):
            self.assertIn("[dry-run] render /opt/atlas/sentinel/units/%s" % u, out)
            self.assertRegex(out, r"install -m 0644 \S+ /etc/systemd/system/%s" % re.escape(u))
        # installed after the other units and before the one daemon-reload
        last_install = out.rindex("/etc/systemd/system/atlas-resident-revive.timer")
        self.assertLess(out.index("/etc/systemd/system/sentinel-escalation.timer"), last_install)
        self.assertLess(last_install, out.index("systemctl daemon-reload"))
        self.assertEqual(out.count("systemctl daemon-reload"), 1)

    def test_timer_enabled_when_the_key_names_the_resident_unit(self):
        for text in (
            "SENTINEL_RESIDENT_UNIT=atlas-resident.service\n",
            'SENTINEL_RESIDENT_UNIT="atlas-resident.service"\n',
            "SENTINEL_RESIDENT_UNIT=\nSENTINEL_RESIDENT_UNIT=atlas-resident.service\n",  # the last line wins
        ):
            with self.subTest(text=text):
                (self.state / "sentinel.env").unlink(missing_ok=True)
                r = self.install(text)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("[dry-run] systemctl enable --now atlas-resident-revive.timer", r.stdout)
                self.assertNotIn("resident revive timer not enabled", r.stdout)
                self.assertLess(
                    r.stdout.index("enable --now sentinel-escalation.timer"),
                    r.stdout.index("enable --now atlas-resident-revive.timer"),
                )

    def test_timer_not_enabled_otherwise_and_never_disabled(self):
        cases = {
            "empty key": "SENTINEL_RESIDENT_UNIT=\n",
            "other unit": "SENTINEL_RESIDENT_UNIT=other.service\n",
            "later empty": "SENTINEL_RESIDENT_UNIT=atlas-resident.service\nSENTINEL_RESIDENT_UNIT=\n",
            "no file": None,
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                (self.state / "sentinel.env").unlink(missing_ok=True)
                r = self.install(text)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertNotIn("[dry-run] systemctl enable --now atlas-resident-revive.timer", r.stdout)
                self.assertIn(
                    "resident revive timer not enabled: SENTINEL_RESIDENT_UNIT in %s/sentinel.env is not "
                    "atlas-resident.service; after setting it: sudo systemctl enable --now "
                    "atlas-resident-revive.timer (and SENTINEL_RESIDENT_REVIVE_AFTER, docs/resident.md)" % self.state,
                    r.stdout,
                )
                self.assertNotRegex(r.stdout, r"disable.*atlas-resident-revive")

    def test_symlinked_sentinel_env_is_not_read(self):
        r = self.install("SENTINEL_RESIDENT_UNIT=atlas-resident.service\n", symlink=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("resident revive timer not enabled", r.stdout)

    def test_next_lines_mention_the_revive(self):
        r = self.install()
        self.assertIn("SENTINEL_RESIDENT_REVIVE_AFTER", r.stdout)
        r = subprocess.run(
            [
                "bash",
                str(INSTALL),
                "--dry-run",
                "--code",
                "/opt/atlas",
                "--state",
                str(self.state),
                "--user",
                "atlas-test-nobody",
                "--resident-user",
                "ops-test",
                "--permission-mode",
                "default",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
            env={**os.environ, "ATLAS_ETC_DIR": str(self.etc)},
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SENTINEL_RESIDENT_REVIVE_AFTER", r.stdout.split("AI resident: NOT started", 1)[1])

    def test_uninstall_dry_run_removes_both_units_and_the_directory(self):
        r = subprocess.run(
            ["bash", str(UNINSTALL), "--dry-run", "--state", str(self.state), "--user", "atlas-test-nobody"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = r.stdout
        self.assertIn("systemctl disable --now atlas-resident-revive.timer atlas-resident-revive.service", out)
        self.assertIn("rm -f /etc/systemd/system/atlas-resident-revive.service", out)
        self.assertIn("rm -f /etc/systemd/system/atlas-resident-revive.timer", out)
        self.assertRegex(out, r"reset-failed .*atlas-resident-revive\.service")
        # C-F5: only the revive's own file names, then a non-recursive rmdir
        self.assertRegex(out, r"rm -f -- /var/lib/atlas-revive/absent-since /var/lib/atlas-revive/backoff")
        self.assertRegex(out, r"rmdir -- /var/lib/atlas-revive")
        self.assertNotIn("rm -rf", out)
        self.assertNotRegex(out, r"rm -[a-zA-Z]*r")

    def test_c_f5_uninstall_with_state_inside_the_revive_dir_removes_no_state(self):
        d = self.tmp / "revive"
        (d / "data").mkdir(parents=True)
        (d / "data" / "sentinel.env").write_text("")
        (d / "status").write_text("1 off\n")
        r = subprocess.run(
            ["bash", str(UNINSTALL), "--state", str(d / "data"), "--user", "atlas-test-nobody", "--dry-run"],
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, "ATLAS_REVIVE_DIR": str(d)},
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotRegex(r.stdout, r"rm -[a-zA-Z]*r")
        self.assertTrue((d / "data" / "sentinel.env").exists())

    def test_r3_c_f5_only_exact_temp_names_are_removed(self):
        """Codex r3 C-F5: the revive's temp names are matched exactly, never by a glob."""
        d = self.tmp / "revive"
        d.mkdir()
        mine = [".status.0123abcd", ".last.deadbeef", ".backoff.00000000", ".absent-since.ffffffff"]
        keep = [".status.operator.20260101", ".last.previous", ".backoff.zzzzzzzz", ".status.0123ABCD", "notes.txt"]
        for n in mine + keep + ["status", "lock"]:
            (d / n).write_text("x")
        r = subprocess.run(
            ["bash", str(UNINSTALL), "--state", str(self.state), "--user", "atlas-test-nobody", "--dry-run"],
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, "ATLAS_REVIVE_DIR": str(d)},
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for n in mine:
            self.assertIn("%s/%s" % (d, n), r.stdout, n)
        for n in keep:
            self.assertNotIn(n, r.stdout, n)
        self.assertNotRegex(r.stdout, r"rm -[a-zA-Z]*r")

    def test_c_f5_install_refuses_state_or_code_overlapping_the_revive_dir(self):
        d = self.tmp / "revive"
        d.mkdir()
        for flag, value in (("--state", d / "data"), ("--state", d), ("--code", d / "code"), ("--code", self.tmp)):
            with self.subTest(flag=flag, value=str(value)):
                args = ["--state", str(self.state), "--code", "/opt/atlas"]
                args[args.index(flag) + 1] = str(value)
                r = subprocess.run(
                    ["bash", str(INSTALL), "--dry-run", *args, "--user", "atlas-test-nobody"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    stdin=subprocess.DEVNULL,
                    env={**os.environ, "ATLAS_ETC_DIR": str(self.etc), "ATLAS_REVIVE_DIR": str(d)},
                )
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("revive", r.stderr)
                self.assertNotIn("[dry-run]", r.stdout)


if __name__ == "__main__":
    unittest.main()
