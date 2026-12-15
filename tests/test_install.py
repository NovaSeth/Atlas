#!/usr/bin/env python3
"""install.sh / uninstall.sh: --dry-run plans every action and changes nothing; templates render
completely; the rendered sudoers drop-in parses. No root, no system change."""

import os
import pwd
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "install.sh"
UNINSTALL = ROOT / "uninstall.sh"


def visudo():
    for p in ("/usr/sbin/visudo", "/sbin/visudo", shutil.which("visudo") or ""):
        if p and os.path.exists(p):
            return p
    return None


class InstallDryRun(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="atlas-install-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = self.tmp / "state"

    def run_install(self, *args, user="atlas-test-nobody"):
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
                user,
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def planned(self, out):
        return [ln[len("[dry-run] ") :] for ln in out.splitlines() if ln.startswith("[dry-run] ")]

    def test_plans_every_step_and_changes_nothing(self):
        out = self.run_install()
        plan = "\n".join(self.planned(out))
        self.assertFalse(self.state.exists(), "a dry run created the state directory")
        self.assertIn("useradd --system", plan)  # user created when missing
        # D-AM-9: the code is staged from tracked files (git archive), never `cp -a`, then made root-owned
        self.assertNotIn("cp -a", plan)
        # S-F1: git runs with the repo's config neutralised
        self.assertIn(
            "-c core.fsmonitor=false -c core.hooksPath=/dev/null -C %s archive --format=tar HEAD --" % ROOT,
            plan,
        )
        self.assertRegex(plan, r"chown -R root:root /opt/atlas/\.atlas-install-new")
        self.assertRegex(plan, r"chmod -R go-w /opt/atlas/\.atlas-install-new")
        self.assertIn(" LICENSE ", plan)  # the MIT notice travels with the code
        self.assertIn(" agent ", plan)  # the agent package travels too
        self.assertIn(" AGENTS.md ", plan)
        self.assertIn("install -d -m 0750 -o atlas-test-nobody", plan)
        # C-F1: templates come from the installed, root-owned code dir, never from the mutable checkout
        self.assertIn("/opt/atlas/examples/sentinel.env %s/sentinel.env" % self.state, plan)
        for u in (
            "sentinel-stream.service",
            "sentinel-escalation.service",
            "sentinel-escalation.timer",
        ):
            self.assertRegex(
                plan,
                r"install -m 0644 \S+/%s /etc/systemd/system/%s" % (re.escape(u), re.escape(u)),
            )
        self.assertIn("systemctl daemon-reload", plan)
        self.assertIn("systemctl enable --now sentinel-stream.service", plan)
        self.assertIn("systemctl enable --now sentinel-escalation.timer", plan)  # after the first patrol
        # D-AM-25: the sudoers drop-in is staged as .atlas.new (sudo skips names with a dot), validated, then renamed
        self.assertRegex(plan, r"install -m 0440 -o root -g root \S+ /etc/sudoers\.d/\.atlas\.new")
        self.assertIn("visudo -cf /etc/sudoers.d/.atlas.new", plan)
        self.assertIn("mv -f /etc/sudoers.d/.atlas.new /etc/sudoers.d/atlas", plan)
        self.assertIn("atlas.py snap", plan)
        self.assertIn("atlas.py bless", plan)
        self.assertNotIn("a2enconf", plan)  # Apache only on request
        self.assertNotIn("crontab -u", plan)  # cron only on request
        self.assertIn("SENTINEL_ATLAS=%s /opt/atlas/atlas/patrol.sh" % self.state, out)  # crontab printed
        self.assertNotIn("@ATLAS_", out)

    def test_every_system_change_goes_through_step(self):
        """D-AM-25 (G1): run() is gone; a mutating command is a step or an act (the wrappers that fail closed)."""
        lines = [ln for ln in INSTALL.read_text().splitlines() if not ln.lstrip().startswith("#")]
        self.assertFalse([ln for ln in lines if re.match(r"\s*run\(\)", ln)], "run() is defined again")
        bad = [ln for ln in lines if re.search(r"(^|[;&|({]|\bthen|\bdo|\belse)\s*run\s+\S", ln)]
        self.assertEqual(bad, [], "a command bypasses step/act")

    def dry(self, code, state=None):
        return subprocess.run(
            [
                "bash",
                str(INSTALL),
                "--dry-run",
                "--code",
                str(code),
                "--state",
                str(state or self.state),
                "--user",
                "atlas-test-nobody",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )

    def planned_code_steps(self, code):
        """The planned commands of the code step: between '==> copying the code' and the next '==>'."""
        r = self.dry(code)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        steps, inside = [], False
        for ln in r.stdout.splitlines():
            if ln.startswith("==> "):
                inside = ln.startswith(
                    ("==> copying the code", "==> staging:")
                )  # the staging mode line is part of the step
            elif inside and ln.startswith("[dry-run] "):
                steps.append(shlex.split(ln[len("[dry-run] ") :]))
        new, old = "%s/.atlas-install-new" % code, "%s/.atlas-install-old" % code
        for s in steps:
            if s[0] == "rm":  # only the installer's own staging dirs are ever deleted
                self.assertTrue(all(x in (new, old) for x in s[2:]), s)
            if s[0] == "mv":  # renames stay inside the code dir
                self.assertTrue(all(x.startswith("%s/" % code) for x in s[1:]), s)
        return steps

    def planned_copy(self, code):
        # D-AM-9: the staging step is one `git archive ... | tar -x` line; returns its tokens
        cps = [s for s in self.planned_code_steps(code) if "archive" in s]
        self.assertEqual(len(cps), 1)
        return cps[0]

    def test_reinstall_stages_then_swaps_and_updates_agent(self):
        code = self.tmp / "code"
        (code / "agent" / "claude-code").mkdir(parents=True)
        (code / "agent" / "claude-code" / "stale.md").write_text("old")
        (code / "atlas").mkdir()
        (code / "AGENTS.md").write_text("old instructions\n")
        (code / "local-notes.txt").write_text("operator file, not product\n")
        steps = self.planned_code_steps(code)
        cp = [s for s in steps if "archive" in s][0]  # D-AM-9: git archive staging
        self.assertEqual(cp[-1], "%s/.atlas-install-new" % code)  # staged next to the target
        self.assertIn("agent", cp)
        self.assertTrue(any(s[0] == "mv" and s[-1] == "%s/agent" % code for s in steps))
        self.assertFalse(any(s[0] == "rm" and "%s/agent" % code in s for s in steps))
        for s in steps:  # run exactly the planned steps against the temp code dir (no root needed)
            if s[0] == "chown":  # D-AM-9: a root-only step; the test runs as a normal user
                continue
            if "|" in s:  # the staging pipeline is planned as one line
                line = " ".join(shlex.quote(x) if x != "|" else "|" for x in s)
                r = subprocess.run(["bash", "-c", line], capture_output=True, text=True, timeout=60)
            else:
                r = subprocess.run(s, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, (s, r.stderr))
        self.assertEqual((code / "AGENTS.md").read_text(), (ROOT / "AGENTS.md").read_text())
        plugin = code / "agent" / "claude-code" / ".claude-plugin" / "plugin.json"
        self.assertEqual(
            plugin.read_text(),
            (ROOT / "agent" / "claude-code" / ".claude-plugin" / "plugin.json").read_text(),
        )
        self.assertFalse(
            (code / "agent" / "claude-code" / "stale.md").exists(),
            "a file removed from the product must not survive a re-install",
        )
        self.assertTrue(
            (code / "local-notes.txt").exists(),
            "a non-product file in the code dir was deleted",
        )
        self.assertFalse((code / ".atlas-install-new").exists() or (code / ".atlas-install-old").exists())

    def test_every_product_entry_is_copied(self):
        tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True).stdout.split()
        top = {t.split("/", 1)[0] for t in tracked}
        not_product = {
            ".github",
            ".gitignore",
            "tests",
            "pytest.ini",
        }  # CI and the test suite stay in the repo
        step = self.planned_copy(self.tmp / "code")  # D-AM-9: entries sit between "--" and the pipe
        copied = set(step[step.index("--") + 1 : step.index("|")])
        self.assertEqual(
            top - not_product,
            copied,
            "a top-level entry is neither copied nor declared not-product",
        )

    def assert_refused(self, code, state, word):
        r = self.dry(code, state)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn(word, r.stderr)
        self.assertNotIn("[dry-run]", r.stdout, "refused only after planning actions")

    def test_state_inside_a_replaced_directory_is_refused(self):
        code = self.tmp / "code"
        for state in (
            code / "atlas",
            code / "atlas" / "sub",
            code / "docs",
            code / "agent" / "x",
        ):
            with self.subTest(state=state):
                self.assert_refused(code, state, "state")

    def test_state_anywhere_inside_the_code_dir_is_refused(self):
        # Re-review 2026-10-25: a state dir named like the installer's staging dirs passed the per-entry check and
        # would be deleted by the staging cleanup. State inside the code dir is never valid.
        code = self.tmp / "code"
        for state in (
            code / ".atlas-install-old",
            code / ".atlas-install-new",
            code / "state",
            code / "x" / "y",
        ):
            with self.subTest(state=state):
                self.assert_refused(code, state, "state")

    def test_code_inside_or_equal_to_state_is_refused(self):
        state = self.tmp / "st"
        for code in (state, state / "code"):
            with self.subTest(code=code):
                self.assert_refused(code, state, "state")

    def test_state_reached_through_a_symlink_is_resolved(self):
        code = self.tmp / "code"
        (code / "atlas").mkdir(parents=True)
        link = self.tmp / "state-link"
        link.symlink_to(code / "atlas")
        self.assert_refused(code, link, "state")

    def test_state_next_to_the_code_is_fine(self):
        r = self.dry(self.tmp / "code", self.tmp / "state")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.dry(self.tmp / "code", self.tmp / "code-state")  # a shared name prefix is not "inside"
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_existing_config_is_never_overwritten(self):
        self.state.mkdir()
        (self.state / "sentinel.env").write_text("SENTINEL_EMAIL=ops@example.com\n")
        out = self.run_install()
        self.assertIn("keeping existing %s/sentinel.env" % self.state, out)
        self.assertNotIn("examples/sentinel.env", "\n".join(self.planned(out)))
        self.assertNotIn("NEXT: set SENTINEL_EMAIL", out)

    def test_optional_apache_and_cron(self):
        plan = "\n".join(self.planned(self.run_install("--with-apache", "--install-cron", "--yes")))
        self.assertIn("/etc/apache2/conf-available/sentinel-sensitive.conf", plan)
        self.assertIn("a2enconf -q sentinel-sensitive", plan)
        self.assertIn("apache2ctl configtest", plan)
        self.assertIn("crontab -u atlas-test-nobody -", plan)

    def test_unknown_option_and_relative_paths_are_refused(self):
        r = subprocess.run(
            ["bash", str(INSTALL), "--dry-run", "--bogus"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 2)
        r = subprocess.run(
            ["bash", str(INSTALL), "--dry-run", "--state", "relative/dir"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 2)

    def test_reinstall_never_blesses_over_an_existing_baseline(self):
        # seen on the test VM: a second `install.sh --yes` silently accepted the current state (with
        # any drift, an intruder's account included) as the new baseline
        self.state.mkdir()
        (self.state / "sentinel.env").write_text("")  # D-AM-9: an upgrade target always has one
        (self.state / "baseline.json").write_text("{}")
        out = self.run_install("--yes")
        plan = "\n".join(self.planned(out))
        self.assertIn("atlas.py snap", plan)
        self.assertNotIn("atlas.py bless", plan)
        self.assertIn("keeping the existing baseline", out)
        self.assertIn("atlas.py check", out)

    def test_uninstall_dry_run(self):
        r = subprocess.run(
            [
                "bash",
                str(UNINSTALL),
                "--dry-run",
                "--state",
                str(self.state),
                "--user",
                "atlas-test-nobody",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        plan = r.stdout
        self.assertIn("systemctl disable --now sentinel-stream.service", plan)
        self.assertIn("rm -f /etc/systemd/system/sentinel-escalation.timer", plan)
        self.assertIn("rm -f /etc/sudoers.d/atlas", plan)
        self.assertIn("a2disconf -q sentinel-sensitive", plan)
        self.assertNotIn("rm -rf", plan)  # state kept without --purge
        # seen on the test VM: the removed escalation unit stayed in `systemctl --failed` (not-found failed)
        self.assertIn(
            "systemctl reset-failed sentinel-stream.service sentinel-escalation.service",
            plan,
        )
        # D-AM-9: --purge only touches a state dir that holds sentinel.env
        self.state.mkdir()
        (self.state / "sentinel.env").write_text("")
        r = subprocess.run(
            [
                "bash",
                str(UNINSTALL),
                "--dry-run",
                "--purge",
                "--state",
                str(self.state),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertIn("rm -rf --one-file-system %s" % self.state, r.stdout)


def make_checkout(tmp, git):
    """A copy of the tracked product at HEAD plus the working-tree installer, with ignored state and caches
    planted in it. git=True makes it a git work tree (one commit), git=False a plain directory (a tarball)."""
    co = Path(tmp) / ("co-git" if git else "co-plain")
    co.mkdir()
    arch = subprocess.run(
        ["git", "-C", str(ROOT), "archive", "--format=tar", "HEAD"],
        capture_output=True,
        check=True,
    )
    subprocess.run(["tar", "-x", "-C", str(co)], input=arch.stdout, check=True)
    shutil.copy2(ROOT / "install.sh", co / "install.sh")
    shutil.copy2(ROOT / "uninstall.sh", co / "uninstall.sh")
    if git:
        g = [
            "git",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
            "-C",
            str(co),
        ]
        subprocess.run([*g, "init", "-q"], check=True)
        subprocess.run([*g, "add", "-A"], check=True)
        subprocess.run([*g, "commit", "-q", "-m", "x"], check=True)
    (co / "atlas" / "runtime").mkdir(exist_ok=True)
    (co / "atlas" / "runtime" / "x").write_text("x")
    (co / "atlas" / "__pycache__").mkdir(exist_ok=True)
    (co / "atlas" / "__pycache__" / "a.pyc").write_text("x")
    (co / "atlas" / "events.jsonl").write_text("{}\n")
    (co / "atlas" / "sentinel.env").write_text("SENTINEL_EMAIL=x@example.com\n")
    (co / "atlas" / "known-ips.txt").write_text("203.0.113.9\n")
    return co


PLANTED = (
    "atlas/events.jsonl",
    "atlas/runtime/x",
    "a.pyc",
    "atlas/sentinel.env",
    "atlas/known-ips.txt",
)


class InstallHardening(unittest.TestCase):
    """T-AM-5, D-AM-9: root-owned code from tracked files only, state dir validation, uninstall guard."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="atlas-harden-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = self.tmp / "state"

    def checkout(self, git):
        return make_checkout(Path(tempfile.mkdtemp(dir=self.tmp)), git=git)

    def dry(self, repo, *extra, code=None, state=None):
        return subprocess.run(
            [
                "bash",
                str(repo / "install.sh"),
                "--dry-run",
                "--code",
                str(code or self.tmp / "code"),
                "--state",
                str(state or self.state),
                "--user",
                "atlas-test-nobody",
                *extra,
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )

    def plan_lines(self, r):
        return [ln for ln in r.stdout.splitlines() if ln.startswith("[dry-run] ")]

    def test_git_checkout_is_staged_with_git_archive_then_made_root_owned(self):
        co = self.checkout(git=True)
        r = self.dry(co)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = self.plan_lines(r)
        new = "%s/code/.atlas-install-new" % self.tmp
        self.assertIn(
            "-c core.fsmonitor=false -c core.hooksPath=/dev/null -C %s archive --format=tar HEAD --" % co,
            "\n".join(lines),
        )
        self.assertNotIn("cp -a", "\n".join(lines))
        idx = {k: next(i for i, ln in enumerate(lines) if k in ln) for k in ("archive", "chown", "chmod", " mv ")}
        self.assertIn("chown -R root:root %s" % new, lines[idx["chown"]])
        self.assertIn("chmod -R go-w %s" % new, lines[idx["chmod"]])
        self.assertLess(idx["archive"], idx["chown"])
        self.assertLess(idx["chown"], idx[" mv "])
        self.assertLess(idx["chmod"], idx[" mv "])

    def test_plain_checkout_is_staged_by_a_filtered_copy(self):
        co = self.checkout(git=False)
        r = self.dry(co)
        self.assertEqual(r.returncode, 0, r.stderr)
        plan = "\n".join(self.plan_lines(r))
        self.assertNotIn(" git ", plan)
        self.assertNotIn("cp -a", plan)
        self.assertIn("chown -R root:root %s/code/.atlas-install-new" % self.tmp, plan)
        self.assertIn("chmod -R go-w %s/code/.atlas-install-new" % self.tmp, plan)

    def test_dry_run_never_lists_ignored_state_and_caches(self):
        for git in (True, False):
            with self.subTest(git=git):
                r = self.dry(self.checkout(git))
                self.assertEqual(r.returncode, 0, r.stderr)
                for bad in PLANTED:
                    self.assertNotIn(bad, r.stdout)

    def test_staging_helper_produces_a_tree_without_ignored_files(self):
        for git in (True, False):
            with self.subTest(git=git):
                co = self.checkout(git)
                dest = Path(tempfile.mkdtemp(dir=self.tmp))
                r = subprocess.run(
                    ["bash", str(co / "install.sh"), "--stage-only", str(dest)],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertTrue((dest / "atlas" / "atlas.py").is_file())
                self.assertTrue((dest / "examples" / "sentinel.env").is_file())  # product .env stays
                self.assertTrue((dest / "examples" / "known-ips.txt").is_file())  # only atlas/ state is excluded
                self.assertTrue(os.access(dest / "atlas" / "patrol.sh", os.X_OK))
                for bad in (
                    "atlas/events.jsonl",
                    "atlas/runtime",
                    "atlas/__pycache__",
                    "atlas/sentinel.env",
                    "atlas/known-ips.txt",
                ):
                    self.assertFalse((dest / bad).exists(), bad)
                self.assertTrue((dest / "atlas" / "pauses" / "README.md").is_file())

    def test_uncommitted_changes_are_reported_not_installed(self):
        co = self.checkout(git=True)
        (co / "README.md").write_text("changed\n")
        r = self.dry(co)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stderr, r"uncommitted changes in .*README\.md.* are not installed")

    def test_in_place_install_warns_about_files_the_agent_could_rewrite(self):
        co = self.checkout(git=True)  # files belong to the current non-root user
        r = self.dry(co, code=co)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stderr, r"not owned by root or writable")
        self.assertIn("chown -R root:root", r.stderr)
        self.assertIn("chmod -R go-w", r.stderr)
        named = re.findall(r"^  %s/\S+$" % re.escape(str(co)), r.stderr, re.M)
        self.assertEqual(len(named), 3, r.stderr)

    def test_r3_f5_in_place_code_owned_by_a_non_root_account_gets_no_revive_units(self):
        """Codex r3 F5: the root revive unit must never run a checkout a non-root account owns."""
        co = self.checkout(git=True)  # owned by the current non-root user
        sysd = self.tmp / "systemd"
        sysd.mkdir()
        r = subprocess.run(
            [
                "bash",
                str(co / "install.sh"),
                "--dry-run",
                "--code",
                str(co),
                "--state",
                str(self.state),
                "--user",
                "atlas-test-nobody",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env={**os.environ, "ATLAS_SYSTEMD_DIR": str(sysd)},
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("atlas-resident-revive", r.stdout)
        self.assertNotIn("resident revive timer not enabled", r.stdout)
        self.assertRegex(r.stderr, r"revive units not installed")
        self.assertIn("separate root-owned --code", r.stderr)
        self.assertIn("sentinel-escalation.timer", r.stdout)  # everything else is unchanged
        # an upgrade over existing revive unit files removes them, so a stale root unit never points at that tree
        for n in ("atlas-resident-revive.service", "atlas-resident-revive.timer"):
            (sysd / n).write_text("[Unit]\n")
        r = subprocess.run(
            [
                "bash",
                str(co / "install.sh"),
                "--dry-run",
                "--code",
                str(co),
                "--state",
                str(self.state),
                "--user",
                "atlas-test-nobody",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env={**os.environ, "ATLAS_SYSTEMD_DIR": str(sysd)},
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(
            "[dry-run] systemctl disable --now atlas-resident-revive.timer atlas-resident-revive.service", r.stdout
        )
        self.assertIn(
            "[dry-run] rm -f %s/atlas-resident-revive.service %s/atlas-resident-revive.timer" % (sysd, sysd), r.stdout
        )
        self.assertNotIn("install -m 0644", "\n".join(ln for ln in r.stdout.splitlines() if "revive" in ln))

    def test_r3_f5_a_copied_install_still_gets_the_revive_units(self):
        co = self.checkout(git=True)
        r = self.dry(co)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[dry-run] render %s/code/sentinel/units/atlas-resident-revive.service" % self.tmp, r.stdout)
        self.assertNotIn("revive units not installed", r.stderr)

    # --- fix round 1: C-F1, S-F1, S-F2, S-F4 ------------------------------------------------------------

    def test_templates_are_read_from_the_installed_code_dir(self):
        """C-F1: after the swap every template comes from $CODE, so uncommitted checkout edits are never rendered."""
        for git in (True, False):
            with self.subTest(git=git):
                co = self.checkout(git)
                r = self.dry(
                    co,
                    "--with-apache",
                    "--resident-user",
                    "res",
                    "--permission-mode",
                    "default",
                    "--install-cron",
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                code = "%s/code" % self.tmp
                plan = "\n".join(ln for ln in self.plan_lines(r) if " archive " not in ln and "filtered_copy" not in ln)
                self.assertEqual(plan.count("%s/sentinel/units" % co), 0, plan)
                self.assertNotIn(str(co) + "/", plan)
                for rel in (
                    "sentinel/units/sentinel-stream.service",
                    "examples/sudoers.d/atlas",
                    "sentinel/units/crontab.example",
                    "examples/systemd/atlas-resident.service",
                    "examples/resident/resident.env",
                    "sentinel/apache/sentinel-sensitive.conf",
                ):
                    self.assertIn("%s/%s" % (code, rel), plan, rel)

    def plant_fsmonitor(self, co):
        pwned = self.tmp / "PWNED"
        subprocess.run(
            [
                "git",
                "-C",
                str(co),
                "config",
                "core.fsmonitor",
                "touch %s; echo" % pwned,
            ],
            check=True,
        )
        (co / "README.md").write_text("dirty\n")
        return pwned

    def test_planted_fsmonitor_never_runs_in_the_uncommitted_warning(self):
        """S-F1 (layer 1): git runs with core.fsmonitor=false, so a planted command does not execute."""
        co = self.checkout(git=True)
        pwned = self.plant_fsmonitor(co)
        r = self.dry(co)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(pwned.exists(), "git ran the repo's core.fsmonitor")
        self.assertRegex(r.stderr, r"uncommitted changes in .*README\.md")

    def test_planted_fsmonitor_never_runs_in_the_staging_helper(self):
        co = self.checkout(git=True)
        pwned = self.plant_fsmonitor(co)
        dest = Path(tempfile.mkdtemp(dir=self.tmp))
        r = subprocess.run(
            ["bash", str(co / "install.sh"), "--stage-only", str(dest)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(pwned.exists(), "git ran the repo's core.fsmonitor")

    def test_git_runs_as_the_checkout_owner_when_root(self):
        """S-F1 (layer 2): as root, git runs as the owner of the checkout (a faked EUID 0 in the dry run)."""
        co = self.checkout(git=True)
        owner = pwd.getpwuid(os.getuid()).pw_name
        env = dict(os.environ, ATLAS_INSTALL_FAKE_ROOT="1")
        r = subprocess.run(
            [
                "bash",
                str(co / "install.sh"),
                "--dry-run",
                "--code",
                str(self.tmp / "code"),
                "--state",
                str(self.state),
                "--user",
                "atlas-test-nobody",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        arch = next(ln for ln in self.plan_lines(r) if " archive " in ln)
        self.assertIn("runuser -u %s -- env" % owner, arch)
        self.assertIn(
            "GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_OPTIONAL_LOCKS=0",
            arch,
        )
        self.assertIn("-c core.fsmonitor=false -c core.hooksPath=/dev/null", arch)
        # without the hook (a normal user) there is no runuser prefix
        self.assertNotIn(
            "runuser",
            next(ln for ln in self.plan_lines(self.dry(co)) if " archive " in ln),
        )

    def test_git_checkout_that_cannot_be_read_as_its_owner_is_refused(self):
        """Fix round 2 F3: no runuser/setpriv in a git checkout: die, never fall back to the working tree."""
        co = self.checkout(git=True)
        # the installer appends /usr/sbin to PATH, so the dry run hides runuser and setpriv by a test hook
        env = dict(os.environ, ATLAS_INSTALL_FAKE_ROOT="1", ATLAS_INSTALL_HIDE_PRIVDROP="1")
        r = subprocess.run(
            [
                "bash",
                str(co / "install.sh"),
                "--dry-run",
                "--code",
                str(self.tmp / "code"),
                "--state",
                str(self.state),
                "--user",
                "atlas-test-nobody",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("util-linux", r.stderr)
        self.assertNotIn("filtered copy", r.stdout)

    def test_unreadable_git_checkout_is_refused_not_copied(self):
        """B-AM-5 (D-AM-25): a tree with .git that git cannot read is refused at code-stage, never filtered-copied."""
        co = self.checkout(git=True)
        (co / ".git" / "HEAD").write_text("garbage\n")
        r = self.dry(co)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertRegex(
            r.stderr, r"(?m)^install: step code-stage failed \(exit 1\); changed so far: nothing \(dry run\)$"
        )
        self.assertNotIn("filtered_copy", r.stdout)

    def test_staging_mode_is_said(self):
        self.assertIn("staging: git archive HEAD", self.dry(self.checkout(git=True)).stdout)
        self.assertIn(
            "staging: filtered copy of the working tree (no git checkout here)",
            self.dry(self.checkout(git=False)).stdout,
        )

    def test_staged_symlinks_are_refused(self):
        """S-F2: the product has no symlinks; a staged one is refused and named."""
        for git in (True, False):
            with self.subTest(git=git):
                co = self.checkout(git)
                (co / "atlas" / "evil-link").symlink_to("/tmp")
                if git:
                    g = [
                        "git",
                        "-c",
                        "user.name=t",
                        "-c",
                        "user.email=t@example.com",
                        "-c",
                        "commit.gpgsign=false",
                        "-C",
                        str(co),
                    ]
                    subprocess.run([*g, "add", "-f", "atlas/evil-link"], check=True)
                    subprocess.run([*g, "commit", "-q", "-m", "link"], check=True)
                dest = Path(tempfile.mkdtemp(dir=self.tmp))
                r = subprocess.run(
                    ["bash", str(co / "install.sh"), "--stage-only", str(dest)],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("atlas/evil-link", r.stderr)

    def test_stage_only_needs_an_empty_directory_of_the_caller(self):
        co = self.checkout(git=True)
        dest = Path(tempfile.mkdtemp(dir=self.tmp))
        (dest / "x").write_text("x")
        r = subprocess.run(
            ["bash", str(co / "install.sh"), "--stage-only", str(dest)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("empty", r.stderr)

    def assert_state_refused(self, state):
        r = self.dry(ROOT, state=state)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("[dry-run]", r.stdout)
        return r

    def test_system_directories_are_refused_as_state(self):
        for d in (
            "/etc",
            "/usr",
            "/var/lib",
            "/",
            "/var",
            "/home",
            "/tmp",
            "/opt",
            "/srv",
            "/root",
            "/boot",
        ):
            with self.subTest(state=d):
                self.assert_state_refused(d)

    def test_non_empty_foreign_state_without_sentinel_env_is_refused(self):
        self.state.mkdir()
        (self.state / "something").write_text("x")
        r = self.assert_state_refused(self.state)
        self.assertIn("state", r.stderr)

    def test_foreign_state_with_only_a_baseline_is_refused(self):
        """Fix round 2 F2 (D-AM-9): only sentinel.env marks an upgrade target of a foreign-owned dir."""
        self.state.mkdir()
        for f in ("baseline.json", "known-ips.txt", "http-expected.json"):
            (self.state / f).write_text("{}")
        self.assert_state_refused(self.state)

    def test_state_with_sentinel_env_is_accepted(self):
        self.state.mkdir()
        (self.state / "sentinel.env").write_text("")
        (self.state / "something").write_text("x")
        r = self.dry(ROOT)
        self.assertEqual(r.returncode, 0, r.stderr)

    def purge(self, state):
        return subprocess.run(
            ["bash", str(UNINSTALL), "--dry-run", "--purge", "--state", str(state)],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_purge_refuses_a_state_dir_without_sentinel_env(self):
        self.state.mkdir()
        (self.state / "precious").write_text("x")
        r = self.purge(self.state)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("[dry-run]", r.stdout)
        self.assertTrue((self.state / "precious").exists())
        for d in ("/etc", "/usr", "/var/lib", "/"):
            self.assertEqual(self.purge(d).returncode, 2, d)

    def test_purge_proceeds_with_sentinel_env(self):
        self.state.mkdir()
        (self.state / "sentinel.env").write_text("")
        r = self.purge(self.state)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("rm -rf --one-file-system %s" % self.state, r.stdout)


class Templates(unittest.TestCase):
    def render(self, path, code="/opt/atlas", state="/var/lib/atlas", user="atlas"):
        return (
            Path(path)
            .read_text()
            .replace("@ATLAS_CODE@", code)
            .replace("@ATLAS_STATE@", state)
            .replace("@ATLAS_USER@", user)
        )

    def test_every_template_renders_completely(self):
        for p in list((ROOT / "sentinel" / "units").iterdir()) + [ROOT / "examples" / "sudoers.d" / "atlas"]:
            self.assertNotIn("@ATLAS_", self.render(p), p.name)

    @unittest.skipUnless(visudo(), "visudo not installed")
    def test_rendered_sudoers_parses(self):
        tmp = Path(tempfile.mkdtemp(prefix="sudoers-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        f = tmp / "atlas"
        f.write_text(self.render(ROOT / "examples" / "sudoers.d" / "atlas"))
        r = subprocess.run([visudo(), "-cf", str(f)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_sudoers_has_no_open_wildcard_and_no_write_command(self):
        text = (ROOT / "examples" / "sudoers.d" / "atlas").read_text()
        rules = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        self.assertNotRegex(rules, r"/\*")  # no "dir/*": it would match ../ and extra arguments
        self.assertNotIn("ALL=(ALL)", rules)
        for bad in (
            "/usr/bin/tee",
            "/usr/bin/rm",
            "/usr/bin/cp",
            "/usr/bin/bash",
            "/usr/bin/sh ",
            "-exec",
            "-delete",
        ):
            self.assertNotIn(bad, rules)


if __name__ == "__main__":
    unittest.main()
