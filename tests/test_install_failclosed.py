#!/usr/bin/env python3
"""install.sh / uninstall.sh fail closed (D-AM-25, A50 IN-5): a failed step stops the install, names the step and lists
what changed; the crontab is never rewritten after a failed read; a staged sudoers file is validated before it is
installed; Apache is checked before and after. No root, no system change: the REAL (non-dry) installer runs against
temp directories with PATH stubs for every system command (`id` fakes uid 0). The stubs log `name argv` to $STUB_LOG."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_install import make_checkout  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

STUB = r"""#!/usr/bin/env bash
# One stub for every system command; behaviour is chosen by the name it is called under.
name=${0##*/}
printf '%s' "$name" >> "$STUB_LOG"; printf ' %s' "$@" >> "$STUB_LOG"; printf '\n' >> "$STUB_LOG"
cnt="$STUB_LOG.count.$name"
n=$(( $(cat "$cnt" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$cnt"
v=STUB_FAIL_$name; spec=${!v:-}          # STUB_FAIL_<name>=<rc>[:<text one argument must contain>]
if [ -n "$spec" ]; then
    rc=${spec%%:*}; pat=''; [[ $spec == *:* ]] && pat=${spec#*:}
    if [ -z "$pat" ] || [[ " $* " == *"$pat"* ]]; then echo "stub $name: failing ($rc)" >&2; exit "$rc"; fi
fi
v=STUB_FAIL_NTH_$name; spec=${!v:-}      # STUB_FAIL_NTH_<name>=<n>:<rc>: the n-th call fails
if [ -n "$spec" ] && [ "$n" = "${spec%%:*}" ]; then echo "stub $name: failing call $n" >&2; exit "${spec#*:}"; fi
case $name in
    id)
        if [ "$#" -eq 1 ] && [ "$1" = -u ]; then echo 0; exit 0; fi
        if [ "$#" -eq 2 ] && { [ "$1" = -u ] || [ "$1" = -gn ]; }; then
            grep -qx -- "$2" "$STUB_USERS" 2>/dev/null || exit 1
            if [ "$1" = -u ]; then echo 4242; else echo "$2"; fi; exit 0
        fi
        exec /usr/bin/id "$@" ;;
    useradd) echo "${@: -1}" >> "$STUB_USERS" ;;
    install)
        a=()
        while [ $# -gt 0 ]; do
            case $1 in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac
        done
        exec /usr/bin/install "${a[@]}" ;;
    runuser)
        while [ $# -gt 0 ] && [ "$1" != -- ]; do shift; done
        shift; exec "$@" ;;
    stat)
        if [ "$1" = -c ] && [ "$2" = %U ]; then
            own=$(/usr/bin/stat -c %U "$3" 2>/dev/null) || exit 1
            [ "$own" = "$(/usr/bin/id -un)" ] && own=$STUB_AUSER
            echo "$own"; exit 0
        fi
        exec /usr/bin/stat "$@" ;;
    systemctl)
        if [ -n "${STUB_TERM_systemctl:-}" ] && [ "$1" = "$STUB_TERM_systemctl" ]; then kill -TERM "$PPID"; fi ;;
    visudo)
        # STUB_TERM_visudo=<signal>: the validation of the STAGED drop-in signals the installer (its parent) first
        if [ -n "${STUB_TERM_visudo:-}" ] && [[ " $* " == *".atlas.new"* ]]; then kill -"$STUB_TERM_visudo" "$PPID"; fi ;;
    crontab)
        if [ "$3" = -l ]; then
            if [ -n "${STUB_CRONTAB_L_AFTER:-}" ] && [ "$n" -gt "$STUB_CRONTAB_L_AFTER" ]; then
                echo 'crontab: Permission denied' >&2; exit 1
            fi
            if [ -n "${STUB_CRONTAB_L:-}" ]; then echo "${STUB_CRONTAB_L#*:}" >&2; exit "${STUB_CRONTAB_L%%:*}"; fi
            [ -e "$STUB_SPOOL" ] || { echo "no crontab for $2" >&2; exit 1; }
            cat "$STUB_SPOOL"
        else
            if [ "$3" = - ]; then cat > "$STUB_SPOOL"; else cp "$3" "$STUB_SPOOL"; fi
        fi ;;
esac
exit 0
"""
STUBS = (
    "id useradd usermod chown install runuser sudo systemctl journalctl ss visudo crontab apache2ctl a2enconf a2disconf stat"
).split()
USER_LINE = "0 1 * * * /bin/true # mine"


class Harness(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="atlas-failclosed-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.stubs = self.tmp / "stubs"
        self.stubs.mkdir()
        (self.stubs / "stub").write_text(STUB)
        for n in STUBS:
            (self.stubs / n).symlink_to("stub")
        (self.stubs / "stub").chmod(0o755)
        self.log = self.tmp / "stub.log"
        self.log.write_text("")
        self.spool = self.tmp / "spool"
        self.users = self.tmp / "users"
        self.users.write_text("")
        for d in ("tmp", "systemd", "sudoers", "apache", "etc", "sites"):
            (self.tmp / d).mkdir()
        self.code, self.state = self.tmp / "opt" / "atlas", self.tmp / "var" / "atlas"

    def env(self, **extra):
        e = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("SENTINEL_", "ATLAS_", "RESIDENT_", "STUB_")) and k != "SSH_CONNECTION"
        }
        e["PATH"] = "%s:%s" % (self.stubs, e.get("PATH", "/usr/bin:/bin"))
        e.update(
            STUB_LOG=str(self.log),
            STUB_SPOOL=str(self.spool),
            STUB_USERS=str(self.users),
            STUB_AUSER="atlas",
            TMPDIR=str(self.tmp / "tmp"),
            ATLAS_SYSTEMD_DIR=str(self.tmp / "systemd"),
            ATLAS_SUDOERS_DIR=str(self.tmp / "sudoers"),
            ATLAS_APACHE_CONF_DIR=str(self.tmp / "apache"),
            ATLAS_ETC_DIR=str(self.tmp / "etc"),
            ATLAS_LEGACY_STATE=str(self.tmp / "no-legacy"),
            HTTP_SITES_DIR=str(self.tmp / "sites"),
        )
        e.update({k: str(v) for k, v in extra.items()})
        return e

    def checkout(self, git=True):
        return make_checkout(Path(tempfile.mkdtemp(dir=self.tmp)), git=git)

    def install(self, *args, repo=None, script="install.sh", env=None, atlas_user=True):
        repo = repo or self.checkout()
        if atlas_user:
            self.users.write_text("atlas\n")
        cmd = ["bash", str(repo / script)]
        if script == "install.sh":
            cmd += ["--code", str(self.code), "--state", str(self.state), "--user", "atlas", "--yes"]
        else:
            cmd += ["--state", str(self.state), "--user", "atlas"]
        return subprocess.run(
            cmd + list(args),
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
            env=self.env(**(env or {})),
        )

    def reset_log(self):
        self.log.write_text("")
        for c in self.tmp.glob("stub.log.count.*"):
            c.unlink()

    def calls(self):
        return self.log.read_text().splitlines()

    def block(self, r):
        """The (step, exit code, changed list) of the one block line on stderr."""
        m = re.findall(r"^install: step ([a-z][a-z-]*) failed \(exit (\d+)\); changed so far: (.+)$", r.stderr, re.M)
        self.assertEqual(len(m), 1, r.stdout + r.stderr)
        return m[0][0], int(m[0][1]), m[0][2]

    def cron_writes(self):
        return [c for c in self.calls() if c.startswith("crontab -u atlas ") and c != "crontab -u atlas -l"]

    def managed(self):
        t = (ROOT / "sentinel/units/crontab.example").read_text()
        out = [ln for ln in t.splitlines() if "atlas-managed" in ln]
        return [ln.replace("@ATLAS_CODE@", str(self.code)).replace("@ATLAS_STATE@", str(self.state)) for ln in out]


class FailClosed(Harness):
    def test_failed_useradd_stops_with_step_name(self):  # acceptance 1
        r = self.install(env={"STUB_FAIL_useradd": "9"}, atlas_user=False)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.block(r), ("user", 9, "nothing"))
        self.assertNotIn("done", r.stdout)
        self.assertFalse([c for c in self.calls() if c.startswith(("install ", "systemctl "))], self.calls())

    def test_failed_daemon_reload_lists_changes_and_enables_nothing(self):  # acceptance 2
        r = self.install(env={"STUB_FAIL_systemctl": "5:daemon-reload"})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        step, rc, changed = self.block(r)
        self.assertEqual((step, rc), ("daemon-reload", 5))
        names = changed.split(", ")
        self.assertEqual(
            [n for n in names if n in ("code-swap", "state-dir", "units")], ["code-swap", "state-dir", "units"]
        )
        self.assertNotIn("stream-start", names)
        self.assertFalse([c for c in self.calls() if c.startswith("systemctl enable")], self.calls())
        self.assertNotIn("done", r.stdout)

    def test_no_crontab_yet_installs_the_lines(self):  # acceptance 3 (regression guard: passes before the change too)
        r = self.install("--install-cron")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.spool.read_text().splitlines(), self.managed())

    def test_crontab_read_failure_never_writes(self):  # acceptance 4
        for knob in ("1:crontab: Permission denied", "127:"):
            with self.subTest(knob=knob):
                self.spool.write_text(USER_LINE + "\n")
                self.reset_log()
                r = self.install("--install-cron", env={"STUB_CRONTAB_L": knob})
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertEqual(self.block(r)[0], "crontab-read")
                self.assertEqual(self.spool.read_text(), USER_LINE + "\n")
                self.assertEqual(self.cron_writes(), [], self.calls())

    def test_crontab_keeps_user_lines_and_replaces_managed_ones(self):  # acceptance 5
        old = ["1 1 * * * old # atlas-managed: stale"]
        self.spool.write_text("\n".join([USER_LINE, *old]) + "\n")
        r = self.install("--install-cron")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        lines = self.spool.read_text().splitlines()
        self.assertEqual(lines.count(USER_LINE), 1)
        self.assertEqual([ln for ln in lines if "atlas-managed" in ln], self.managed())
        # D-AM-25: written from a file, never from a pipeline whose status is lost
        writes = self.cron_writes()
        self.assertEqual(len(writes), 1, self.calls())
        self.assertNotEqual(writes[0], "crontab -u atlas -")
        # a spool that holds only managed lines is fine (grep -v finds nothing to keep: rc 1)
        self.spool.write_text("\n".join(old) + "\n")
        r = self.install("--install-cron")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.spool.read_text().splitlines(), self.managed())

    def test_dry_run_ignores_failing_stubs(self):  # acceptance 6 (guard)
        repo = self.checkout()
        args = ["--dry-run", "--install-cron", "--with-apache"]

        def plan(**env):
            self.reset_log()
            r = self.install(*args, repo=repo, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            lines = [re.sub(r"atlas-install\.\w+", "atlas-install.X", ln) for ln in r.stdout.splitlines()]
            return [ln for ln in lines if ln.startswith("[dry-run]")], self.calls()

        failing = {
            "STUB_FAIL_useradd": "9",
            "STUB_FAIL_systemctl": "5",
            "STUB_FAIL_crontab": "7",
            "STUB_FAIL_apache2ctl": "3",
        }
        p1, c1 = plan(**failing)
        # only read-only probes ran: the fake root makes git run through the runuser stub, and visudo checks a temp file
        self.assertEqual({c.split()[0] for c in c1} - {"id", "stat", "runuser", "visudo"}, set(), c1)
        self.assertTrue(all(c.startswith("visudo -cf") for c in c1 if c.startswith("visudo")), c1)
        self.assertFalse([c for c in c1 if c.startswith("runuser") and " archive " in c], c1)
        self.assertTrue(p1)
        p2, _ = plan()
        self.assertEqual(p1, p2)

    def test_resident_upgrade_command_twice(self):  # acceptance 7
        repo = self.checkout()
        self.spool.write_text(USER_LINE + "\n")
        for i in (1, 2):
            t0 = time.monotonic()
            r = self.install("--with-apache", "--install-cron", repo=repo)
            self.assertEqual(r.returncode, 0, "run %d\n%s%s" % (i, r.stdout, r.stderr))
            self.assertLess(time.monotonic() - t0, 30)
            self.assertIn("==> done", r.stdout)
            self.assertNotIn("failed", r.stderr)
        self.assertEqual(list(self.code.glob(".atlas-install-*")), [])
        self.assertTrue((self.code / "atlas" / "atlas.py").exists())
        self.assertEqual(
            sorted(p.name for p in (self.tmp / "systemd").iterdir()),
            # D-AM-64: the two revive units are installed with the others
            [
                "atlas-resident-revive.service",
                "atlas-resident-revive.timer",
                "sentinel-escalation.service",
                "sentinel-escalation.timer",
                "sentinel-stream.service",
            ],
        )
        sud = self.tmp / "sudoers"
        self.assertEqual(sorted(p.name for p in sud.iterdir()), ["atlas"])
        self.assertEqual((sud / "atlas").stat().st_mode & 0o777, 0o440)
        self.assertTrue((self.tmp / "apache" / "sentinel-sensitive.conf").exists())
        lines = self.spool.read_text().splitlines()
        self.assertEqual(lines.count(USER_LINE), 1)
        self.assertEqual([ln for ln in lines if "atlas-managed" in ln], self.managed())
        # D-AM-25: the sudoers drop-in is staged, validated and renamed
        self.assertTrue([c for c in self.calls() if c.startswith("visudo -cf") and c.endswith(".atlas.new")])

    def test_staged_sudoers_that_fails_validation_is_never_installed(self):  # acceptance 8
        target = self.tmp / "sudoers" / "atlas"
        target.write_text("# known bytes\n")
        r = self.install(env={"STUB_FAIL_visudo": "1:.atlas.new"})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.block(r)[0], "sudoers-validate")
        self.assertEqual(target.read_text(), "# known bytes\n")
        self.assertFalse((self.tmp / "sudoers" / ".atlas.new").exists())

    def test_signal_in_the_staging_window_removes_the_staged_file(self):  # B-AM-7 (D-AM-40)
        for sig in ("TERM", "INT"):
            with self.subTest(sig=sig):
                target = self.tmp / "sudoers" / "atlas"
                target.write_text("# known bytes\n")
                r = self.install(env={"STUB_TERM_visudo": sig})
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.block(r)  # the one block line (a check is no act: the step reads between-steps)
                self.assertIn("interrupted by a signal", r.stderr)
                self.assertFalse((self.tmp / "sudoers" / ".atlas.new").exists())
                self.assertEqual(target.read_text(), "# known bytes\n")

    def test_configtest_failure_disables_the_snippet(self):  # acceptance 9
        r = self.install("--with-apache", env={"STUB_FAIL_NTH_apache2ctl": "2:1"})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("a2disconf -q sentinel-sensitive", self.calls())
        self.assertNotIn("systemctl reload apache2", self.calls())
        self.assertEqual(self.block(r)[0], "apache-configtest")
        self.reset_log()
        (self.tmp / "apache" / "sentinel-sensitive.conf").unlink(missing_ok=True)
        r = self.install("--with-apache", env={"STUB_FAIL_NTH_apache2ctl": "1:1"})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.block(r), ("apache-precheck", 1, "nothing"))

    def test_missing_unit_template_stops_before_installing_units(self):  # acceptance 10
        repo = self.checkout(git=False)
        (repo / "sentinel/units/sentinel-stream.service").unlink()
        r = self.install(repo=repo)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.block(r)[0], "units-render")
        self.assertEqual(list((self.tmp / "systemd").iterdir()), [])

    def test_signal_mid_step_prints_the_block(self):  # acceptance 11
        r = self.install(env={"STUB_TERM_systemctl": "daemon-reload"})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.block(r)[0], "daemon-reload")
        self.assertIn("interrupted by a signal", r.stderr)

    def test_uninstall_crontab_read_failure_never_writes(self):  # acceptance 15
        before = "\n".join([USER_LINE, *self.managed()]) + "\n"
        # a read that fails: the crontab is left byte-identical, nothing is written, and there is no "done"
        self.spool.write_text(before)
        r = self.install(script="uninstall.sh", env={"STUB_CRONTAB_L": "1:crontab: Permission denied"})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.spool.read_text(), before)
        self.assertEqual(self.cron_writes(), [], self.calls())
        self.assertNotIn("==> done", r.stdout)
        # D-AM-25: the crontab is read once; a second read that fails (the old pipeline wiped the spool) cannot matter
        self.reset_log()
        r = self.install(script="uninstall.sh", env={"STUB_CRONTAB_L_AFTER": "1"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.spool.read_text(), USER_LINE + "\n")
        self.assertEqual(self.calls().count("crontab -u atlas -l"), 1)
        self.assertNotEqual(self.cron_writes(), ["crontab -u atlas -"])
        # no crontab at all: nothing to remove, nothing written
        self.reset_log()
        self.spool.unlink()
        r = self.install(script="uninstall.sh")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.cron_writes(), [])


if __name__ == "__main__":
    unittest.main()
