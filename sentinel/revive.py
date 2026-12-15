#!/usr/bin/env python3
"""Atlas resident revive: restart an ACTIVE resident unit whose session sensor has been absent for a configurable time,
at most once per a configurable interval. Stdlib only, run as `python3 -I` by atlas-resident-revive.service (root).

D-AM-55: a root unit of its own; the atlas account stays read-only (sudoers unchanged).
D-AM-56: the unit to restart is fixed by `--unit` in the root-owned unit file. sentinel.env (atlas-controlled) may only
         switch the feature on and pick timings above hard floors; its unit name must EQUAL --unit. Settings are read
         by an allowlist into a dict, never into the environment, and the unit has no EnvironmentFile=.
D-AM-57: root measures the sensor itself (sentinel/resident-sensor.sh, the file escalation.sh sources too) and keeps its
         own absence clock keyed by the unit's InvocationID. The escalation's marker and flag are never read.
D-AM-58: its own directory (--dir, the unit's StateDirectory) holds the only state it writes; `backoff` is written and
         fsynced BEFORE the restart, so a process that dies midway never repeats a restart within the interval.
D-AM-59: every run prints one journal line and writes `status`; a restart leaves the root-owned `last` stamp, which the
         next escalation run (atlas) validates and turns into a bus event.
D-AM-62: `<state>/pauses/resident-revive` pauses it.

Exit codes: 0 every decision (also a refusal), 1 the restart failed, 2 usage or an unsafe --dir.
"""

import argparse
import errno
import fcntl
import os
import re
import secrets
import stat
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = (
    True  # -I ignores PYTHONDONTWRITEBYTECODE; root must never write __pycache__ into the code dir
)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "atlas"))
import envfile  # noqa: E402  (only envfile.parse is used: never envfile.load, which writes into the environment)

UNIT_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,120}[.]service$")
NUM_RE = re.compile(r"^[0-9]{1,6}$")
INVOCATION_RE = re.compile(r"^[0-9a-f]{32}$")
BOOT_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ABSENT_RE = re.compile(r"^([0-9a-f]{32}) ([0-9]{1,12})$")
EPOCH_RE = re.compile(r"^[0-9]{1,12}$")

# The only keys read from sentinel.env (or the environment).
KEY_UNIT = "SENTINEL_RESIDENT_UNIT"
KEY_AFTER = "SENTINEL_RESIDENT_REVIVE_AFTER"
KEY_INTERVAL = "SENTINEL_RESIDENT_REVIVE_INTERVAL"
KEY_MAX_AGE = "SENTINEL_RESIDENT_SENSOR_MAX_AGE"
ALLOWED_KEYS = (KEY_UNIT, KEY_AFTER, KEY_INTERVAL, KEY_MAX_AGE)

# D-AM-56 floors, enforced in effective_after() and effective_interval(). They hold whatever sentinel.env says, because
# the atlas account can write it: 30 minutes = three timer periods (a working resident re-arms its sensor within
# seconds, so 30 minutes without it is never a normal gap); 60 minutes between restarts keeps the unit's
# StartLimitBurst=5 per hour out of reach and bounds token burn by restarts to 24 a day even with a forged file.
FLOOR_AFTER = 30
FLOOR_INTERVAL = 60
DEFAULT_INTERVAL = "360"
MAX_ENV_FILE = 65536
FUTURE_SLACK = 300  # a backoff stamp further in the future than this is a clock problem, not a young stamp
SHOW_TIMEOUT = 30
MEASURE_TIMEOUT = 60
RESTART_TIMEOUT = 240
DEFAULT_DIR = "/var/lib/atlas-revive"


class Usage(Exception):
    """Exit 2: an unusable --unit or --dir."""


class OwnDir:
    """The root-owned state directory, held as a file descriptor: every access is relative to it."""

    def __init__(self, path):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            try:
                os.mkdir(path, 0o755)  # the parent must exist (systemd's StateDirectory creates it)
            except OSError as e:
                raise Usage("cannot create %s: %s" % (path, e.strerror)) from e
            st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise Usage("%s is not a plain directory" % path)
        try:
            self.fd = os.open(path, flags)
        except OSError as e:
            raise Usage("cannot open %s: %s" % (path, e.strerror)) from e
        st = os.fstat(self.fd)
        if st.st_uid != os.geteuid():
            raise Usage("%s is not owned by this user" % path)
        if st.st_mode & 0o022:
            raise Usage("%s is group- or other-writable" % path)
        self.lock_fd = os.open(
            "lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o644,
            dir_fd=self.fd,
        )
        fcntl.flock(self.lock_fd, fcntl.LOCK_EX)

    def read(self, name, limit=512):
        """The file's text, or None when it is missing, not a regular file, too big or unreadable."""
        try:
            fd = os.open(
                name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=self.fd,
            )
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                return None
            return os.read(fd, limit + 1).decode("utf-8", "replace")
        except OSError:
            return None
        finally:
            os.close(fd)

    def write(self, name, text, durable=False):
        """Temp file (O_EXCL, O_NOFOLLOW, 0644) + fsync + rename: a reader sees the old or the new file, never half."""
        tmp = ".%s.%s" % (name, secrets.token_hex(4))
        fd = os.open(
            tmp,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o644,
            dir_fd=self.fd,
        )
        try:
            try:
                os.fchmod(fd, 0o644)
                os.write(fd, text.encode("ascii"))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.rename(tmp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=self.fd)
            except OSError:
                pass
            raise
        if durable:
            os.fsync(self.fd)

    def exists(self, name):
        try:
            os.lstat(name, dir_fd=self.fd)
        except OSError:
            return False
        return True

    def remove(self, name):
        try:
            os.unlink(name, dir_fd=self.fd)
        except OSError as e:
            if e.errno != errno.ENOENT:
                raise


def read_settings(state):
    """The four allowlisted values. sentinel.env is atlas-writable, so it is opened without following a symlink and
    without blocking on a FIFO, must be a regular file of at most 64 KiB (else it counts as absent = revive off), and
    is parsed, never sourced. The environment wins as everywhere else; it comes from the root-owned unit."""
    values = {}
    try:
        fd = os.open(
            os.path.join(state, "sentinel.env"),
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        )
    except OSError:
        fd = None
    if fd is not None:
        try:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_ENV_FILE:
                data = os.read(fd, MAX_ENV_FILE + 1)
                if len(data) <= MAX_ENV_FILE:
                    parsed = envfile.parse(data.decode("utf-8", "replace"))
                    values = {k: parsed[k] for k in ALLOWED_KEYS if k in parsed}
        except OSError:
            values = {}
        finally:
            os.close(fd)
    for k in ALLOWED_KEYS:
        if k in os.environ:
            values[k] = os.environ[k]
    return values


def effective_after(after, max_age):
    """D-AM-56: max(AFTER, SENSOR_MAX_AGE when it is a valid number > 0, 30)."""
    floor = FLOOR_AFTER
    if max_age is not None and NUM_RE.match(max_age) and int(max_age) > 0:
        floor = max(floor, int(max_age))
    return max(after, floor)


def effective_interval(interval):
    """D-AM-56: max(INTERVAL, 60)."""
    return max(interval, FLOOR_INTERVAL)


def child_env():
    """PATH from our own (root-owned) environment, a fixed locale, the two test roots only when WE were given them.
    Nothing from sentinel.env ever reaches a child."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        "LC_ALL": "C",
    }
    for k in ("SENTINEL_CGROUP_ROOT", "SENTINEL_PROC_ROOT"):
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def run(cmd, timeout):
    """(returncode, stdout text, stderr text); a timeout or a missing program is returncode None."""
    try:
        r = subprocess.run(
            cmd,
            env=child_env(),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError, UnicodeDecodeError):
        return None, "", ""
    return r.returncode, r.stdout, r.stderr


def show_unit(unit):
    rc, out, _ = run(
        [
            "systemctl",
            "show",
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "InvocationID",
            unit,
        ],
        SHOW_TIMEOUT,
    )
    if rc != 0:
        return None
    props = {}
    for line in out.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            props[k] = v
    return props


def measure(code, unit):
    """present | absent | unmeasurable, by the same shell file escalation.sh sources (D-AM-57)."""
    rc, out, _ = run(
        ["bash", os.path.join(code, "sentinel", "resident-sensor.sh"), unit],
        MEASURE_TIMEOUT,
    )
    first = out.splitlines()[0].strip() if out.splitlines() else ""
    if rc != 0:
        return "unmeasurable"
    if first == "absent":
        return "absent"
    if first == "found" or re.match(r"^found [0-9]{1,15}$", first):
        return "present"
    return "unmeasurable"


def clean(text, limit=200):
    return "".join(c for c in text if c.isprintable())[:limit]


def decide(args, od):
    """One decision. Returns (code, detail or None, exit code)."""
    now = int(time.time())
    # 2. settings
    cfg = read_settings(args.state)
    after = cfg.get(KEY_AFTER)
    if after is None or (NUM_RE.match(after) and int(after) == 0):
        return "off", None, 0
    interval = cfg.get(KEY_INTERVAL, DEFAULT_INTERVAL)
    if not NUM_RE.match(after) or not NUM_RE.match(interval):
        return "invalid-setting", None, 0
    after_eff = effective_after(int(after), cfg.get(KEY_MAX_AGE))
    interval_eff = effective_interval(int(interval))
    # 3. the unit
    cfg_unit = cfg.get(KEY_UNIT, "")
    if not cfg_unit:
        return "no-unit", None, 0
    if cfg_unit != args.unit:
        return "unit-mismatch", None, 0
    # 4. switches (any entry by the name counts: a forged one only prevents a restart, the safe direction)
    for path in (
        os.path.join(args.state, "RESIDENT-OFF"),
        os.path.join(args.state, "pauses", "resident-revive"),
    ):
        try:
            os.lstat(path)
        except OSError:
            continue
        return ("resident-off" if path.endswith("RESIDENT-OFF") else "paused"), None, 0
    # 5. the unit must be loaded, active and running, with an invocation id
    props = show_unit(args.unit)
    if props is None:
        od.remove("absent-since")
        return "unmeasurable", None, 0
    if (props.get("LoadState"), props.get("ActiveState"), props.get("SubState")) != (
        "loaded",
        "active",
        "running",
    ):
        od.remove("absent-since")
        return "not-active", None, 0
    inv = props.get("InvocationID", "")
    if not INVOCATION_RE.match(inv):
        return "no-invocation-id", None, 0
    # 6. measure
    state = measure(args.code, args.unit)
    if state == "present":
        od.remove("absent-since")
        return "present", None, 0
    if state == "unmeasurable":
        od.remove("absent-since")
        return "unmeasurable", None, 0
    # 7. our own absence clock, keyed by the invocation (a restarted unit starts again)
    since = None
    m = ABSENT_RE.match((od.read("absent-since", 128) or "").strip())
    if m and m.group(1) == inv and int(m.group(2)) <= now:
        since = int(m.group(2))
    if since is None:
        od.write("absent-since", "%s %d\n" % (inv, now))
        since = now
    absent_s = now - since
    absent_min = min(absent_s // 60, 999999)
    if absent_s < after_eff * 60:
        return "absent", absent_min, 0
    # 8. backoff
    if od.exists("backoff"):  # an unreadable or oversized own file counts as malformed, not as missing
        text = (od.read("backoff", 64) or "").strip()
        if not EPOCH_RE.match(text) or int(text) > now + FUTURE_SLACK:
            od.write("backoff", "%d\n" % now, durable=True)
            return "clock-reset", None, 0
        young = now - int(text)
        if young < interval_eff * 60:
            return (
                "waiting-interval",
                min(-(-(interval_eff * 60 - young) // 60), 999999),
                0,
            )
    # 9. restart: the backoff first (durable), then the stamp, then the one command
    try:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        boot_id = ""
    if not BOOT_ID_RE.match(boot_id):
        return "unmeasurable", None, 0
    rid = secrets.token_hex(8)
    stamp = "v1 %s %d %s %s %d %%s\n" % (rid, now, boot_id, args.unit, absent_min)
    try:
        od.write("backoff", "%d\n" % now, durable=True)
        od.write("last", stamp % "pending", durable=True)
    except OSError as e:
        print(
            "resident-revive: cannot record the restart, not restarting: %s" % clean(e.strerror or ""),
            file=sys.stderr,
        )
        return "restart-failed", None, 1
    rc, _, err = run(["systemctl", "restart", args.unit], RESTART_TIMEOUT)
    ok = rc == 0
    try:
        od.write("last", stamp % ("ok" if ok else "failed"), durable=True)
        od.remove("absent-since")
    except OSError as e:
        print(
            "resident-revive: cannot update the stamp: %s" % clean(e.strerror or ""),
            file=sys.stderr,
        )
    if not ok:
        print(
            "resident-revive: systemctl restart failed (%s): %s"
            % (rc, clean(err.strip().splitlines()[0] if err.strip() else "")),
            file=sys.stderr,
        )
        return "restart-failed", None, 1
    return "revived", None, 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--state", required=True, help="the Atlas state directory (read only)")
    ap.add_argument(
        "--code",
        required=True,
        help="the Atlas code directory (sentinel/resident-sensor.sh)",
    )
    ap.add_argument(
        "--unit",
        required=True,
        help="the resident unit to restart, fixed by the root-owned unit file",
    )
    ap.add_argument(
        "--dir",
        default=None,
        help="own state directory (default $STATE_DIRECTORY, else %s)" % DEFAULT_DIR,
    )
    args = ap.parse_args(argv)
    if not UNIT_RE.match(args.unit) or args.unit.startswith("-"):
        print(
            "resident-revive: --unit must be a unit name ending in .service",
            file=sys.stderr,
        )
        return 2
    path = args.dir or (os.environ.get("STATE_DIRECTORY", "").split(":")[0]) or DEFAULT_DIR
    try:
        od = OwnDir(path)
    except Usage as e:
        print("resident-revive: %s" % e, file=sys.stderr)
        return 2
    code, detail, rc = decide(args, od)
    line = code if detail is None else "%s %d" % (code, detail)
    try:
        od.write("status", "%d %s\n" % (int(time.time()), line))
    except OSError as e:
        print(
            "resident-revive: cannot write status: %s" % clean(e.strerror or ""),
            file=sys.stderr,
        )
    print("resident-revive: %s" % line, flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
