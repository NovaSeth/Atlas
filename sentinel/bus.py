#!/usr/bin/env python3
"""Sentinel event bus: one JSON object per line in atlas/events.jsonl (stdlib only, no LLM).

    bus.py emit --json '<event>'                      exit 0 ok, 2 invalid
    bus.py follow --min-severity alert --dedup-seconds 3600 [--from-end] [--redact-untrusted] [--max-per-hour N]
                  [--seen-file F] [--mark-file F]
    bus.py replay <bus-file> <offset> <inode> <seen-file> [--redact-untrusted]

Every path is overridable by env (tests never touch production):
    SENTINEL_ATLAS (dir), SENTINEL_BUS, SENTINEL_BUS_LOCK, SENTINEL_BUS_MAX_BYTES
"""

import argparse
import fcntl
import hashlib
import itertools
import json
import math
import os
import re
import stat
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

SEVERITIES = ["info", "warning", "alert", "critical"]
CONFIDENCES = ["measured", "inferred", "unknown"]
REQUIRED = ["sensor", "severity", "confidence", "what", "fingerprint"]
KEEP = 3  # rotated generations: events.jsonl.1 .. .3 (about 20 MB worst case on a small disk)
# 5 MB: ~20k events of ~250 B - days of history for the resident, bounded disk use.
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
FOLLOW_POLL = 0.5  # seconds; a tail-like poll, never a busy loop (1 vCPU host, G8)

# A fingerprint identifies WHAT happened, never WHEN: a timestamp in it would make every
# repeat a new fingerprint and defeat dedup. Patterns: ISO date, HH:MM, 10-13 digit epoch.
# The epoch pattern is bounded by non-hex characters, not non-digits: a sha prefix such as
# "224e3684913817bd" holds 10 consecutive digits and is not a timestamp (seen in production).
_TS_PATTERNS = [
    re.compile(r"\d{4}-\d{2}-\d{2}"),
    re.compile(r"(?<!\d)\d{1,2}:\d{2}(?::\d{2})?(?!\d)"),
    re.compile(r"(?<![0-9a-fA-F])\d{10,13}(?![0-9a-fA-F])"),
]

# Sensors whose `what` text is written by this product, never copied from attacker-controlled input.
# Everything else is shown to the agent by identifier only when redaction is on (audit 3).
# resident.revived: its text is built by escalation.sh from fields it validated (unit name, minutes, result), never copied.
TRUSTED_TEXT_SENSORS = frozenset(
    {"atlas.patrol", "systemd.unit-failed", "stream.source-unreadable", "sentinel.wake-limit", "resident.revived"}
)
SENSOR_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
DEFAULT_WAKE_MAX_PER_HOUR = 12


def atlas_dir():
    return Path(os.environ.get("SENTINEL_ATLAS") or Path(__file__).resolve().parent.parent / "atlas")


def runtime_dir():
    """Runtime state (stream heartbeat, router dedup, escalation log, notifier outbox)."""
    return Path(os.environ.get("SENTINEL_STATE_DIR") or atlas_dir() / "runtime")


class UnsafeStateDir(Exception):
    """The runtime directory cannot be trusted; `.code` says why."""

    def __init__(self, code, path):
        super().__init__("%s: %s" % (path, code))
        self.code = code
        self.path = str(path)


def ensure_private_dir(path):
    """Return `path` as a directory owned by this user, not a symlink and not group/other-writable.
    A missing directory is created 0750 (its parent must exist). Anything else raises UnsafeStateDir."""
    path = Path(path)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        try:
            os.mkdir(path, 0o750)
            os.chmod(path, 0o750)
        except OSError as e:
            raise UnsafeStateDir("cannot-create", path) from e
        st = os.lstat(path)
    except OSError as e:
        raise UnsafeStateDir("cannot-create", path) from e
    if stat.S_ISLNK(st.st_mode):
        raise UnsafeStateDir("symlink", path)
    if not stat.S_ISDIR(st.st_mode):
        raise UnsafeStateDir("not-a-directory", path)
    if st.st_uid != os.geteuid():
        raise UnsafeStateDir("foreign-owner", path)
    if st.st_mode & 0o022:
        raise UnsafeStateDir("group-or-other-writable", path)
    return path


def bus_path():
    return Path(os.environ.get("SENTINEL_BUS") or atlas_dir() / "events.jsonl")


def lock_path():
    return Path(os.environ.get("SENTINEL_BUS_LOCK") or atlas_dir() / "events.lock")


def max_bytes():
    return int(os.environ.get("SENTINEL_BUS_MAX_BYTES") or DEFAULT_MAX_BYTES)


def sanitize_fp(text):
    """Make a string safe as a fingerprint fragment (replace timestamp-looking parts)."""
    for pat in _TS_PATTERNS:
        text = pat.sub("N", text)
    return text


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def validate(ev):
    """Return a list of problems (empty = valid)."""
    if not isinstance(ev, dict):
        return ["event is not a JSON object"]
    errs = []
    for k in REQUIRED:
        if not isinstance(ev.get(k), str) or not ev[k].strip():
            errs.append("missing or empty key: %s" % k)
    if ev.get("severity") not in SEVERITIES:
        errs.append("severity must be one of %s" % SEVERITIES)
    if ev.get("confidence") not in CONFIDENCES:
        errs.append("confidence must be one of %s" % CONFIDENCES)
    fp = ev.get("fingerprint")
    if isinstance(fp, str) and any(p.search(fp) for p in _TS_PATTERNS):
        errs.append("fingerprint contains a timestamp-looking fragment")
    if isinstance(fp, str) and _CONTROL.search(fp):  # a trusted sensor's fingerprint is a seen-file key (one line)
        errs.append("fingerprint contains a control character")
    if "evidence" in ev and not isinstance(ev["evidence"], dict):
        errs.append("evidence must be an object")
    # The optional sentence for the human is `message`. Its old name `message_pl` is still accepted
    # for one release (events from an older patrol or sensor); drop it in the release after that.
    for k in ("message", "message_pl"):
        if k in ev and not isinstance(ev[k], str):
            errs.append("%s must be a string" % k)
    return errs


def now_iso():
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rotate(path):
    # rename (not copytruncate): a follower holding the old inode drains it completely.
    for i in range(KEEP, 1, -1):
        src = Path("%s.%d" % (path, i - 1))
        if src.exists():
            os.replace(src, "%s.%d" % (path, i))
    os.replace(path, "%s.1" % path)


def emit(event, path=None):
    """Validate and append one event under flock. Raises ValueError when invalid."""
    ev = dict(event)
    ev.setdefault("ts", now_iso())
    errs = validate(ev)
    if errs:
        raise ValueError("; ".join(errs))
    path = Path(path) if path else bus_path()
    lock = lock_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    line = (json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    with open(lock, "a") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        try:
            if path.exists() and path.stat().st_size >= max_bytes():
                _rotate(path)
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            try:
                os.write(fd, line)  # one write() of one line: never interleaved
            finally:
                os.close(fd)
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)
    return ev


def _parse(line):
    try:
        ev = json.loads(line)
    except ValueError:
        return None
    return ev if isinstance(ev, dict) else None


def _event_epoch(ev):
    """Epoch seconds of a valid event's `ts` (UTC), or None when it is missing or not in the bus format."""
    try:
        return datetime.strptime(ev["ts"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp()
    except (KeyError, TypeError, ValueError):
        return None


def scan_recent(now, window_s, line_filter=None, paths=None):
    """Valid events whose `ts` lies in [now - window_s, now + 300] from the live file and its rotated
    generations (.1 .. .KEEP), oldest first, deduplicated by (ts, fingerprint, what). `line_filter` is a compiled
    regex tested on the raw line BEFORE json.loads (a 20 MB bus is mostly info lines: they are never parsed).
    A missing generation is skipped; any other OSError propagates, so a failed read is not an empty bus."""
    if paths is None:
        base = bus_path()
        paths = [base] + [Path("%s.%d" % (base, n)) for n in range(1, KEEP + 1)]
    found = {}
    for path in paths:
        try:
            src = open(path, encoding="utf-8", errors="replace")
        except FileNotFoundError:
            continue
        with src:
            for line in src:
                if line_filter is not None and not line_filter.search(line):
                    continue
                ev = _parse(line)
                if ev is None or validate(ev):
                    continue
                stamp = _event_epoch(ev)
                if stamp is None or not now - window_s <= stamp <= now + 300:
                    continue
                found.setdefault((ev["ts"], ev["fingerprint"], ev["what"]), ev)
    return sorted(found.values(), key=lambda e: e["ts"])


class _Reader:
    """Reads complete lines from one open file, keeping a partial tail in a buffer."""

    def __init__(self, f):
        self.f, self.buf = f, b""
        self.pos = f.tell()  # file offset of the first byte of buf: everything before it was handed out
        self.ino = os.fstat(f.fileno()).st_ino
        self.ends = []  # after lines(): the offset just past each returned line

    def lines(self):
        chunk = self.f.read()
        if chunk:
            self.buf += chunk
        out, self.ends = [], []
        while b"\n" in self.buf:
            raw, self.buf = self.buf.split(b"\n", 1)
            self.pos += len(raw) + 1
            if raw.strip():
                out.append(raw.decode("utf-8", "replace"))
                self.ends.append(self.pos)
        return out


def _open(path):
    try:
        return open(path, "rb")
    except FileNotFoundError:
        return None


def _drain_rotated(rd, path, mine):
    """Generator: the file under `path` was rotated away from reader `rd` (whose inode stat is `mine`).
    Yield what was written to the old inode before the rename, then every newer rotated generation,
    oldest first; closes the old file. A generation that fell off the end is not guessed at."""
    for line in rd.lines():
        ev = _parse(line)
        if ev:
            yield ev
    newer = []
    for i in range(1, KEEP + 1):
        rp = Path("%s.%d" % (path, i))
        try:
            st = os.stat(rp)
        except FileNotFoundError:
            continue
        if (st.st_ino, st.st_dev) == (mine.st_ino, mine.st_dev):
            break
        newer.append(rp)
    else:
        newer = []  # our generation fell off the end: do not guess, resume at the live file
    rd.f.close()
    for rp in reversed(newer):  # oldest of the newer generations first
        g = _open(rp)
        if g is None:
            continue
        with g:
            for line in _Reader(g).lines():
                ev = _parse(line)
                if ev:
                    yield ev


def _handled_events(rd, on_pos):
    """The new lines of reader `rd` as events; `on_pos(end offset, inode)` runs once the consumer is done with one."""
    for line, end in zip(rd.lines(), rd.ends, strict=True):
        ev = _parse(line)
        if ev:
            yield ev
        if on_pos:
            on_pos(end, rd.ino)


def _wait_for_file(path, stop, poll, on_idle):
    """Wait for the bus file to appear; everything in a file created after we started is new (read from 0)."""
    while not stop():
        if on_idle:
            on_idle()
        time.sleep(poll)
        f = _open(path)
        if f is not None:
            return f
    return None


def follow_events(
    from_end=False,
    stop=lambda: False,
    poll=FOLLOW_POLL,
    path=None,
    on_ready=None,
    on_idle=None,
    on_pos=None,
    start=None,
):
    """Yield parsed events as they are appended, tail -F style across rotation.

    `start`: byte offset to begin at instead of the end (the caller checked it fits this file). `on_pos(offset,
    inode)` is called after the consumer is done with each line of the live file (not during a rotation drain), so
    a saved position never runs ahead of what was handled.

    Rotation is a rename, so we keep reading the old inode to EOF, then read every rotated
    generation that is newer than ours (a second rotation may happen while we lag), then
    switch to the fresh file from offset 0: nothing lost, nothing read twice.
    """
    path = Path(path) if path else bus_path()
    f = _open(path)
    if f is not None and (start is not None or from_end):
        f.seek(start if start is not None else 0, os.SEEK_SET if start is not None else os.SEEK_END)
    if on_ready:
        on_ready()  # positioned: events appended from now on will be seen
    f = f or _wait_for_file(path, stop, poll, on_idle)
    if f is None:
        return
    rd = _Reader(f)
    while not stop():
        if on_idle:
            on_idle()  # once per poll, also when nothing arrives
        yield from _handled_events(rd, on_pos)
        try:
            cur = os.stat(path)
        except FileNotFoundError:
            cur = None
        mine = os.fstat(rd.f.fileno())
        if cur is not None and (cur.st_ino, cur.st_dev) != (mine.st_ino, mine.st_dev):
            yield from _drain_rotated(rd, path, mine)
            rd = _Reader(_open(path) or open(os.devnull, "rb"))
            continue
        if cur is not None and cur.st_size < rd.f.tell():  # truncated in place
            rd.f.seek(0)
            rd.buf, rd.pos = b"", 0
            continue
        time.sleep(poll)
    rd.f.close()


def cmd_emit(args):
    try:
        ev = json.loads(args.json)
    except ValueError as e:
        print("bus emit: invalid JSON: %s" % e, file=sys.stderr)
        return 2
    try:
        emit(ev)
    except ValueError as e:
        print("bus emit: invalid event: %s" % e, file=sys.stderr)
        return 2
    return 0


def fp_digest(fp):
    """12 letters a-p (the first 48 bits of sha256): an identifier that cannot carry text."""
    h = hashlib.sha256(str(fp).encode("utf-8", "replace")).hexdigest()[:12]
    return "".join(chr(ord("a") + int(c, 16)) for c in h)


def _safe_sensor(ev):
    sensor = ev.get("sensor")
    return sensor if isinstance(sensor, str) and SENSOR_NAME.fullmatch(sensor) else "invalid-sensor"


def _untrusted(ev, redact):
    return redact and ev.get("sensor") not in TRUSTED_TEXT_SENSORS


def display_key(ev, redact):
    """The identifier printed in the trailing [..] of a line (and remembered by the session sensor)."""
    if _untrusted(ev, redact):
        return "%s#%s" % (_safe_sensor(ev), fp_digest(ev.get("fingerprint", "")))
    return ev["fingerprint"]


def format_line(ev, redact=False):
    try:
        hhmm = datetime.strptime(ev["ts"], "%Y-%m-%dT%H:%M:%SZ").strftime("%H:%M")
    except (KeyError, ValueError):
        hhmm = "--:--"
    if _untrusted(ev, redact):
        return "%s %s %s: untrusted text not shown, see the bus [%s]" % (
            hhmm,
            ev["severity"].upper(),
            _safe_sensor(ev),
            display_key(ev, True),
        )
    return "%s %s %s: %s [%s]" % (hhmm, ev["severity"].upper(), ev["sensor"], ev["what"], ev["fingerprint"])


def wake_max_per_hour():
    """SENTINEL_WAKE_MAX_PER_HOUR: wake-ups per hour (0 = no limit). Unset or invalid: 12."""
    try:
        n = int(os.environ.get("SENTINEL_WAKE_MAX_PER_HOUR") or DEFAULT_WAKE_MAX_PER_HOUR)
    except ValueError:
        return DEFAULT_WAKE_MAX_PER_HOUR
    return n if n >= 0 else DEFAULT_WAKE_MAX_PER_HOUR


class WakeLimiter:
    """At most `max_per_hour` admissions per window; the window opens with its first admission.
    `roll()` reports (suppressed count, first suppressed sensor) once a window has closed."""

    def __init__(self, max_per_hour, window_s=3600, clock=time.monotonic):
        self.max, self.window, self.clock = max_per_hour, window_s, clock
        self.start = None
        self.admitted = 0
        self.suppressed = 0
        self.first = ""
        self.summary_sent = False  # a summary for this window was already shown (replay or follower)
        self._closed = None

    def _close_if_over(self):
        now = self.clock()
        if self.start is not None and now - self.start >= self.window:
            if self.suppressed and not self.summary_sent:
                old = self._closed  # an earlier closed window nobody collected yet: keep its count
                self._closed = (self.suppressed + (old[0] if old else 0), old[1] if old else self.first)
            self.start, self.admitted, self.suppressed, self.first = None, 0, 0, ""
            self.summary_sent = False
        return now

    def admit(self, sensor, critical=False):
        now = self._close_if_over()
        if self.start is None:
            self.start = now
        if self.admitted < self.max:
            self.admitted += 1
            return True
        if critical:
            return True  # D-AM-7: the budget never hides a critical event; it is not a suppressed one either
        if not self.suppressed:
            self.first = sensor
        self.suppressed += 1
        return False

    def roll(self):
        self._close_if_over()
        out, self._closed = self._closed, None
        return out


def _owned_dir(path):
    """True when `path` is a real directory (not a symlink) owned by the effective user."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()


def _make_private_parents(path, home):
    """Create the missing components of `path` below `home` with mode 0700; existing ones are never touched."""
    missing = []
    cur = Path(path)
    while cur != home and not cur.exists() and cur != cur.parent:
        missing.append(cur)
        cur = cur.parent
    for d in reversed(missing[1:]):  # the last one (`path` itself) is made by ensure_private_dir
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass


def wake_state_dir(bus_file=None):
    """Where the session sensor keeps its shared wake budget, in this order:
    1. SENTINEL_STATE_DIR;
    2. `runtime` next to the bus file (= atlas/runtime in production) when this user owns it (or owns the
       bus directory and `runtime` does not exist yet): the sensor runs as the Atlas user;
    3. the resident's own directory ${XDG_STATE_HOME:-$HOME/.local/state}/atlas-resident/wake: the resident
       reads the state directory but does not own it.
    No HOME: None (the budget then lives in memory)."""
    if os.environ.get("SENTINEL_STATE_DIR"):
        return Path(os.environ["SENTINEL_STATE_DIR"])
    base = Path(bus_file).parent if bus_file else atlas_dir()
    rt = base / "runtime"
    if _owned_dir(rt) or (not os.path.lexists(rt) and _owned_dir(base)):
        return rt
    home = os.environ.get("HOME")
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg and os.path.isabs(xdg):
        root = Path(xdg)
    elif home and os.path.isabs(home):
        root = Path(home) / ".local" / "state"
    else:
        return None
    d = root / "atlas-resident" / "wake"
    try:
        _make_private_parents(d, Path(home) if home else Path("/"))
    except OSError:
        pass  # ensure_private_dir reports it and the budget falls back to memory
    return d


class SharedWakeBudget:
    """One wake window per state directory, shared by every follower (restarts included) and by replay.
    The window start (wall clock), the count and the closed-window summary live in `wake-budget.json`,
    updated under a lock with an atomic write. A readable state that is corrupt counts as an hour whose budget
    is already used up (fewer wake-ups, never more). A state directory that cannot be used at all (or cannot be
    saved to) is replaced by an in-memory window with the same limit: events are still limited per hour, never
    hidden only because the state is unusable. Either problem is reported once through `problem`."""

    def __init__(self, max_per_hour, state_dir, window_s=3600, clock=time.time):
        self.max, self.dir, self.window, self.clock = max_per_hour, state_dir, window_s, clock
        self._open = False  # the in-memory window is a fresh one (fail open), not an exhausted hour
        self.problem = ""  # set once when the state is unusable; the caller prints it
        self._reported = False
        self._mem = None  # in-memory fallback state while the file is unusable
        self.deadline = None  # when to look at the shared state next; None = nothing to wait for
        self._known = False  # the deadline was taken from the shared state (or from our own admit)

    def take_problem(self):
        if self.problem and not self._reported:
            self._reported = True
            return self.problem
        return ""

    @staticmethod
    def _int(v, lo, hi):
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            raise ValueError("bad number")
        return v

    def _limiter(self, st):
        lim = WakeLimiter(self.max, self.window, clock=self.clock)
        start = st.get("start")
        if start is not None:
            if (
                isinstance(start, bool)
                or not isinstance(start, (int, float))
                or not math.isfinite(start)
                or start > self.clock() + 3600
            ):
                raise ValueError("bad start")
        lim.start = start
        lim.admitted = self._int(st.get("count", 0), 0, max(self.max, 1) * 10)
        lim.suppressed = self._int(st.get("suppressed", 0), 0, 10**9)
        first = st.get("first", "")
        if not isinstance(first, str) or len(first) > 64:
            raise ValueError("bad first")
        lim.first = first
        sent = st.get("summary_sent", False)
        if not isinstance(sent, bool):
            raise ValueError("bad flag")
        lim.summary_sent = sent
        c = st.get("closed")
        if c is not None:
            if not isinstance(c, list) or len(c) != 2 or not isinstance(c[1], str) or len(c[1]) > 64:
                raise ValueError("bad closed")
            lim._closed = (self._int(c[0], 0, 10**9), c[1])
        return lim

    @staticmethod
    def _dump(lim):
        return {
            "start": lim.start,
            "count": lim.admitted,
            "suppressed": lim.suppressed,
            "first": lim.first,
            "summary_sent": lim.summary_sent,
            "closed": list(lim._closed) if lim._closed else None,
        }

    def _exhausted(self, why):
        if not self.problem:
            self.problem = why
        if self._mem is None:
            self._mem = {
                "start": self.clock(),
                "count": self.max,
                "suppressed": 0,
                "first": "",
                "summary_sent": False,
                "closed": None,
            }
        return self._mem

    def _fail_open(self, why):
        """Shared state unusable: keep a per-process window with the same limit, report once."""
        if not self._open:
            self._open = True
            self._mem = {
                "start": self.clock() if self._mem is None else self._mem.get("start"),
                "count": 0,
                "suppressed": 0,
                "first": "",
                "summary_sent": False,
                "closed": None,
            }
            if not self._reported:
                self.problem = "wake budget state unusable (%s); budget kept in memory" % why
        return self._mem

    def _run(self, op):
        try:
            if self.dir is None:
                raise UnsafeStateDir("no-home", "")
            ensure_private_dir(self.dir)
            with open(self.dir / "wake-budget.lock", "a") as lf:
                fcntl.flock(lf, fcntl.LOCK_EX)
                try:
                    st = json.loads((self.dir / "wake-budget.json").read_text())
                    if not isinstance(st, dict):
                        raise ValueError("not an object")
                    lim = self._limiter(st)
                except FileNotFoundError:
                    st = self._mem or {}
                    lim = self._limiter(st)
                except (OSError, ValueError, TypeError, IndexError, OverflowError) as e:
                    st = None  # rewritten below as an exhausted hour
                    lim = self._limiter(self._exhausted("wake budget state unreadable (%s)" % type(e).__name__))
                result = op(lim)
                new = self._dump(lim)
                self._remember(lim)
                if new != st:  # never rewrite what did not change
                    tmp = self.dir / "wake-budget.json.tmp"
                    tmp.write_text(json.dumps(new))
                    os.replace(tmp, self.dir / "wake-budget.json")
                self._mem = None
                self._open = False
                return result
        except (OSError, UnsafeStateDir) as e:
            lim = self._limiter(self._fail_open(getattr(e, "code", type(e).__name__)))
            result = op(lim)
            self._mem = self._dump(lim)
            self._remember(lim)
            return result

    def _remember(self, lim):
        self._known = True
        if lim._closed:  # a closed window's summary is waiting: look at once
            self.deadline = 0
        else:
            self.deadline = lim.start + self.window if lim.start is not None else None

    def _peek(self):
        """Take the first deadline of a fresh instance from the shared state: one read, no lock, no write.
        A state that cannot be read makes the summary check due at once, so `_run` reports the problem."""
        self._known = True
        try:
            st = json.loads((self.dir / "wake-budget.json").read_text())
            if not isinstance(st, dict):
                raise ValueError("not an object")
            self._remember(self._limiter(st))
        except FileNotFoundError:
            self.deadline = None
        except (OSError, ValueError, TypeError, IndexError, OverflowError):
            self.deadline = 0

    def admit(self, sensor, critical=False):
        return self._run(lambda lim: lim.admit(sensor, critical))

    def roll(self):
        """The closed-window summary (count, first sensor) when one is due, else None; each window's summary
        is handed out once, to whichever process asks first after the window closed. The shared state is read
        once to learn the deadline (a fresh instance) and again only when that deadline has passed."""
        if not self._known:
            self._peek()
        if self.deadline is None or self.clock() < self.deadline:
            return None
        return self._run(lambda lim: lim.roll())

    def claim_summary(self):
        """True for exactly one caller per window with suppressed events, and only once that window has
        closed (the one who may print the summary)."""
        return self.roll() is not None


def _nofollow_append(path):
    """Text file opened for append that is never a symlink (ELOOP = OSError): a state file path must not lead elsewhere."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    return os.fdopen(fd, "a")


def _write_mark(mark_file, text):
    """Write the mark through a fresh O_EXCL temp file and rename it over the mark (a symlink there is replaced,
    never written through; a planted temp name is removed first)."""
    tmp = "%s.tmp" % mark_file
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    if os.path.islink(mark_file):
        os.unlink(tmp)
        raise OSError("mark file is a symlink")
    os.replace(tmp, mark_file)


def _first_line_gen(path):
    """Generation id of a bus file: 16 hex chars of the sha256 of its first complete line; '' when there is none."""
    try:
        with open(path, "rb") as f:
            line = f.readline(65536)
    except OSError:
        return ""
    if not line.endswith(b"\n"):
        return ""
    return hashlib.sha256(line).hexdigest()[:16]


def _parse_mark(text):
    """(offset, inode, size, gen) from a mark's text, or None when damaged. Older marks have 2 or 3 fields
    (size defaults to the offset, gen to '': no first-line check)."""
    f = text.split()
    if len(f) not in (2, 3, 4):
        return None
    try:
        n = [int(x) for x in f[:3]]
    except ValueError:
        return None
    gen = f[3] if len(f) == 4 else ""
    if min(n) < 0 or (gen and not re.fullmatch(r"[0-9a-f]{16}", gen)):
        return None
    return (n[0], n[1], n[2] if len(f) >= 3 else n[0], gen)


class _SensorState:
    """The follower's files for the `--once` sensor (D-AM-7): `--seen-file` ("<epoch> <display key>" lines) and
    `--mark-file` ("<offset> <inode> <size>" of the bus position handled; 2 fields from an older mark are read). A write that fails is said once on stdout and
    the run goes on in memory (D-KR-30)."""

    def __init__(self, seen_file, mark_file):
        self.seen_file, self.mark_file = seen_file, mark_file
        self.failed = False
        self.pending = None  # (offset, inode) not yet saved
        self.saved_at = 0.0
        self.bus = None  # the live bus file, for the size recorded in the mark

    def _fail(self, e):
        if not self.failed:
            self.failed = True
            print("ATLAS SENSOR: sensor state not saved (%s)" % type(e).__name__, flush=True)

    def load_keys(self, ttl):
        """display key -> wall time, for the entries younger than `ttl` seconds."""
        keys, now = {}, time.time()
        try:
            lines = open(self.seen_file).read().splitlines() if self.seen_file else []
        except FileNotFoundError:
            return keys
        except OSError as e:
            self._fail(e)
            return keys
        for ln in lines:
            t, _, key = ln.partition(" ")
            try:
                if key and now - float(t) < ttl:
                    keys[key] = float(t)
            except ValueError:
                continue
        return keys

    def record(self, key, now):
        """Written BEFORE the line is printed: a kill in between must not lose the record."""
        if not self.seen_file:
            return
        try:
            with _nofollow_append(self.seen_file) as s:
                s.write("%d %s\n" % (now, key))
        except OSError as e:
            self._fail(e)

    def _read_mark(self):
        """(offset, inode, size, gen) from the mark file, or None when there is none or it is damaged."""
        try:
            return _parse_mark(open(self.mark_file).read())
        except OSError:
            return None

    def start_offset(self, path):
        """Where the follower starts in the live file `path`: the marked offset when the mark names this file (so
        events between the sensor's replay and this start are read, not skipped; the seen file absorbs the overlap);
        0 when the mark names another file (a rotation: the live file is new, all of it is unread, S-F3: also a
        same-inode file that is smaller than the mark saw); None when there is no usable mark or no live file."""
        mark = self._read_mark()
        if mark is None:
            return None
        off, ino, size, gen = mark
        try:
            st = os.stat(path)
        except OSError:
            return None
        if st.st_ino != ino or st.st_size < max(off, size):
            return 0
        return 0 if gen and _first_line_gen(path) != gen else off

    def backlog(self, path):
        """[(file, offset)] of the rotated generations holding bus lines the mark has not seen (the marked
        generation from its offset, then every newer one), for a live file that is not the marked one."""
        mark = self._read_mark()
        if mark is None or self.start_offset(path) != 0:
            return []
        return [(f, o) for f, o in _replay_sources(path, mark[0], mark[1])[0] if str(f) != str(path)]

    def advance(self, offset, inode):
        self.pending = (offset, inode)
        if time.monotonic() - self.saved_at >= 1.0:  # at most once a second; idle polls save the rest
            self.flush()

    def flush(self):
        if not self.pending or not self.mark_file:
            return
        off, ino = self.pending
        self.pending, self.saved_at = None, time.monotonic()
        size, gen = off, ""
        try:
            st = os.stat(self.bus) if self.bus else None
            if st is not None and st.st_ino == ino:
                size, gen = max(off, st.st_size), _first_line_gen(self.bus)
            _write_mark(self.mark_file, ("%d %d %d %s" % (off, ino, size, gen)).strip() + "\n")
        except OSError as e:
            self._fail(e)


class _Dedup:
    """One display key at most once per `ttl` seconds. Without a state it is the Monitor form's in-process
    fingerprint dedup on the monotonic clock; with one, the keys are the replay's display keys on the wall clock,
    preloaded from and recorded in the seen file, so a re-armed follower does not repeat what a run handled."""

    def __init__(self, ttl, redact, state=None):
        self.ttl, self.redact, self.state = ttl, redact, state
        self.last = state.load_keys(ttl) if state else {}  # key -> time last printed

    def _key(self, ev):
        return display_key(ev, self.redact) if self.state else ev["fingerprint"]

    def is_dup(self, ev):
        """True when the key was recorded less than `ttl` ago. Records nothing."""
        now = time.time() if self.state else time.monotonic()
        key = self._key(ev)
        return key in self.last and now - self.last[key] < self.ttl

    def record(self, ev):
        """Remember the key (the seen file first, when there is one). Called for an event about to be printed."""
        now = time.time() if self.state else time.monotonic()
        key = self._key(ev)
        self.last[key] = now
        if self.state:
            self.state.record(key, now)
        if len(self.last) > 5000:  # bounded memory: drop expired entries
            self.last = {k: v for k, v in self.last.items() if now - v < self.ttl}

    def fresh(self, ev):
        """is_dup + record in one step (no budget between the two)."""
        if self.is_dup(ev):
            return False
        self.record(ev)
        return True


def _backlog_events(sources):
    """Parsed events of the rotated generations the follower's mark had not seen (see _SensorState.backlog)."""
    for fpath, off in sources:
        for ln in _complete_lines(fpath, off):
            ev = _parse(ln)
            if ev:
                yield ev


def cmd_follow(args):
    floor = SEVERITIES.index(args.min_severity)
    limit = wake_max_per_hour() if args.max_per_hour is None else args.max_per_hour
    limiter = SharedWakeBudget(limit, wake_state_dir(bus_path())) if limit > 0 else None
    state = _SensorState(args.seen_file, args.mark_file) if args.seen_file or args.mark_file else None
    dedup = _Dedup(args.dedup_seconds, args.redact_untrusted, state)
    start, backlog = None, []
    if state:
        state.bus = bus_path()
    if state and args.mark_file and args.from_end:
        start, backlog = state.start_offset(state.bus), state.backlog(state.bus)

    def on_idle():
        rolled = limiter.roll() if limiter else None
        problem = limiter.take_problem() if limiter else ""
        if state:
            state.flush()
        if problem:
            print(
                "%s ALERT sentinel.wake-limit: %s; no events shown this hour (limit %d/h), see events.jsonl "
                "[sentinel.wake-limit]" % (datetime.now(UTC).strftime("%H:%M"), problem, limit),
                flush=True,
            )
        if rolled:
            print(
                "%s ALERT sentinel.wake-limit: %d event(s) not shown in the last hour (limit %d/h), see events.jsonl "
                "[sentinel.wake-limit]" % (datetime.now(UTC).strftime("%H:%M"), rolled[0], limit),
                flush=True,
            )

    pos = state.advance if state and args.mark_file else None
    live = follow_events(from_end=args.from_end, on_idle=on_idle, on_pos=pos, start=start)
    for ev in itertools.chain(_backlog_events(backlog), live):
        if validate(ev) or SEVERITIES.index(ev["severity"]) < floor or dedup.is_dup(ev):
            continue
        if limiter and not limiter.admit(ev["sensor"], ev["severity"] == "critical"):
            on_idle()  # a state problem found by this admit is said at once
            continue  # not recorded: a later event of the same key may still be shown
        dedup.record(ev)  # BEFORE the line is printed (D-AM-7)
        on_idle()
        print(format_line(ev, args.redact_untrusted), flush=True)
    return 0


def _replay_seen(seen_file):
    """(display key -> time shown, failure): `failure` is the error class name when the list could not be read."""
    done, failure = {}, ""
    try:
        for ln in open(seen_file).read().splitlines():
            t, _, key = ln.partition(" ")
            done[key] = float(t)
    except (OSError, ValueError) as e:
        failure = type(e).__name__
    return done, failure


def _replay_summary(limiter, limit, state_failure):
    """Print the replay's closing notices (budget problem, unsaved state, suppressed count); returns state_failure."""
    problem = limiter.take_problem() if limiter else ""
    if problem:
        print(
            "%s ALERT sentinel.wake-limit: %s; no events shown this hour (limit %d/h), see events.jsonl "
            "[sentinel.wake-limit]" % (datetime.now(UTC).strftime("%H:%M"), problem, limit),
            flush=True,
        )
    if state_failure:
        print("ATLAS SENSOR: replay state not saved (%s); events may repeat" % state_failure, flush=True)
    rolled = limiter.roll() if limiter else None
    if rolled:  # a window that has closed; one in progress is summed up by whoever runs after it
        print(
            "%s ALERT sentinel.wake-limit: %d more event(s) not shown (limit %d/h), see events.jsonl "
            "[sentinel.wake-limit]" % (datetime.now(UTC).strftime("%H:%M"), rolled[0], limit),
            flush=True,
        )
    return state_failure


ROTATED_PAST_MARK = "ATLAS SENSOR: bus rotated past the mark; events before the rotation were not replayed"


def _replay_sources(path, off, ino):
    """([(file, start offset)], past): the files to replay, oldest first. The mark names an inode: the generation
    (live file, `.1`, `.2`, ...) that still has it is read from the offset, then every newer generation, then the
    live file (D-AM-7: the same chain `_drain_rotated` follows). `past` is True when no generation has that inode:
    the live file is read from 0 and the events written before the rotation are gone. Inode 0 = the bus did not
    exist when the mark was taken: the live file is simply new."""
    path = Path(path)
    gens = [path] + [Path("%s.%d" % (path, i)) for i in range(1, KEEP + 1)]
    inos = []
    for g in gens:
        try:
            inos.append(os.stat(g).st_ino)
        except OSError:
            inos.append(None)
    if ino and ino in inos:
        k = inos.index(ino)
        start = off
        if k == 0 and os.stat(path).st_size < off:
            start = 0  # truncated in place
        return [(gens[k], start)] + [(gens[j], 0) for j in range(k - 1, -1, -1) if inos[j] is not None], False
    if inos[0] is None:
        return [], False
    return [(path, 0)], bool(ino)


def _complete_lines(path, off):
    """The whole lines of `path` from byte `off` on (a partial tail is left for the next run)."""
    try:
        with open(path, "rb") as f:
            f.seek(off)
            data = f.read()
    except OSError:
        return []
    return data[: data.rfind(b"\n") + 1].decode("utf-8", "replace").splitlines()


def _replay_event(ev, args, done, limiter):
    """One replayed event through the follower's filter; returns the failure class of the seen file ('' = ok)."""
    key = display_key(ev, args.redact_untrusted)
    now = time.time()
    if now - done.get(key, 0) < 3600:
        return ""
    if limiter and not limiter.admit(ev["sensor"], ev["severity"] == "critical"):
        return ""  # not recorded: a later event of the same key may still be shown
    done[key] = now
    failure = ""
    try:
        with _nofollow_append(args.seen_file) as s:
            s.write("%d %s\n" % (now, key))
    except OSError as e:
        failure = type(e).__name__
    print(format_line(ev, args.redact_untrusted), flush=True)  # the key is recorded BEFORE the print
    return failure


def cmd_replay(args):
    """Print the bus lines appended since byte offset `offset` (inode `inode` of the file when the follower
    started) through the follower's filter: severity >= alert, one display key at most once an hour (shared with
    the follower via the seen file). A rotation since then is followed through the generations."""
    sources, past = _replay_sources(args.bus_file, args.offset, args.inode)
    if not sources:
        return 0
    if past:
        print(ROTATED_PAST_MARK, flush=True)
    done, state_failure = _replay_seen(args.seen_file)
    limit = wake_max_per_hour()
    limiter = SharedWakeBudget(limit, wake_state_dir(args.bus_file)) if limit > 0 else None
    for fpath, start in sources:
        for ln in _complete_lines(fpath, start):
            ev = _parse(ln)
            if not ev or validate(ev) or ev["severity"] not in ("alert", "critical"):
                continue
            state_failure = _replay_event(ev, args, done, limiter) or state_failure
    state_failure = _replay_summary(limiter, limit, state_failure)
    return 1 if state_failure else 0


def cmd_wake_dir(args):
    """Print the resident wake directory (wake_state_dir) for the sensor's --once state; exit 1 when there is none."""
    d = wake_state_dir(args.bus_file)
    if d is None:
        return 1
    print(d)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("emit")
    e.add_argument("--json", required=True)
    f = sub.add_parser("follow")
    f.add_argument("--min-severity", default="alert", choices=SEVERITIES)
    # 3600 s: the resident is woken at most once per hour per fingerprint (success criterion 3)
    f.add_argument("--dedup-seconds", type=int, default=3600)
    f.add_argument("--from-end", action="store_true")
    f.add_argument("--redact-untrusted", action="store_true")
    f.add_argument("--max-per-hour", type=int, default=None)  # default wake_max_per_hour(); 0 = no limit
    f.add_argument("--seen-file", default=None)  # D-AM-7: dedup across runs, key recorded before the print
    f.add_argument("--mark-file", default=None)  # D-AM-7: "<offset> <inode>" of the bus position handled
    r = sub.add_parser("replay")
    r.add_argument("bus_file")
    r.add_argument("offset", type=int)
    r.add_argument("inode", type=int)
    r.add_argument("seen_file")
    r.add_argument("--redact-untrusted", action="store_true")
    w = sub.add_parser("wake-dir")
    w.add_argument("bus_file", nargs="?")
    args = ap.parse_args(argv)
    try:
        return {"emit": cmd_emit, "follow": cmd_follow, "replay": cmd_replay, "wake-dir": cmd_wake_dir}[args.cmd](args)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
