#!/usr/bin/env python3
"""sentinel-stream: streaming sensors + router in one small daemon (stdlib only, no LLM).

Followers (each restarts its source on EOF/error):
  journal  `journalctl -f -o json` -> auth.ssh.accepted-login, auth.sudo.command,
                                      systemd.unit-failed, kernel.oom-kill
  web      `tail -F sentinel-sensitive.log` -> web.sensitive-hit
Every event goes to the bus (bus.py). A router thread follows the bus and calls router.route()
for each event as it lands (the human is notified only for critical + resident absent).
A source unreadable for > UNREADABLE_SECS emits an `alert` event with confidence `unknown`:
a dead follower must never look like silence.

Configuration: $SENTINEL_ATLAS/sentinel.env (loaded at start; the environment wins), notably
SENTINEL_TRUSTED_SUDO_USERS (default "root"), SENTINEL_WEB_LOG, SENTINEL_LANG and the router's
SENTINEL_EMAIL / SENTINEL_NOTIFY_CMD / SENTINEL_RESIDENT_*.
Env overrides (tests and non-production runs): SENTINEL_ATLAS, SENTINEL_KNOWN_IPS,
SENTINEL_STATE_DIR, SENTINEL_JOURNAL_CMD, SENTINEL_WEB_CMD, SENTINEL_UNREADABLE_SECS,
SENTINEL_RESTART_DELAY, SENTINEL_STABLE_SECS, SENTINEL_HEARTBEAT_SECS, SENTINEL_WATCHDOG_SECS,
plus the bus/router variables.
"""

import functools
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "atlas"))
import envfile  # noqa: E402

envfile.load(os.environ.get("SENTINEL_ATLAS") or Path(__file__).resolve().parent.parent / "atlas")
import bus  # noqa: E402
import router  # noqa: E402
from untrusted import clean, quote, suspicious  # noqa: E402

from i18n import t  # noqa: E402

# 60 s heartbeat: escalation treats > 5 min of silence as a problem, so 5 beats may be missed.
DEFAULT_HEARTBEAT_SECS = 60
# 30 s ping with WatchdogSec=120: systemd's advice is to ping at half the timeout or faster.
DEFAULT_WATCHDOG_SECS = 30
# 5 min unreadable: long enough to ride out a logrotate or a journald restart, short enough
# to be noticed the same coffee break.
DEFAULT_UNREADABLE_SECS = 300
# 5 s between restarts of a failing source: no busy loop on a 1 vCPU host.
DEFAULT_RESTART_DELAY = 5.0
# A source that stayed up this long counts as healthy again.
DEFAULT_STABLE_SECS = 10.0
TICK = 1.0
# How long a terminated source process gets to exit before it is killed.
STOP_WAIT_S = 5
# Hex digits of the path digest in the web fingerprint.
PATH_DIGEST_LEN = 12

# Only these journal fields are requested: smaller JSON, less parsing on 1 vCPU.
JOURNAL_FIELDS = "MESSAGE,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,_PID,UNIT,_TRANSPORT,_UID,_EXE,_COMM"
# `+` is journalctl's OR between match groups: the kernel ring, PID 1, sudo and the ssh unit only.
# D-AM-24: Debian names the unit ssh.service, other distributions sshd.service: both are matched.
JOURNAL_CMD = (
    "journalctl -f -o json -n 0 --output-fields="
    + JOURNAL_FIELDS
    + " _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service + SYSLOG_IDENTIFIER=sudo + _PID=1 + _TRANSPORT=kernel"
)
WEB_LOG_DEFAULT = "/var/log/apache2/sentinel-sensitive.log"

# Untrusted text (request paths, user names, command lines, process names) enters `what` and
# `message` through untrusted.quote(), evidence and fingerprints through untrusted.clean():
# printable ASCII, bounded, shown as data. Limits per field:
PATH_LIMIT = 80
USER_LIMIT = 32
COMMAND_WHAT_LIMIT = 120
COMMAND_EVIDENCE_LIMIT = 500
PROCESS_LIMIT = 32
IP_LIMIT = 45  # the longest textual IPv6 address
SUSPECT_SAMPLE = 40
SUSPECT_SENSOR = "input.injection-suspect"
FORGED_SENSOR = "auth.sudo.forged"
LIMITED_SENSORS = frozenset({SUSPECT_SENSOR, FORGED_SENSOR})
FORGED_UID_LIMIT = 12
ATLAS_MEASURE_EXES = frozenset(
    {
        "ss",
        "sha256sum",
        "ls",
        "test",
        "find",
        "certbot",
        "ufw",
        "fail2ban-client",
        "docker",
        "journalctl",
        "cat",
        "ssh-keygen",
        "crontab",
    }
)
METHOD_LIMIT = 16
SSH_METHOD_LIMIT = 32
SUDO_REASON_LIMIT = 80
SUDO_EXE_LIMIT = 64
VHOST_LIMIT = 80
UNIT_WHAT_LIMIT = 200
UNIT_EVIDENCE_LIMIT = 300
KNOWN_METHODS = frozenset(
    (
        "GET",
        "HEAD",
        "POST",
        "PUT",
        "DELETE",
        "OPTIONS",
        "PATCH",
        "TRACE",
        "CONNECT",
        "PROPFIND",
        "PROPPATCH",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
        "REPORT",
        "SEARCH",
    )
)
# Suspect and forged sudo warnings can be attacker-driven, and bus dedup happens only on the
# reading side: without a limit, a scanner could fill the bus. At most one warning per suspect
# fingerprint per 10 minutes and 30 per hour overall; the rest is counted and reported once an hour.
# Primary events are never limited by this.
SUSPECT_PER_FP_SECS = 600
SUSPECT_MAX_PER_HOUR = 30
SUSPECT_WINDOW_SECS = 3600


def trusted_sudo_users():
    """Users whose sudo is routine (info only, never wakes): SENTINEL_TRUSTED_SUDO_USERS, comma or
    space separated, default "root". Agent accounts belong in SENTINEL_AGENT_SUDO_USERS instead."""
    raw = os.environ.get("SENTINEL_TRUSTED_SUDO_USERS")
    raw = "root" if raw is None else raw
    return {u for u in re.split(r"[\s,]+", raw) if u}


def sudo_exes() -> frozenset[str]:
    """Exact trusted executable paths, comma or space separated."""
    return frozenset(x for x in re.split(r"[\s,]+", os.environ.get("SENTINEL_SUDO_EXE", "/usr/bin/sudo")) if x)


def agent_sudo_users() -> set[str]:
    """Accounts whose successful sudo is included in the daily digest."""
    return {u for u in re.split(r"[\s,]+", os.environ.get("SENTINEL_AGENT_SUDO_USERS", "")) if u}


@functools.lru_cache(256)
def _uid_name(uid: str) -> str | None:
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, OverflowError):
        return None


def sudo_sender(entry: dict, user_raw: str) -> str:
    """Validate journald's sender identity before trusting any sudo message fields."""
    if "_EXE" in entry:
        if not isinstance(entry["_EXE"], str) or entry["_EXE"] not in sudo_exes():
            return "exe-mismatch"
        result = "ok"
    else:
        if entry.get("_COMM") != "sudo":
            return "exe-mismatch"
        result = "ok-exe-missing"
    uid = entry.get("_UID")
    if not isinstance(uid, str) or not uid:
        return "uid-missing"
    name = _uid_name(uid)
    if name is None:
        return "uid-unknown"
    if name != user_raw:
        return "uid-mismatch"
    return result


def self_user():
    """The account this daemon runs as (the Atlas user). Its narrowly allowlisted sudo may be Atlas measuring."""
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return ""


def _env_num(name, default, cast=float):
    v = os.environ.get(name)
    return cast(v) if v else default


def known_ips_default():
    return Path(os.environ.get("SENTINEL_KNOWN_IPS") or bus.atlas_dir() / "known-ips.txt")


def load_known_ips(path):
    ips = set()
    try:
        text = Path(path).read_text()
    except OSError:
        return ips  # unreadable list -> every login is unknown -> critical (fail loud, not quiet)
    for line in text.splitlines():
        tok = line.split("#", 1)[0].split()
        if tok:
            ips.add(_norm_ip(tok[0]))
    return ips


def _norm_ip(s):
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return s


def _ev(sensor, severity, what, fingerprint, evidence, command, message=None, confidence="measured"):
    ev = {
        "sensor": sensor,
        "severity": severity,
        "confidence": confidence,
        "what": what,
        "evidence": evidence,
        "command": command,
        "fingerprint": bus.sanitize_fp(fingerprint),
    }
    if message:
        ev["message"] = message
    return ev


class SuspectLimiter:
    """In-process rate limit for suspect and forged sudo events before they reach the bus.
    filter(events) passes every other event unchanged; flush() returns the hourly summary of what was
    suppressed (at most one per window). Thread-safe: the journal and web followers share one."""

    def __init__(
        self,
        per_fp_secs=SUSPECT_PER_FP_SECS,
        max_per_hour=SUSPECT_MAX_PER_HOUR,
        window_secs=SUSPECT_WINDOW_SECS,
        clock=time.monotonic,
    ):
        self.per_fp, self.max, self.window, self.clock = per_fp_secs, max_per_hour, window_secs, clock
        self.lock = threading.Lock()
        self.last = {}  # fingerprint -> time last let through
        self.window_start = None
        self.count = 0
        self.suppressed = 0

    def _roll(self, now):
        """Close the window when it is over; returns the summary event list for it."""
        out = []
        if self.window_start is not None and now - self.window_start >= self.window:
            if self.suppressed:
                out.append(
                    _ev(
                        SUSPECT_SENSOR,
                        "warning",
                        "suspect events suppressed: %d" % self.suppressed,
                        SUSPECT_SENSOR + ":suppressed",
                        {
                            "suppressed": self.suppressed,
                            "window_seconds": int(self.window),
                            "per_fingerprint_seconds": int(self.per_fp),
                            "max_per_window": self.max,
                        },
                        "grep input.injection-suspect <state>/events.jsonl | tail",
                    )
                )
            self.window_start, self.count, self.suppressed = None, 0, 0
            self.last = {fp: t for fp, t in self.last.items() if now - t < self.per_fp}
        return out

    def flush(self):
        with self.lock:
            return self._roll(self.clock())

    def filter(self, events):
        with self.lock:
            now = self.clock()
            out = self._roll(now)
            for ev in events:
                if ev.get("sensor") not in LIMITED_SENSORS:
                    out.append(ev)
                    continue
                fp = ev.get("fingerprint")
                if self.window_start is None:
                    self.window_start = now
                if (fp in self.last and now - self.last[fp] < self.per_fp) or self.count >= self.max:
                    self.suppressed += 1
                    continue
                self.last[fp] = now
                self.count += 1
                out.append(ev)
            return out


def _suspects(sensor, field, raw, source, command):
    """At most one `warning` event when `raw` looks like instructions (untrusted.suspicious). It
    never wakes the session (the session sensor passes alert and above) and never blocks the
    original event: a signal for whoever reads the bus, not a verdict."""
    rules = suspicious(raw)
    if not rules:
        return []
    return [
        _ev(
            SUSPECT_SENSOR,
            "warning",
            "instruction-like text in %s from %s: %s" % (field, source, ",".join(rules)),
            "%s:%s:%s:%s" % (SUSPECT_SENSOR, sensor, field, rules[0]),
            {"field": field, "source": source, "rules": rules, "sample": clean(raw, SUSPECT_SAMPLE)},
            command,
        )
    ]


_SSH_RE = re.compile(r"^Accepted (\S+) for (\S+) from (\S+)")
# sudo >= 1.9 pads the user name with leading spaces ("  ops : PWD=..."); a denied command puts the
# reason first ("ops : command not allowed ; PWD=..."), a successful one starts with KEY=value fields.
_SUDO_RE = re.compile(r"^\s*(\S+)\s+:\s*(.*?)COMMAND=(.*)$")
_SUDO_FIELD = re.compile(r"^[A-Z_]+=")
_FAILED_RE = re.compile(r"^(\S+?): Failed with result")
_OOM_RE = re.compile(r"Out of memory: Killed process (\d+) \((.*?)\)")


def _ssh_event(entry, msg, known_ips_path=None):
    """The accepted-login event(s), or None when `entry` is not an ssh.service/sshd.service "Accepted " line."""
    # D-AM-24: both unit names, the sensor name and fingerprint stay the same
    if not (entry.get("_SYSTEMD_UNIT") in ("ssh.service", "sshd.service") and msg.startswith("Accepted ")):
        return None
    # "Accepted " with the capital A and the space: the log line "...PubkeyAcceptedAlgorithms..."
    # contains "Accepted" too and is not a login (the trap that fooled the first draft).
    m = _SSH_RE.match(msg)
    if not m:
        return []
    method, user_raw, ip_raw = m.groups()
    user, ip, method = clean(user_raw, USER_LIMIT), clean(ip_raw, IP_LIMIT), clean(method, SSH_METHOD_LIMIT)
    known = _norm_ip(ip_raw) in load_known_ips(known_ips_path or known_ips_default())
    fp = "auth.ssh.accepted-login:%s@%s" % (user, ip.replace(":", "_"))
    cmd = "journalctl -u ssh --since -1h | grep 'Accepted '"
    ev = _ev(
        "auth.ssh.accepted-login",
        "info" if known else "critical",
        "SSH login by %s from %s IP %s (%s)"
        % (quote(user_raw, USER_LIMIT), "known" if known else "UNKNOWN", ip, method),
        fp,
        {"user": user, "ip": ip, "method": method, "known_ip": known},
        cmd,
    )
    if not known:
        ev["message"] = t("stream.ssh_unknown", user=quote(user_raw, USER_LIMIT), ip=ip)
    return [ev] + _suspects(ev["sensor"], "user", user_raw, ip, cmd)


def _forged_sudo_event(entry, sender):
    uid = clean(entry.get("_UID", ""), FORGED_UID_LIMIT)
    return [
        _ev(
            FORGED_SENSOR,
            "warning",
            "forged sudo log line rejected (sender uid %s: %s)" % (uid, sender),
            "auth.sudo.forged:uid%s:%s" % (uid, sender),
            {"uid": uid, "reason": sender},
            "journalctl -t sudo --since -1h",
        )
    ]


def _is_atlas_measuring(user_raw, reason, exe, fields):
    """The Atlas user running its allowlisted read-only commands (~300 per patrol): not news."""
    me = self_user()
    cwd = next((f.strip()[4:] for f in fields.split(";") if f.strip().startswith("PWD=")), None)
    return bool(
        not reason
        and user_raw == me
        and me != "root"
        and exe in ATLAS_MEASURE_EXES
        and cwd is not None
        and os.path.realpath(cwd) == os.path.realpath(bus.atlas_dir())
    )


def _sudo_event(entry, msg):
    """The sudo command event(s), or None when `entry` is not a sudo COMMAND= line."""
    if not (entry.get("SYSLOG_IDENTIFIER") == "sudo" and "COMMAND=" in msg):
        return None
    m = _SUDO_RE.match(msg)
    if not m:
        return []
    user_raw, fields, cmd_raw = m.group(1), m.group(2), m.group(3).strip()
    sender = sudo_sender(entry, user_raw)
    if sender not in {"ok", "ok-exe-missing"}:
        return _forged_sudo_event(entry, sender)
    first = fields.split(";", 1)[0].strip()
    reason = clean(first, SUDO_REASON_LIMIT) if first and not _SUDO_FIELD.match(first) else ""
    exe = clean(os.path.basename(cmd_raw.split()[0]) if cmd_raw.split() else "-", SUDO_EXE_LIMIT)
    user = clean(user_raw, USER_LIMIT)
    if _is_atlas_measuring(user_raw, reason, exe, fields):
        return []
    agent = user_raw in agent_sudo_users() and not reason
    trusted = (agent or user_raw in trusted_sudo_users()) and not reason
    what = "sudo by %s%s: %s" % (
        quote(user_raw, USER_LIMIT),
        " (%s)" % reason if reason else "",
        quote(cmd_raw, COMMAND_WHAT_LIMIT),
    )
    evidence = {"user": user, "command": clean(cmd_raw, COMMAND_EVIDENCE_LIMIT)}
    if sender == "ok-exe-missing":
        evidence["exe"] = "missing"
    if agent:
        evidence["digest"] = True
    if reason:
        evidence["reason"] = reason
    hint = "journalctl -t sudo --since -1h"
    ev = _ev(
        "auth.sudo.command",
        "info" if trusted else "alert",
        what,
        "auth.sudo.command:%s:%s" % (user, exe),
        evidence,
        hint,
    )
    if not trusted:
        ev["message"] = t("stream.sudo", user=quote(user_raw, USER_LIMIT), command=quote(cmd_raw, COMMAND_WHAT_LIMIT))
    return [ev] + _suspects(ev["sensor"], "command", cmd_raw, user, hint)


def _unit_failed_event(entry, msg):
    """The unit-failed event, or None when `entry` is not a PID 1 "Failed with result" line."""
    if not (entry.get("_PID") == "1" and "Failed with result" in msg):
        return None
    # PID 1 and unit names come from the system manager (root-defined units), not from a user
    unit = entry.get("UNIT")
    if not isinstance(unit, str):
        m = _FAILED_RE.match(msg)
        unit = m.group(1) if m else "unknown-unit"
    return [
        _ev(
            "systemd.unit-failed",
            "alert",
            "unit %s failed: %s" % (unit, msg[:UNIT_WHAT_LIMIT]),
            "systemd.unit-failed:%s" % unit,
            {"unit": unit, "message": msg[:UNIT_EVIDENCE_LIMIT]},
            "systemctl status --lines=0 --no-pager %s" % shlex.quote(unit),
            message=t("stream.unit_failed", unit=unit),
        )
    ]


def _oom_event(entry, msg):
    """The OOM-kill event(s), or None when `entry` is not a kernel OOM line."""
    if entry.get("_TRANSPORT") != "kernel":
        return None
    m = _OOM_RE.search(msg)
    if not m:
        return None
    # the process name (comm) is chosen by whoever started the process: untrusted
    pid, name_raw = m.groups()
    name = clean(name_raw, PROCESS_LIMIT)
    hint = "journalctl -k --since -1h | grep 'Out of memory'"
    ev = _ev(
        "kernel.oom-kill",
        "alert",
        "OOM killer killed %s (pid %s)" % (quote(name_raw, PROCESS_LIMIT), pid),
        "kernel.oom-kill:%s" % name,
        {"process": name, "pid": pid},
        hint,
        message=t("stream.oom", name=quote(name_raw, PROCESS_LIMIT)),
    )
    return [ev] + _suspects(ev["sensor"], "process", name_raw, "kernel", hint)


def journal_events(entry, known_ips_path=None):
    """Map one journald JSON entry to a list of bus events: [] (nothing), [event], or [event plus
    `input.injection-suspect` warnings]. Trusted fields (_SYSTEMD_UNIT, _PID, _TRANSPORT are set by
    journald, not by the sender) are required, so a user cannot forge an alert by logging a
    lookalike line. The first handler that recognises the entry decides, in this order."""
    msg = entry.get("MESSAGE")
    if not isinstance(msg, str):
        return []
    for handler in (
        lambda: _ssh_event(entry, msg, known_ips_path),
        lambda: _sudo_event(entry, msg),
        lambda: _unit_failed_event(entry, msg),
        lambda: _oom_event(entry, msg),
    ):
        events = handler()
        if events is not None:
            return events
    return []


def classify_journal(entry, known_ips_path=None):
    """The primary event for one journald entry, or None (journal_events without the suspects)."""
    evs = journal_events(entry, known_ips_path)
    return evs[0] if evs else None


# [content type,] status, bytes, then the request: works with or without the leading "ts vhost ip" fields.
# The quoted content-type field sits before the status; lines in the older format (without it) still parse.
_WEB_RE = re.compile(r'(?:^|\s)(?:"((?:[^"\\]|\\.){0,200})" )?(\d{3}) (\d+) "([A-Z]+) (\S+)[^"]*"\s*$')
# Paths whose normal answer is an HTML page: a text/html reply there is no sign of a fallback.
# A directory listing (path ending in `/`) and a `.git` directory are served as HTML when they leak.
_HTML_BY_NATURE_RE = re.compile(r"/phpinfo\.php|/server-status|/\.git$|/$", re.IGNORECASE)
# D-AM-5: same-size memory per vhost, in memory only (never a file, never the network).
SIZE_MEMORY_SECS = 24 * 3600
SIZE_MEMORY_MAX_SIZES = 64
SIZE_MEMORY_MAX_VHOSTS = 256
_SIZE_SEEN = {}  # vhost -> {body size -> [last seen, {path: last seen}, at most 2 paths]}, oldest first
_SIZE_LOCK = threading.Lock()


def _norm_path(path):
    """Alias-free form for counting distinct paths: repeated `/` collapsed, `/./` dropped; `..` is left alone."""
    path = re.sub(r"/{2,}", "/", path)
    while "/./" in path:
        path = path.replace("/./", "/")
    return path


def _same_size_fallback(vhost, size, path_c, now):
    """Record one 2xx body size for the vhost; True when this size was seen for 2+ distinct paths (D-AM-5)."""
    with _SIZE_LOCK:
        for v in [v for v, sizes in _SIZE_SEEN.items() if all(now - e[0] > SIZE_MEMORY_SECS for e in sizes.values())]:
            del _SIZE_SEEN[v]
        sizes = _SIZE_SEEN.pop(vhost, {})  # re-inserted below: the dict stays ordered by last use
        for k in [k for k, e in sizes.items() if now - e[0] > SIZE_MEMORY_SECS]:
            del sizes[k]
        entry = sizes.pop(size, None) or [now, {}]
        entry[0] = now
        # each path keeps its own last-seen time: a stale path must not count for the 24 h of a fresh one
        for p in [p for p, t in entry[1].items() if now - t > SIZE_MEMORY_SECS]:
            del entry[1][p]
        key = _norm_path(path_c)
        entry[1].pop(key, None)  # re-inserted: the dict stays ordered by last sighting
        entry[1][key] = now
        while len(entry[1]) > 2:  # two distinct paths are all the rule needs
            del entry[1][next(iter(entry[1]))]
        sizes[size] = entry
        while len(sizes) > SIZE_MEMORY_MAX_SIZES:
            del sizes[next(iter(sizes))]
        _SIZE_SEEN[vhost] = sizes
        while len(_SIZE_SEEN) > SIZE_MEMORY_MAX_VHOSTS:
            del _SIZE_SEEN[next(iter(_SIZE_SEEN))]
        return len(entry[1]) >= 2


def _web_severity(status, nbytes, ctype, path_raw, vhost, path_c, now):
    """(severity, class, fallback) of one hit. A 2xx body is a leak unless it looks like an app fallback page."""
    if not 200 <= status < 300:
        return "info", "other", None
    if nbytes <= 0:  # %B counts the body only: an empty 2xx is a placeholder page
        return "warning", "2xx", None
    # the size is recorded for every 2xx body, whatever the verdict, so a later hit can match it
    same_size = _same_size_fallback(vhost, nbytes, path_c, now)
    # D-AM-5: an HTML reply on a non-HTML path
    if ctype.lower().startswith("text/html") and not _HTML_BY_NATURE_RE.search(path_raw):
        return "warning", "2xx-fallback", "html"
    if same_size:  # D-AM-5: one size for many different paths
        return "warning", "2xx-fallback", "same-size"
    return "critical", "2xx", None


def _web_parse(line):
    """One log line -> the cleaned fields of the hit, or None when the line is not a sensitive-path record."""
    m = _WEB_RE.search(line)
    if not m:
        return None
    prefix = line[: m.start()].split()
    # %v (the configured ServerName) and %a (the peer address) are not client text; cleaned anyway
    path_raw = m.group(5).split("?", 1)[0]
    return {
        "ctype": m.group(1) or "-",
        "status": int(m.group(2)),
        "nbytes": int(m.group(3)),
        "method_raw": m.group(4),
        "method": clean(m.group(4), METHOD_LIMIT),
        "path": m.group(5),
        "path_raw": path_raw,
        "path_c": clean(path_raw, PATH_LIMIT),
        "vhost": clean(prefix[1], VHOST_LIMIT) if len(prefix) >= 3 else "-",
        "ip": clean(prefix[2], IP_LIMIT) if len(prefix) >= 3 else "-",
    }


def _web_digest(path_raw):
    """Digest of the full path for the fingerprint. The display is cut at 80 characters, but two leaks sharing
    a prefix must not dedup into one. Letters only (hex nibble -> a..p): a digit run would look like an epoch
    to the bus fingerprint sanitizer and be replaced, which would merge distinct paths again."""
    return "".join(
        "abcdefghijklmnop"[int(c, 16)]
        for c in hashlib.sha256(path_raw.encode("utf-8", "surrogateescape")).hexdigest()[:PATH_DIGEST_LEN]
    )


def _web_event(f, sev, klass, fallback):
    """The web.sensitive-hit event and its grep hint for parsed fields `f`."""
    path_raw, vhost, ip, status, nbytes = f["path_raw"], f["vhost"], f["ip"], f["status"], f["nbytes"]
    what = "%s %s -> %d (%d body bytes) on %s from %s" % (
        f["method"],
        quote(path_raw, PATH_LIMIT),
        status,
        nbytes,
        vhost,
        ip,
    )
    if fallback:
        what += " (html page: app fallback?)" if fallback == "html" else " (same size as other paths: app fallback?)"
    # grep needs a literal prefix of the logged path, not the "..." of a shortened one
    grep_key = clean(path_raw, len(path_raw) + 1)[:PATH_LIMIT]
    hint = "grep -F %s %s" % (shlex.quote(grep_key), WEB_LOG_DEFAULT)
    evidence = {"vhost": vhost, "ip": ip, "status": status, "bytes": nbytes, "path": f["path_c"]}
    if fallback:
        evidence["fallback"] = fallback
    fp = "web.sensitive-hit:%s:%s#%s:%s" % (vhost, f["path_c"], _web_digest(path_raw), klass)
    ev = _ev("web.sensitive-hit", sev, what, fp, evidence, hint)
    if sev == "critical":
        ev["message"] = t("stream.web_leak", path=quote(path_raw, PATH_LIMIT), status=status, bytes=nbytes, vhost=vhost)
    return ev, hint


def web_events(line, now=None):
    """One sensitive-path log line -> [] or [web.sensitive-hit, plus suspect warnings]. The request
    path is the attacker's text: quoted in `what`/`message`, cleaned in evidence/fingerprint."""
    f = _web_parse(line)
    if f is None:
        return []
    now = time.time() if now is None else now
    sev, klass, fallback = _web_severity(
        f["status"], f["nbytes"], f["ctype"], f["path_raw"], f["vhost"], f["path_c"], now
    )
    ev, hint = _web_event(f, sev, klass, fallback)
    # the full request target, query included: an injection can live in the query string too
    extra = _suspects(ev["sensor"], "path", f["path"], f["ip"], hint)
    if f["method_raw"] not in KNOWN_METHODS:  # an invented method is client text too
        extra += _suspects(ev["sensor"], "method", f["method_raw"], f["ip"], hint)
    return [ev] + extra


def classify_web(line):
    """The primary event for one log line, or None (web_events without the suspects)."""
    evs = web_events(line)
    return evs[0] if evs else None


class Source(threading.Thread):
    """Runs a command, feeds its stdout lines to `handle`, restarts it forever."""

    def __init__(self, name, cmd_fn, handle, stop, readable=lambda: True):
        super().__init__(name=name, daemon=True)
        self.src_name, self.cmd_fn, self.handle, self.stop_evt, self.readable = name, cmd_fn, handle, stop, readable
        self.fail_since = None
        self.alerted = False
        self.up_since = None
        self.proc = None

    def _fail(self):
        self.up_since = None
        if self.fail_since is None:
            self.fail_since = time.monotonic()

    def run(self):
        delay = _env_num("SENTINEL_RESTART_DELAY", DEFAULT_RESTART_DELAY)
        while not self.stop_evt.is_set():
            if not self.readable():
                self._fail()
                self.stop_evt.wait(delay)
                continue
            try:
                self.proc = subprocess.Popen(
                    self.cmd_fn(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace"
                )
            except OSError as e:
                print("sentinel-stream: %s: cannot start: %s" % (self.src_name, e), file=sys.stderr, flush=True)
                self._fail()
                self.stop_evt.wait(delay)
                continue
            self.up_since = time.monotonic()
            try:
                for line in self.proc.stdout:
                    if self.stop_evt.is_set():
                        break
                    try:
                        self.handle(line.rstrip("\n"))
                    except Exception as e:  # one bad line must not kill the follower
                        print("sentinel-stream: %s: line error: %s" % (self.src_name, e), file=sys.stderr, flush=True)
            except (OSError, ValueError):
                pass
            self.terminate()
            if self.up_since is not None and time.monotonic() - self.up_since >= _env_num(
                "SENTINEL_STABLE_SECS", DEFAULT_STABLE_SECS
            ):
                self.fail_since = None  # it ran fine for a while, then ended: a fresh outage clock
            self._fail()
            self.stop_evt.wait(delay)

    def terminate(self):
        p = self.proc
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=STOP_WAIT_S)
            except subprocess.TimeoutExpired:
                p.kill()
        if p:
            try:
                p.stdout.close()
            except Exception:
                pass

    def check_health(self, unreadable_secs):
        """Called from the main tick. Returns an event dict to emit or None."""
        now = time.monotonic()
        readable = self.readable()
        if not readable and self.fail_since is None:
            self.fail_since = now  # live tail on a vanished/unreadable file: the outage starts here
        if (
            readable
            and self.up_since is not None
            and self.proc
            and self.proc.poll() is None
            and now - self.up_since >= _env_num("SENTINEL_STABLE_SECS", DEFAULT_STABLE_SECS)
        ):
            self.fail_since = None
            self.alerted = False
            return None
        if self.fail_since is not None and not self.alerted and now - self.fail_since >= unreadable_secs:
            self.alerted = True
            return _ev(
                "stream.source-unreadable",
                "alert",
                "stream source '%s' unreadable for over %d s" % (self.src_name, unreadable_secs),
                "stream.source-unreadable:%s" % self.src_name,
                {"source": self.src_name, "seconds": int(now - self.fail_since)},
                "systemctl status --lines=0 --no-pager sentinel-stream",
                message=t("stream.source_unreadable", source=self.src_name, seconds=int(unreadable_secs)),
                confidence="unknown",
            )
        return None


def sd_notify(msg):
    path = os.environ.get("NOTIFY_SOCKET")
    if not path:
        return
    if path.startswith("@"):
        path = "\0" + path[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(msg.encode(), path)
    except OSError:
        pass


def emit_safe(ev):
    try:
        bus.emit(ev)
    except (ValueError, OSError) as e:
        print("sentinel-stream: cannot emit %s: %s" % (ev.get("sensor"), e), file=sys.stderr, flush=True)


def router_loop(stop, ready):
    state = router.default_state_path()
    watch = router.WakeWatch()
    for ev in bus.follow_events(from_end=True, stop=stop.is_set, on_ready=ready.set):
        try:
            if not bus.validate(ev):
                watch.observe(ev)
                router.route(ev, state_path=state)
        except Exception as e:
            print("sentinel-stream: router error: %s" % e, file=sys.stderr, flush=True)
    ready.set()


def _make_sources(stop, limiter, known, web_log):
    """The two followers: journal and web, both feeding the bus through the shared limiter."""

    def on_journal(line):
        try:
            entry = json.loads(line)
        except ValueError:
            return
        for ev in limiter.filter(journal_events(entry, known) if isinstance(entry, dict) else []):
            emit_safe(ev)

    def on_web(line):
        for ev in limiter.filter(web_events(line)):
            emit_safe(ev)

    web_cmd_env = os.environ.get("SENTINEL_WEB_CMD")
    return [
        Source("journal", lambda: shlex.split(os.environ.get("SENTINEL_JOURNAL_CMD") or JOURNAL_CMD), on_journal, stop),
        Source(
            "web",
            lambda: shlex.split(web_cmd_env or "tail -n 0 -F %s" % shlex.quote(web_log)),
            on_web,
            stop,
            # tail -F happily waits for a file that never appears: check readability ourselves
            readable=(lambda: True) if web_cmd_env else (lambda: os.access(web_log, os.R_OK)),
        ),
    ]


def _tick(rt, sources, limiter, unreadable, beat, now):
    """One main-loop pass: health events, the limiter summary, then heartbeat and watchdog while every
    thread lives. `beat` carries the heartbeat path, the intervals and the last beat times (mutated).
    Beat only while every thread lives: a crashed thread must stop the beat, so that escalation
    (heartbeat) and systemd (watchdog restart) see it. Silence is a signal."""
    alive = rt.is_alive() and all(s.is_alive() for s in sources)
    for s in sources:
        ev = s.check_health(unreadable)
        if ev:
            emit_safe(ev)
    for ev in limiter.flush():  # the hourly "suppressed" summary even when no new event arrives
        emit_safe(ev)
    if alive and now - beat["last_hb"] >= beat["hb_secs"]:
        try:
            beat["heartbeat"].touch()
            os.utime(beat["heartbeat"])
        except OSError as e:
            print("sentinel-stream: heartbeat: %s" % e, file=sys.stderr, flush=True)
        beat["last_hb"] = now
    if alive and now - beat["last_wd"] >= beat["wd_secs"]:
        sd_notify("WATCHDOG=1")
        beat["last_wd"] = now


def main():
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    state = router.state_dir()
    try:
        bus.ensure_private_dir(state)
    except bus.UnsafeStateDir as e:
        print("sentinel-stream: unsafe runtime directory %s (%s)" % (state, e.code), file=sys.stderr, flush=True)
        return 3
    beat = {
        "heartbeat": state / "stream.heartbeat",
        "last_hb": 0.0,
        "last_wd": 0.0,
        "hb_secs": _env_num("SENTINEL_HEARTBEAT_SECS", DEFAULT_HEARTBEAT_SECS),
        "wd_secs": _env_num("SENTINEL_WATCHDOG_SECS", DEFAULT_WATCHDOG_SECS),
    }
    unreadable = _env_num("SENTINEL_UNREADABLE_SECS", DEFAULT_UNREADABLE_SECS)
    web_log = os.environ.get("SENTINEL_WEB_LOG") or WEB_LOG_DEFAULT
    limiter = SuspectLimiter()
    sources = _make_sources(stop, limiter, known_ips_default(), web_log)
    ready = threading.Event()
    rt = threading.Thread(target=router_loop, args=(stop, ready), name="router", daemon=True)
    rt.start()
    ready.wait(2)  # the router must be positioned at the end of the bus before sources emit
    for s in sources:
        s.start()
    sd_notify("READY=1")
    while not stop.is_set():
        _tick(rt, sources, limiter, unreadable, beat, time.monotonic())
        stop.wait(TICK)
    sd_notify("STOPPING=1")
    for s in sources:
        s.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
