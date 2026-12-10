#!/usr/bin/env python3
"""Alert-level bus events that nobody handled, delivered to the human by the LLM-free escalation.

D-AM-20 (SE-8): the router mails only `critical`. An `alert` event (a sudo command, a failed unit, an OOM kill, an
unreadable log source) reaches a live session only; with the resident dead, switched off, unresponsive or not
configured, it reached nobody. escalation.sh runs this module once per run:

    bus_alerts.py send --state-dir DIR --resident {absent,present} --max-age MINUTES
                       [--sensor-since EPOCH] [--max-seconds N]

Prints at most one line `bus alerts: ...` (sent N, queued N, lost N (retried next run), busy (another run), plus
`, M more waiting` and `; state unreadable (<why>), started fresh` when they apply). Exit 0 = done or nothing due,
1 = delivery lost or state directory unusable, 2 = usage.

Absent resident: every qualifying event of the last 6 hours is due at once. Present resident: an event is due when it is
older than --max-age minutes (0 = never) and not handled; handled = the resident's session sensor started after the
event (--sensor-since, measured by escalation.sh from /proc) or an `atlas.ack` / `atlas.bless` event at or after it.
One mention per fingerprint per 6 hours (state keyed by a digest, never by text), at most one notice per 30 minutes
and 20 lines per notice; the rest is counted, not recorded, and comes in a later notice.

Stdlib only, no LLM. Event text is untrusted: it is cleaned and bounded here and never reaches the subject.
"""

import argparse
import contextlib
import fcntl
import json
import math
import os
import re
import sys
import time
from pathlib import Path

# Runs under `python3 -I` (no script directory on sys.path): add what is imported below.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "atlas"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bus  # noqa: E402
import notify  # noqa: E402
import untrusted  # noqa: E402

from i18n import t  # noqa: E402

LOOKBACK_S = 21600  # D-AM-20: 6 h, far above the 10-minute escalation period
QUIET_S = 21600  # one mention per fingerprint per 6 h
MIN_INTERVAL_S = 1800  # at most one notice per 30 minutes
MAX_LINES = 20
LINE_LIMIT = 200  # characters of event text per line
FP_LIMIT = 120
STATE_MAX_KEYS = 5000
LOCK_WAIT_S = 5
STATE_MAX_BYTES = 1 << 20
EXCLUDED_SENSORS = frozenset({"atlas.patrol"})  # ALERT and `alert-unacked` cover the patrol (D-AM-2)
HANDLED_SENSORS = frozenset({"atlas.ack", "atlas.bless"})
ROUTER_STATE = "router-sent.json"
STATE_FILE = "bus-alerts.json"
LOCK_FILE = "bus-alerts.lock"
KEY_RE = re.compile(r"[a-p]{12}")
# Only these lines are parsed as JSON; a 20 MB bus is mostly info lines.
PREFILTER = re.compile(r'"severity":\s*"(?:alert|critical)"|"sensor":\s*"atlas\.(?:ack|bless)"')


def _finite(value):
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except (OverflowError, TypeError, ValueError):  # a JSON integer too large for a float
        return False


def _fresh():
    return {"v": 1, "last_mail": 0.0, "sent": {}}


def load_state(path, now):
    """(state, problem). A missing file is a fresh state without a problem. Anything unreadable or hostile gives a
    fresh or pruned state and a short problem text (fail toward telling the human); keys must be 12 letters a-p,
    values finite epochs not in the future, at most STATE_MAX_KEYS (newest kept); entries older than 6 h are pruned."""
    try:
        with open(path, "rb") as f:
            raw = f.read(STATE_MAX_BYTES + 1)
    except FileNotFoundError:
        return _fresh(), ""
    except OSError as exc:
        return _fresh(), type(exc).__name__
    if len(raw) > STATE_MAX_BYTES:
        return _fresh(), "too-large"
    try:
        data = json.loads(raw)
        if not isinstance(data, dict) or not isinstance(data.get("sent"), dict):
            raise ValueError("shape")
    except (ValueError, RecursionError) as exc:
        return _fresh(), type(exc).__name__
    try:
        return _checked(data, now)
    except Exception as exc:  # noqa: BLE001  # a shape surprise fails toward telling the human: fresh state
        return _fresh(), type(exc).__name__


def _checked(data, now):
    problem = ""
    sent = {}
    for key, value in data["sent"].items():
        if not (isinstance(key, str) and KEY_RE.fullmatch(key) and _finite(value) and value <= now + 300):
            problem = "invalid-entries"
        elif now - value < QUIET_S:
            sent[key] = float(value)
    if len(sent) > STATE_MAX_KEYS:
        newest = sorted(sent.items(), key=lambda kv: kv[1], reverse=True)[:STATE_MAX_KEYS]
        sent, problem = dict(newest), "too-many-keys"
    last = data.get("last_mail")
    if not _finite(last) or last > now + 300:
        last, problem = 0.0, problem or "invalid-entries"
    return {"v": 1, "last_mail": float(last), "sent": sent}, problem


def save_state(path, state):
    """Temp file (O_EXCL, mode 0640) in the same directory, then os.replace: a kill leaves the old state."""
    path = Path(path)
    tmp = path.with_name("%s.%d.%s.tmp" % (path.name, os.getpid(), os.urandom(4).hex()))
    fd = os.open(str(tmp), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o640)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(state))
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _router_sent(runtime, now=None):
    """The router's {fingerprint: epoch}; unusable or hostile = empty (a possible double mail, never a silent drop)."""
    try:
        with open(Path(runtime) / ROUTER_STATE, "rb") as f:
            data = json.loads(f.read(STATE_MAX_BYTES))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(data, dict):
        return {}
    now = time.time() if now is None else now
    # A future epoch would silence the event for good: dropped like in _checked (toward delivery).
    return {k: float(v) for k, v in data.items() if isinstance(k, str) and _finite(v) and v <= now + 300}


def _epoch(ev):
    return bus._event_epoch(ev) or 0.0


def _newest_per_fingerprint(events):
    newest = {}
    for ev in events:
        if ev["severity"] in ("alert", "critical") and ev["sensor"] not in EXCLUDED_SENSORS:
            newest[ev["fingerprint"]] = ev  # oldest first: the last one is the newest
    return newest


def select_due(events, now, resident, max_age_s, sensor_since, router_sent, sent):
    """Pure. `events`: valid events oldest first (bus.scan_recent). Returns the events to tell the human about,
    critical first, then oldest first; one per fingerprint (its newest event)."""
    acks = [_epoch(ev) for ev in events if ev["sensor"] in HANDLED_SENSORS]
    due = []
    for fp, ev in _newest_per_fingerprint(events).items():
        stamp = _epoch(ev)
        if now - sent.get(bus.fp_digest(fp), -QUIET_S) < QUIET_S:
            continue
        if ev["severity"] == "critical" and now - router_sent.get(fp, -QUIET_S) < QUIET_S:
            continue  # the router already told the human
        if resident == "present":
            handled = (sensor_since is not None and sensor_since > stamp) or any(a >= stamp for a in acks)
            if not max_age_s or now - stamp <= max_age_s or handled:
                continue
        due.append(ev)
    due.sort(key=lambda ev: (ev["severity"] != "critical", _epoch(ev)))
    return due


def _line(ev):
    sensor = ev["sensor"] if bus.SENSOR_NAME.fullmatch(ev["sensor"]) else "invalid-sensor"
    text = untrusted.clean_unicode(ev.get("message") or ev.get("message_pl") or ev["what"], LINE_LIMIT)
    return "%s %s %s: %s [%s]" % (
        ev["ts"][11:16],
        ev["severity"].upper(),
        sensor,
        text,
        untrusted.clean(ev["fingerprint"], FP_LIMIT),
    )


def render(due, more, resident, max_age_min):
    """Pure. (subject, body). The event lines are built here, never through t(): `{bus}` in an event stays literal."""
    intro = t("bus_alerts.absent") if resident == "absent" else t("bus_alerts.unhandled", minutes=max_age_min)
    parts = [intro, ""] + [_line(ev) for ev in due]
    if more:
        parts.append(t("bus_alerts.more", count=more))
    parts += ["", t("bus_alerts.footer", bus=str(bus.bus_path()))]
    return t("bus_alerts.subject", count=len(due) + more), "\n".join(parts)


def _lock(state_dir):
    """The flock on the state lock file, or None when another run holds it for longer than LOCK_WAIT_S."""
    fd = os.open(str(state_dir / LOCK_FILE), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o640)
    end = time.monotonic() + LOCK_WAIT_S
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError:
            if time.monotonic() >= end:
                os.close(fd)
                return None
            time.sleep(0.1)


def _deliver(due, args, state, state_path, problem, now):
    shown, more = due[:MAX_LINES], max(0, len(due) - MAX_LINES)
    subject, body = render(shown, more, args.resident, args.max_age)
    # D-AM-41 (B-AM-13): the order stays send, then save: at-least-once. A kill after the send and before the save
    # (the outer timeout, SIGKILL) re-sends the same notice on the next run. The intent-first order (record, then
    # send) would turn a kill between the two into a notice silenced for 6 h (the fingerprint window), which is worse.
    result = notify.send_or_queue(subject, body, kind="bus-alert", timeout=max(1, args.max_seconds - 5))
    if result == "lost":
        print("bus alerts: lost %d (retried next run)" % len(shown))
        return 1
    for ev in shown:
        state["sent"][bus.fp_digest(ev["fingerprint"])] = now
    state["last_mail"] = now
    suffix = ", %d more waiting" % more if more else ""
    suffix += "; state unreadable (%s), started fresh" % problem if problem else ""
    try:
        save_state(state_path, state)
    except OSError as exc:
        print("bus alerts: %s %d%s; state not saved (%s)" % (result, len(shown), suffix, type(exc).__name__))
        return 1
    print("bus alerts: %s %d%s" % (result, len(shown), suffix))
    return 0


def run(args):
    state_dir = Path(args.state_dir)
    try:
        bus.ensure_private_dir(state_dir)
        fd = _lock(state_dir)
    except (OSError, bus.UnsafeStateDir) as exc:
        print("bus alerts: state directory unusable (%s)" % getattr(exc, "code", type(exc).__name__))
        return 1
    if fd is None:
        print("bus alerts: busy (another run)")
        return 0
    try:
        now = time.time()
        state_path = state_dir / STATE_FILE
        state, problem = load_state(state_path, now)
        if now - state["last_mail"] < MIN_INTERVAL_S:
            return 0
        events = bus.scan_recent(now, LOOKBACK_S, PREFILTER)
        due = select_due(
            events,
            now,
            args.resident,
            args.max_age * 60,
            args.sensor_since,
            _router_sent(bus.runtime_dir(), now),
            state["sent"],
        )
        return _deliver(due, args, state, state_path, problem, now) if due else 0
    except OSError as exc:
        print("bus alerts: bus unreadable (%s)" % type(exc).__name__)
        return 1
    finally:
        os.close(fd)


def _parser():
    p = argparse.ArgumentParser(prog="bus_alerts.py", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("send")
    s.add_argument("--state-dir", required=True)
    s.add_argument("--resident", required=True, choices=["absent", "present"])
    s.add_argument("--max-age", required=True, type=_minutes)
    s.add_argument("--sensor-since", type=_epoch_arg, default=None)
    s.add_argument("--max-seconds", type=_seconds, default=60)
    return p


def _minutes(text):
    if not (text.isascii() and text.isdigit() and len(text) <= 6):
        raise argparse.ArgumentTypeError("minutes: an integer 0..999999")
    return int(text)


def _seconds(text):
    if not (text.isascii() and text.isdigit() and 1 <= int(text) <= 600):
        raise argparse.ArgumentTypeError("seconds: an integer 1..600")
    return int(text)


def _epoch_arg(text):
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("epoch: a number") from None
    if not math.isfinite(value) or value < 0:
        raise argparse.ArgumentTypeError("epoch: a number")
    return value


def main(argv=None):
    args = _parser().parse_args(sys.argv[1:] if argv is None else argv)  # exits 2 on a usage error
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
