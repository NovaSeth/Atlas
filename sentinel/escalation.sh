#!/usr/bin/env bash
# SENTINEL - escalation to a human BYPASSING the LLM.
#
# Why it exists: when the alarm channel runs THROUGH the AI session, a host that goes down (a
# provider maintenance reboot, a crash) takes the session and the means to shout about it at the
# same time. The only symptom is silence, and a human has to notice it. This script is the path
# that does not depend on the session.
#
# PRINCIPLE: this script knows nothing about an LLM. It does not import its libraries, does not read
# its configuration, does not call it. Its only job is to write to a human when SILENCE lasts too
# long. If a model call ever appears here - the goal is lost.
#
# Configuration ($SENTINEL_ATLAS/sentinel.env, the environment wins):
#   SENTINEL_EMAIL          mail recipient
#   SENTINEL_NOTIFY_CMD     notify channel, called as <cmd> "<subject>" "<body>"
#                           (both empty = "no recipient configured", exit 2 (UNKNOWN), never ok)
#   SENTINEL_RESIDENT_UNIT  systemd unit of the AI resident (empty = no resident: check skipped)
#   SENTINEL_RESIDENT_SCREEN  screen session name of the AI resident (empty = not checked)
#   SENTINEL_RESIDENT_SENSOR_MAX_AGE  minutes the resident unit may run without its session sensor before it is
#                           reported as not responding (default 60, 0 = check off)
#   SENTINEL_RESIDENT_REVIVE_AFTER / _INTERVAL  read by the root revive (sentinel/revive.py); escalation only validates
#                           them and shows its trail (step 2c). SENTINEL_REVIVE_DIR: where the revive keeps its files
#   SENTINEL_LANG          language of the mail texts (en default, pl available)
# State: $SENTINEL_ATLAS/runtime (SENTINEL_STATE overrides, for tests), SENTINEL_STREAM_HEARTBEAT.
set -uo pipefail

# Testability is a feature, not a hack: a script whose alarm branch nobody ever ran is a hope,
# not a safeguard. Every path can be redirected to a temp dir and every command to a stub.
SDIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ATLAS=${SENTINEL_ATLAS:-$SDIR/../atlas}
# shellcheck source-path=SCRIPTDIR source=../atlas/lib.sh
. "$SDIR/../atlas/lib.sh"
atlas_load_env "$ATLAS"
HUMAN=${SENTINEL_EMAIL:-}
NOTIFY_CMD=${SENTINEL_NOTIFY_CMD:-}
RES_UNIT=${SENTINEL_RESIDENT_UNIT:-}
RES_SCREEN=${SENTINEL_RESIDENT_SCREEN:-}
unit_up=no
STATE=${SENTINEL_STATE:-$ATLAS/runtime}
LOG=$STATE/escalation.log
DIGEST_HOUR=${SENTINEL_DIGEST_HOUR-7}

# The runtime directory holds throttle markers, the log and the notifier outbox: it must belong to this
# user, must not be a symlink and must not be group- or other-writable. Prints the problem code, or nothing
# (a missing directory is created 0750; its parent is not).
state_dir_problem() {
    local d=$1 mode
    if [ -L "$d" ]; then echo symlink; return 0; fi
    if [ ! -e "$d" ]; then
        mkdir -m 0750 "$d" 2>/dev/null || echo cannot-create
        return 0
    fi
    if [ ! -d "$d" ]; then echo not-a-directory; return 0; fi
    if [ "$(stat -c %u "$d")" != "$(id -u)" ]; then echo foreign-owner; return 0; fi
    mode=$(stat -c %a "$d")
    if [ $(( 8#$mode & 8#022 )) -ne 0 ]; then echo group-or-other-writable; fi
    return 0
}

# Thresholds. The patrol runs every 30 min - 45 min leaves one full cycle of slack.
MAX_PATROL_AGE=45        # minutes
MAX_ALERT_AGE=45         # minutes without acknowledgement by the resident
QUIET_BETWEEN_MAILS=6    # hours, per kind - so that a failure does not turn into spam

now=$(date +%s)

# D-AM-20: every external call has a named cap; the unit allows 300 s (see the unit file for the arithmetic).
# Alarms are sent first and never skipped; the retry-safe steps (ack notice, outbox drain, digest, ping) share
# RUN_BUDGET seconds after the start and are skipped, then retried by the next run, when it is spent.
MAIL_TIMEOUT=30      # one mail submit
NOTIFY_TIMEOUT=20    # one notify command
PROBE_TIMEOUT=10     # systemctl, screen
PING_TIMEOUT=20      # the optional external heartbeat
BUS_TIMEOUT=60       # the bus alerts step (its own deadline inside)
DRAIN_TIMEOUT=60     # the outbox drain (its own deadline inside)
DIGEST_TIMEOUT=60    # the daily digest
READ_TIMEOUT=2       # one bounded read of a small revive file (stamp, status, seen marker); D-AM-65
RUN_BUDGET=240       # seconds after the start for the retry-safe steps
STEP_MIN=10          # a step with less time left than this is skipped

# Prints min(cap, seconds left in the run budget), or nothing when less than STEP_MIN is left.
step_timeout() {   # $1=cap
    local left=$(( now + RUN_BUDGET - $(date +%s) ))
    [ "$left" -ge "$STEP_MIN" ] || return 0
    [ "$left" -lt "$1" ] && echo "$left" || echo "$1"
}

# Every Atlas mail goes through one path (multipart text + HTML): notify.py mail <kind> <subject>, body on stdin.
send_mail() {   # $1=kind  $2=subject  $3=body  $4=timeout in seconds (default MAIL_TIMEOUT)
    printf '%s\n' "$3" | SENTINEL_EMAIL="$HUMAN" timeout "${4:-$MAIL_TIMEOUT}" python3 "$SDIR/notify.py" mail "$1" "$2"
}

# An unsafe runtime directory: no marker or log may be written there. One mail per 6 h (marker in the
# state dir of Atlas itself), a stderr line, exit 2 (UNKNOWN), never ok.
UNSAFE_REASON=$(state_dir_problem "$STATE")
if [ -n "$UNSAFE_REASON" ]; then
    echo "sentinel-escalation: unsafe runtime directory $STATE ($UNSAFE_REASON)" >&2
    unsafe_marker="$ATLAS/escalation-unsafe-state.sent"
    if [ ! -f "$unsafe_marker" ] || [ $(( now - $(stat -c %Y "$unsafe_marker") )) -ge 21600 ]; then
        u_subject=$(t esc.unsafe_state_subject)
        u_body=$(t esc.unsafe_state dir="$STATE" reason="$UNSAFE_REASON" hours=6)
        u_sent=0
        if [ -n "$HUMAN" ] && send_mail unsafe-state "$u_subject" "$u_body"; then u_sent=1; fi
        if [ -n "$NOTIFY_CMD" ]; then
            read -r -a u_cmd <<< "$NOTIFY_CMD"
            SENTINEL_EMAIL="$HUMAN" timeout "$NOTIFY_TIMEOUT" "${u_cmd[@]}" "$u_subject" "$u_body" >/dev/null 2>&1 && u_sent=1
        fi
        [ "$u_sent" -eq 1 ] && touch "$unsafe_marker"
    fi
    exit 2
fi

heartbeat() { echo "$(date -Is) $*" >> "$LOG"; tail -n 500 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"; }

# Notification sent at most once per QUIET_BETWEEN_MAILS hours for a given kind.
# An alarm that arrives every 10 minutes teaches people to filter it - and then it does not exist.
shout() {   # $1=kind  $2=subject  $3=body
    local marker="$STATE/sent-$1" sent=0
    if [ -f "$marker" ] && [ $(( now - $(stat -c %Y "$marker") )) -lt $(( QUIET_BETWEEN_MAILS * 3600 )) ]; then
        heartbeat "quiet: $1 (notified < ${QUIET_BETWEEN_MAILS}h ago)"
        return 0
    fi
    if [ -n "$HUMAN" ]; then
        if send_mail "$1" "$2" "$3"; then
            sent=1; heartbeat "MAIL SENT: $1"
        else
            heartbeat "MAIL FAILED: $1"
        fi
    fi
    # The optional extra channel supplements mail, it never replaces it:
    #  - `timeout` and no `set -e`: a failing extra channel must NEVER bring escalation down;
    #  - the command gets SENTINEL_EMAIL in its environment, so a channel with its own address
    #    configuration can be pointed at the same (test) recipient - a dry run must not page a human.
    if [ -n "$NOTIFY_CMD" ]; then
        local -a cmd
        read -r -a cmd <<< "$NOTIFY_CMD"
        if SENTINEL_EMAIL="$HUMAN" timeout "$NOTIFY_TIMEOUT" "${cmd[@]}" "$2" "$3" >/dev/null 2>&1; then
            sent=1; heartbeat "NOTIFY: passed on"
        else
            heartbeat "NOTIFY: failed (mail is independent)"
        fi
    fi
    [ "$sent" -eq 1 ] && touch "$marker"
    return 0
}

declare -A PTEXT=()   # kind -> problem text (for the mail); one throttle marker per kind
KINDS=""           # machine-readable problem kinds (English) for the log
NOTES=""           # machine-readable notes for the ok heartbeat
add_problem() {    # $1=kind  $2=text
    KINDS+="${KINDS:+,}$1"
    PTEXT[$1]+="$2"
}

# --- 1. Is the patrol (the LLM-independent layer) alive at all ---
# The heartbeat is written on EVERY patrol run, also when an alarm stands - otherwise a dead
# patrol would look identical to a live patrol with a standing alarm.
if [ -f "$ATLAS/heartbeat.log" ]; then
    age=$(( (now - $(stat -c %Y "$ATLAS/heartbeat.log")) / 60 ))
    if [ "$age" -gt "$MAX_PATROL_AGE" ]; then
        add_problem patrol-silent "$(t esc.patrol_silent age="$age" limit="$MAX_PATROL_AGE" last="$(tail -2 "$ATLAS/heartbeat.log" 2>/dev/null)")"
    fi
else
    add_problem patrol-missing "$(t esc.patrol_missing)"
fi

# --- 2. Is the resident (the AI agent) alive ---
# Two independent signs, one may lie: a screen session and a systemd unit. Either one configured
# is enough; with neither configured there is no resident to check (said so in the heartbeat).
if [ -z "$RES_UNIT" ] && [ -z "$RES_SCREEN" ]; then
    NOTES="no resident configured"
else
    alive=no
    # A screen session reported as "(Dead ???)" is a corpse, not a resident.
    if [ -n "$RES_SCREEN" ] && timeout "$PROBE_TIMEOUT" screen -ls 2>/dev/null | grep -E "[0-9]+\.${RES_SCREEN}[[:space:]]" | grep -qiv 'dead'; then
        alive=yes
    fi
    if [ -n "$RES_UNIT" ] && timeout "$PROBE_TIMEOUT" systemctl is-active --quiet "$RES_UNIT"; then
        alive=yes
        unit_up=yes
    fi
    if [ "$alive" = "no" ]; then
        # The human's off switch is not a failure.
        if [ -f "$ATLAS/RESIDENT-OFF" ]; then
            heartbeat "resident switched off deliberately (RESIDENT-OFF) - not alarming"
        else
            signs=""; revive=""
            [ -n "$RES_SCREEN" ] && signs=$(t esc.sign_screen screen="$RES_SCREEN")
            [ -n "$RES_UNIT" ] && signs+="${signs:+$(t esc.sign_and)}$(t esc.sign_unit unit="$RES_UNIT")" \
                && revive=$(t esc.revive unit="$RES_UNIT")
            add_problem resident-dead "$(t esc.resident_dead signs="$signs" revive="$revive")"
        fi
    fi
fi

# --- 2b. Is the resident WORKING, not only alive ---
# D-KR-32: an agent whose login expired, whose usage limit ran out or whose context is full keeps its process
# (and so its unit) alive but never acts again. A working agent keeps the session sensor running (a background
# command or a monitor, re-armed after every event), so "responsive" = a process running `session-sensor.sh`
# inside the resident unit's cgroup (read-only, needs no permission beyond a default host). The sensor is a
# shell's script or a directly executed script: a word that merely ends in the name (grep, vim) is not it.
# D-KR-33: absent for longer than SENTINEL_RESIDENT_SENSOR_MAX_AGE minutes (default 60, 0 = off) is a problem;
# the first observation is the mtime of the marker. A screen-only resident, an unmeasurable cgroup or a unit
# that is not active is never reported here (an unmeasured state must not page the human).
# D-KR-34: the flag file below exists exactly while the kind is reported; the router reads it from
# bus.runtime_dir() (SENTINEL_STATE_DIR, else $ATLAS/runtime), so the flag goes there, not to $STATE
# (SENTINEL_STATE may differ). The router's directory is validated (and created 0750 when missing) the
# way the outbox drain creates it later in the same run. An unsafe directory (symlink, foreign owner,
# group/other-writable) leaves the flag unwritten, since the router cannot keep its own state there either:
# one heartbeat line says so and the problem is still reported (the mail goes out).
SENSOR_ABSENT_MARKER="$STATE/resident-sensor-absent-since"
FLAG_DIR=${SENTINEL_STATE_DIR:-$ATLAS/runtime}
SENSOR_FLAG="$FLAG_DIR/resident-unresponsive"
CGROOT=${SENTINEL_CGROUP_ROOT:-/sys/fs/cgroup}
PROCROOT=${SENTINEL_PROC_ROOT:-/proc}
SENSOR_MAX_AGE=60
if [ -n "${SENTINEL_RESIDENT_SENSOR_MAX_AGE+x}" ]; then
    if [[ "$SENTINEL_RESIDENT_SENSOR_MAX_AGE" =~ ^[0-9]{1,6}$ ]]; then
        SENSOR_MAX_AGE=$((10#$SENTINEL_RESIDENT_SENSOR_MAX_AGE))
    else
        heartbeat "SENTINEL_RESIDENT_SENSOR_MAX_AGE is not a number of minutes, using 60"
    fi
fi

# D-AM-20: minutes an alert-level bus event may wait while a resident answers before it is mailed (0 = age rule off).
BUS_ALERT_MAX_AGE=45
if [ -n "${SENTINEL_BUS_ALERT_MAX_AGE+x}" ]; then
    if [[ "$SENTINEL_BUS_ALERT_MAX_AGE" =~ ^[0-9]{1,6}$ ]]; then
        BUS_ALERT_MAX_AGE=$((10#$SENTINEL_BUS_ALERT_MAX_AGE))
    else
        heartbeat "SENTINEL_BUS_ALERT_MAX_AGE is not a number of minutes, using 45"
    fi
fi

# proc_start_epoch and resident_sensor_state live in resident-sensor.sh (D-AM-57): the root revive unit measures
# the same way, with the same code. The same globals (RES_UNIT, CGROOT, PROCROOT, PROBE_TIMEOUT) drive it.
# shellcheck source-path=SCRIPTDIR source=resident-sensor.sh
. "$SDIR/resident-sensor.sh"

SENSOR_EPOCH=
sensor_check=no
if [ -n "$RES_UNIT" ] && [ "$unit_up" = yes ] && [ ! -f "$ATLAS/RESIDENT-OFF" ] && [ "$SENSOR_MAX_AGE" -gt 0 ]; then
    sensor_check=yes
fi
if [ "$sensor_check" = yes ]; then
    sensor_state=$(resident_sensor_state)
    case "$sensor_state" in
        absent)
            [ -e "$SENSOR_ABSENT_MARKER" ] || touch "$SENSOR_ABSENT_MARKER"
            sensor_age=$(( (now - $(stat -c %Y "$SENSOR_ABSENT_MARKER" 2>/dev/null || echo "$now")) / 60 ))
            if [ "$sensor_age" -gt "$SENSOR_MAX_AGE" ]; then
                flag_problem=
                if [ "$FLAG_DIR" != "$STATE" ]; then flag_problem=$(state_dir_problem "$FLAG_DIR"); fi
                if [ -z "$flag_problem" ]; then
                    touch "$SENSOR_FLAG" 2>/dev/null || flag_problem=cannot-write
                fi
                [ -z "$flag_problem" ] || heartbeat "resident sensor: flag not writable ($FLAG_DIR: $flag_problem)"
                add_problem resident-unresponsive "$(t esc.resident_unresponsive unit="$RES_UNIT" age="$sensor_age" limit="$SENSOR_MAX_AGE")"
            else
                rm -f "$SENSOR_FLAG"
            fi
            ;;
        unmeasurable:*)
            heartbeat "resident sensor: not measurable (${sensor_state#unmeasurable:})"
            rm -f "$SENSOR_ABSENT_MARKER" "$SENSOR_FLAG"
            ;;
        *)
            rm -f "$SENSOR_ABSENT_MARKER" "$SENSOR_FLAG"
            # D-AM-20: the newest start time decides which bus alerts the resident has seen.
            if [[ "$sensor_state" =~ ^found\ ([0-9]+)$ ]]; then
                SENSOR_EPOCH=${BASH_REMATCH[1]}
            else
                heartbeat "resident sensor: start time not readable"
            fi
            ;;
    esac
else
    rm -f "$SENSOR_ABSENT_MARKER" "$SENSOR_FLAG"
fi

# --- 2c. The revive trail (D-AM-59, D-AM-65) ---
# sentinel/revive.py (root, atlas-resident-revive.timer) restarts an active resident whose session sensor stays absent
# and leaves a stamp in its own root-owned directory. This step only READS it: the stamp becomes ONE bus event and ONE
# heartbeat line per revive id, and a stuck revive is named in the heartbeat. The resident-unresponsive marker, flag
# and mail above are unchanged (the human keeps being told while the account is blocked) and no problem kind is added,
# so the exit code is unchanged. The directory is root's, so a file is trusted only when it is a regular file that is
# not a symlink, owned by SENTINEL_REVIVE_TRUSTED_UID (default 0; a test seam), not group/other-writable and small.
REVIVE_DIR=${SENTINEL_REVIVE_DIR:-/var/lib/atlas-revive}
REVIVE_UID=${SENTINEL_REVIVE_TRUSTED_UID:-0}
for revive_key in SENTINEL_RESIDENT_REVIVE_AFTER SENTINEL_RESIDENT_REVIVE_INTERVAL; do
    if [ -n "${!revive_key+x}" ] && [[ ! "${!revive_key}" =~ ^[0-9]{1,6}$ ]]; then
        heartbeat "$revive_key is not a number of minutes, revive off"
    fi
done

# Prints the content of $1 (at most $2 bytes; the size is checked first, so an oversized file never matches), or nothing.
revive_read() {
    local rv_file=$1 rv_max=$2 rv_uid rv_mode rv_size
    [ ! -L "$REVIVE_DIR" ] && [ -f "$rv_file" ] && [ ! -L "$rv_file" ] || return 1
    read -r rv_uid rv_mode rv_size < <(stat -c '%u %a %s' "$rv_file" 2>/dev/null) || return 1
    [ "$rv_uid" = "$REVIVE_UID" ] && [[ "$rv_mode" =~ ^[0-7]{3,4}$ ]] && [ $((8#$rv_mode & 8#022)) -eq 0 ] \
        && [[ "$rv_size" =~ ^[0-9]+$ ]] && [ "$rv_size" -le "$rv_max" ] || return 1
    timeout "$READ_TIMEOUT" head -c "$((rv_max + 1))" "$rv_file" 2>/dev/null
}

REVIVE_PY='import json, sys
unit, minutes, result, rid = sys.argv[1:5]
print(json.dumps({
    "sensor": "resident.revived", "severity": "warning", "confidence": "measured",
    "what": "resident unit %s restarted by Atlas revive after %s min without its session sensor (result %s)"
            % (unit, minutes, result),
    "fingerprint": "resident.revived:" + unit,
    "evidence": {"unit": unit, "absent_minutes": int(minutes), "result": result, "revive_id": rid, "digest": True},
    "command": "systemctl status --lines=0 --no-pager " + unit,
    "message": sys.argv[5],
}, separators=(",", ":")))'
revive_stamp=$(revive_read "$REVIVE_DIR/last" 512)
revive_re='^v1 ([0-9a-f]{16}) ([0-9]{1,12}) [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12} ([A-Za-z0-9@._:-]{1,120}[.]service) ([0-9]{1,6}) (pending|ok|failed)$'
if [[ "$revive_stamp" =~ $revive_re ]]; then
    r_id=${BASH_REMATCH[1]} r_epoch=$((10#${BASH_REMATCH[2]})) r_unit=${BASH_REMATCH[3]}
    r_min=$((10#${BASH_REMATCH[4]})) r_result=${BASH_REMATCH[5]}
    # C-F4: the marker is atlas's own file but never allowed to stall the run: a regular file only, a bounded read
    r_seen=
    if [ -f "$STATE/revive-seen" ] && [ ! -L "$STATE/revive-seen" ]; then
        r_seen=$(timeout "$READ_TIMEOUT" head -c 64 "$STATE/revive-seen" 2>/dev/null)
    fi
    r_due=yes
    if [ "$r_id" = "$r_seen" ]; then
        r_due=no
    elif [ "$r_result" = pending ]; then
        # the run that wrote it may still be restarting; a stamp that stays pending was cut off: shown as unknown
        if [ $((now - r_epoch)) -gt 900 ]; then r_result=unknown; else r_due=no; fi
    fi
    if [ "$r_due" = yes ]; then
        r_json=$(python3 -I -c "$REVIVE_PY" "$r_unit" "$r_min" "$r_result" "$r_id" \
            "$(t esc.resident_revived unit="$r_unit" minutes="$r_min")" 2>/dev/null)
        if [ -n "$r_json" ] && SENTINEL_ATLAS="$ATLAS" SENTINEL_STATE_DIR="${SENTINEL_STATE_DIR:-$STATE}" \
            timeout "$PROBE_TIMEOUT" python3 -I "$SDIR/bus.py" emit --json "$r_json" >/dev/null 2>&1; then
            # the seen marker only after the emit succeeded: a failed emit is retried by the next run
            # atomic (temp + rename, which also replaces a FIFO or a symlink someone put there); a failure here means the
            # event may repeat next run: at-least-once is acceptable, the heartbeat says so
            # mktemp: exclusive create under a random name (0600), so nothing planted at a predictable name is written
            # through; mv -fT: a directory at the marker is not entered (the mv fails, the temp is removed)
            r_tmp=$(mktemp "$STATE/.revive-seen.XXXXXXXX" 2>/dev/null)
            if [ -n "$r_tmp" ] && printf '%s\n' "$r_id" > "$r_tmp" 2>/dev/null && mv -fT -- "$r_tmp" "$STATE/revive-seen" 2>/dev/null; then
                heartbeat "resident revived: $r_unit after $r_min min without its session sensor ($r_result)"
            else
                [ -z "$r_tmp" ] || rm -f -- "$r_tmp" 2>/dev/null
                heartbeat "resident revived: $r_unit after $r_min min without its session sensor ($r_result); marker not written (the event may repeat)"
            fi
        else
            heartbeat "resident revived: bus emit failed (retried next run)"
        fi
    fi
fi

# A revive that cannot act says so for 30 minutes after its last run (the code only, never free text).
revive_status=$(revive_read "$REVIVE_DIR/status" 128)
revive_status_re='^([0-9]{1,12}) ([a-z-]{2,24})( [0-9]{1,6})?$'
if [[ "$revive_status" =~ $revive_status_re ]]; then
    s_epoch=$((10#${BASH_REMATCH[1]}))
    case "${BASH_REMATCH[2]}" in
        unit-mismatch | invalid-setting | restart-failed | unsafe-code)
            if [ $((now - s_epoch)) -lt 1800 ] && [ "$s_epoch" -le $((now + 60)) ]; then
                heartbeat "resident revive: not acting (${BASH_REMATCH[2]})"
            fi
            ;;
    esac
fi

# --- 3. An alarm stands and the resident has not acknowledged it ---
# This is the heart of it: an alarm with no recipient. Acknowledge with `atlas.py ack`, which writes the
# sha256 of the ALERT content into ALERT.acked and tells the human. A bare `touch ALERT.acked` still counts
# as an acknowledgement (never lock the resident out), but is noticed once per ALERT content.
ack_due=no
if [ -f "$ATLAS/ALERT" ]; then
    # Age = time since the alert FIRST appeared in this continuous episode (ALERT.since, written
    # by the patrol when ALERT is created from nothing, removed with ALERT). The mtime of ALERT
    # moves with every body change, so an alert whose text changes every run would never age.
    # Without ALERT.since (older patrol) fall back to the mtime of ALERT.
    since_ref="$ATLAS/ALERT.since"
    [ -f "$since_ref" ] || since_ref="$ATLAS/ALERT"
    alert_age=$(( (now - $(stat -c %Y "$since_ref")) / 60 ))
    acked=0
    [ -f "$ATLAS/ALERT.acked" ] && \
        [ "$(stat -c %Y "$ATLAS/ALERT.acked")" -ge "$(stat -c %Y "$ATLAS/ALERT")" ] && acked=1
    if [ "$alert_age" -gt "$MAX_ALERT_AGE" ] && [ "$acked" -eq 0 ]; then
        add_problem alert-unacked "$(t esc.alert_unacked age="$alert_age" body="$(cat "$ATLAS/ALERT" 2>/dev/null)")"
    fi
    if [ "$acked" -eq 1 ]; then
        # Same bytes as atlas.py alert_sha: everything after the first line (the timestamp).
        alert_sha=$(tail -n +2 "$ATLAS/ALERT" 2>/dev/null | sha256sum | cut -c1-64)
        acked_sha=$(head -c 64 "$ATLAS/ALERT.acked" 2>/dev/null)
        ack_marker="$STATE/notice-ack-${alert_sha:0:16}"
        if [ "$acked_sha" != "$alert_sha" ] && [ ! -e "$ack_marker" ]; then ack_due=yes; fi
    fi
else
    # No ALERT: the per-content notice markers have served their episode.
    rm -f "$STATE"/notice-ack-*
fi

# --- 4. Is the real-time stream daemon alive ---
# The daemon touches the heartbeat every 60 s; 5 min = five missed beats, enough slack for a
# restart or a busy 1 vCPU, short enough that a dead stream is not silent for a patrol cycle.
# A missing file counts as silent (the daemon never started). The human's off switch is the file
# pauses/sentinel-stream (it carries a reason): a deliberate stop is not a failure.
STREAM_HB=${SENTINEL_STREAM_HEARTBEAT:-${SENTINEL_STATE_DIR:-$ATLAS/runtime}/stream.heartbeat}
MAX_STREAM_AGE=5   # minutes
if [ -f "$ATLAS/pauses/sentinel-stream" ]; then
    heartbeat "stream daemon paused deliberately (pauses/sentinel-stream) - not alarming"
elif [ ! -f "$STREAM_HB" ]; then
    add_problem stream-silent "$(t esc.stream_missing file="$STREAM_HB")"
else
    stream_age=$(( (now - $(stat -c %Y "$STREAM_HB")) / 60 ))
    if [ $(( now - $(stat -c %Y "$STREAM_HB") )) -gt $(( MAX_STREAM_AGE * 60 )) ]; then
        add_problem stream-silent "$(t esc.stream_silent age="$stream_age" limit="$MAX_STREAM_AGE")"
    fi
fi

# --- 5. Alarms ---
# D-AM-20: alarms go out BEFORE every retry-safe step, so a slow outbox, digest or MTA cannot delay them.
# A throttle marker lives only while ITS kind is a problem: a marker for a healthy kind is removed,
# a marker for a kind that is still failing stays (and keeps throttling just that kind).
for m in "$STATE"/sent-*; do
    [ -e "$m" ] || continue
    [ -n "${PTEXT[${m##*/sent-}]+x}" ] || rm -f "$m"
done

if [ "${#PTEXT[@]}" -gt 0 ]; then
    hints=""
    [ -n "$RES_UNIT" ] && hints+=$(t esc.hint_unit unit="$RES_UNIT")
    [ -n "$RES_SCREEN" ] && hints+=$(t esc.hint_screen screen="$RES_SCREEN")
    for kind in "${!PTEXT[@]}"; do
        shout "$kind" "$(t esc.subject kind="$kind")" "$(t esc.body problem="${PTEXT[$kind]}" \
            host="$(hostname)" uptime="$(uptime -p 2>/dev/null)" \
            disk="$(df -h / | tail -1 | awk '{print $5}')" ram="$(free -m | awk '/Mem:/{print $7}')" \
            time="$(date -Is)" state="$ATLAS" hints="$hints")"
    done
fi

# --- 6. The ack-unrecorded notice (retry-safe: no marker, no notice, retried next run) ---
send_ack_notice() {
    local ack_sections ack_subject ack_body ack_sent=0 t_mail t_notify
    local -a ack_cmd
    ack_sections=$(grep -E '^== .+ ==$' "$ATLAS/ALERT" 2>/dev/null | sed -e 's/^== //' -e 's/ ==$//' \
        | head -n 20 | paste -sd, - | cut -c1-400)
    ack_subject=$(t esc.ack_unrecorded_subject)
    ack_body=$(t esc.ack_unrecorded sha256="$alert_sha" sections="${ack_sections:--}")
    if [ -n "$HUMAN" ]; then
        t_mail=$(step_timeout "$MAIL_TIMEOUT")
        if [ -n "$t_mail" ] && send_mail ack-unrecorded "$ack_subject" "$ack_body" "$t_mail"; then ack_sent=1; fi
    fi
    if [ -n "$NOTIFY_CMD" ]; then
        t_notify=$(step_timeout "$NOTIFY_TIMEOUT")
        read -r -a ack_cmd <<< "$NOTIFY_CMD"
        if [ -n "$t_notify" ] \
            && SENTINEL_EMAIL="$HUMAN" timeout "$t_notify" "${ack_cmd[@]}" "$ack_subject" "$ack_body" >/dev/null 2>&1; then
            ack_sent=1
        fi
    fi
    if [ "$ack_sent" -eq 1 ]; then
        touch "$ack_marker"
        heartbeat "notice: ack-unrecorded"
    else
        heartbeat "notice: ack-unrecorded not delivered (retried next run)"
    fi
}
if [ "$ack_due" = yes ]; then send_ack_notice; fi

# --- 7. Alert-level bus events nobody handled (retry-safe: state is written only after the hand-off) ---
# D-AM-20 (SE-8): the router mails only critical events. Absent resident (none configured, switched off, dead or
# unresponsive in THIS run): every alert of the last 6 h is due. Present: due after BUS_ALERT_MAX_AGE minutes unless
# the resident's sensor started after the event (SENSOR_EPOCH) or an ack/bless followed. Not a problem kind: no
# add_problem, the exit code is unchanged. Without a recipient the step is skipped (the run is UNKNOWN anyway).
bus_resident_state() {
    if [ -z "$RES_UNIT" ] && [ -z "$RES_SCREEN" ]; then echo absent; return 0; fi
    if [ -f "$ATLAS/RESIDENT-OFF" ]; then echo absent; return 0; fi
    case ",$KINDS," in *,resident-dead,* | *,resident-unresponsive,*) echo absent; return 0 ;; esac
    echo present
}

send_bus_alerts() {
    local budget res out rc
    local -a since=()
    [ -n "$HUMAN$NOTIFY_CMD" ] || return 0
    budget=$(step_timeout "$BUS_TIMEOUT")
    if [ -z "$budget" ]; then
        heartbeat "skipped: bus alerts (run budget spent, retried next run)"
        return 0
    fi
    res=$(bus_resident_state)
    if [ "$res" = present ] && [ -n "$SENSOR_EPOCH" ]; then since=(--sensor-since "$SENSOR_EPOCH"); fi
    out=$(SENTINEL_ATLAS="$ATLAS" SENTINEL_STATE_DIR="${SENTINEL_STATE_DIR:-$STATE}" SENTINEL_EMAIL="$HUMAN" \
        SENTINEL_NOTIFY_CMD="$NOTIFY_CMD" timeout "$((budget + 5))" python3 -I "$SDIR/bus_alerts.py" send \
        --state-dir "$STATE" --resident "$res" --max-age "$BUS_ALERT_MAX_AGE" "${since[@]}" \
        --max-seconds "$budget" 2>&1)
    rc=$?
    if [ -n "$out" ]; then
        heartbeat "$(printf '%s' "$out" | tr '\n' ' ' | cut -c1-300)"
    elif [ "$rc" -ne 0 ]; then
        heartbeat "bus alerts failed (rc=$rc)"
    fi
}
send_bus_alerts

# --- 8. Deliver notices the stream or the router could not send (outbox) ---
# Escalation runs without NoNewPrivileges, so a setuid MTA works here. The line goes to the log BEFORE the
# result line (the recipient test reads the last one).
drain_budget=$(step_timeout "$DRAIN_TIMEOUT")
if [ -z "$drain_budget" ]; then
    heartbeat "skipped: outbox drain (run budget spent, retried next run)"
else
    DRAIN_OUT=$(SENTINEL_ATLAS="$ATLAS" SENTINEL_STATE_DIR="${SENTINEL_STATE_DIR:-$STATE}" SENTINEL_EMAIL="$HUMAN" \
        SENTINEL_NOTIFY_CMD="$NOTIFY_CMD" timeout "$((drain_budget + 5))" python3 "$SDIR/notify.py" drain "$drain_budget" 2>&1)
    DRAIN_RC=$?
    # A failed drain (unusable outbox, timeout, crash) is logged with its diagnostics, never swallowed.
    if [ "$DRAIN_RC" -ne 0 ]; then
        heartbeat "outbox drain failed (rc=$DRAIN_RC): $(printf '%s' "$DRAIN_OUT" | tr '\n' ' ' | cut -c1-300)"
    elif [ -n "$DRAIN_OUT" ]; then
        heartbeat "$DRAIN_OUT"
    fi
fi

# --- 9. Daily agent-action digest (UTC); a queued notice counts as handed off ---
# Validate before arithmetic: Bash otherwise interprets leading zeroes as octal,
# and arbitrary values as arithmetic expressions (including variable references).
digest_parse_hour() {
    local value=$1 label=$2 cleaned
    if [[ "$value" =~ ^0*([0-9]|1[0-9]|2[0-3])$ ]]; then
        REPLY=$((10#${BASH_REMATCH[1]}))
    else
        cleaned=$(printf '%s' "${value:0:16}" | LC_ALL=C tr -cd '[:print:]')
        printf -v cleaned '%q' "$cleaned"
        heartbeat "digest: invalid $label=$cleaned, using 7"
        REPLY=7
    fi
}
digest_parse_hour "$DIGEST_HOUR" SENTINEL_DIGEST_HOUR
DIGEST_HOUR=$REPLY
digest_parse_hour "$(date -u +%H)" 'current UTC hour'
digest_current_hour=$REPLY
digest_day=$(date -u +%F)
digest_marker="$STATE/digest-$digest_day"
if (( digest_current_hour >= DIGEST_HOUR )) && [ ! -e "$digest_marker" ]; then
    digest_budget=$(step_timeout "$DIGEST_TIMEOUT")
    if [ -z "$digest_budget" ]; then
        heartbeat "skipped: digest (run budget spent, retried next run)"
    elif SENTINEL_ATLAS="$ATLAS" SENTINEL_STATE_DIR="${SENTINEL_STATE_DIR:-$STATE}" SENTINEL_EMAIL="$HUMAN" \
        SENTINEL_NOTIFY_CMD="$NOTIFY_CMD" timeout "$digest_budget" python3 "$SDIR/digest.py" send; then
        touch "$digest_marker"
        for marker in "$STATE"/digest-*; do
            [ "$marker" = "$digest_marker" ] || rm -f -- "$marker"
        done
    else
        heartbeat "digest failed (retried next run)"
    fi
fi

# --- Result ---
# No recipient = nobody can be told: that is never "ok", whatever the checks found.
# A configured notify command is a recipient too (a phone push, a chat webhook); only both empty is UNKNOWN.
if [ -z "$HUMAN" ] && [ -z "$NOTIFY_CMD" ]; then
    heartbeat "UNKNOWN: no recipient configured (SENTINEL_EMAIL and SENTINEL_NOTIFY_CMD are empty)${KINDS:+; PROBLEM: $KINDS}"
    exit 2
fi
if [ "${#PTEXT[@]}" -gt 0 ]; then
    heartbeat "PROBLEM: $KINDS"
    exit 1
fi

# SE-9, D-AM-20: the external heartbeat is written BEFORE the ok line: the session sensor reads only the
# last line of the log and reports every line that does not start with `ok (`.
if [ -n "${SENTINEL_HEARTBEAT_URL:-}" ]; then
    ping_budget=$(step_timeout "$PING_TIMEOUT")
    if [ -z "$ping_budget" ]; then
        heartbeat "skipped: external heartbeat (run budget spent, retried next run)"
    elif timeout "$ping_budget" python3 -I "$SDIR/notify.py" ping; then
        heartbeat "external heartbeat: sent"
    else
        heartbeat "external heartbeat: FAILED"
    fi
fi
# Silence on the problems side = health. But we write the heartbeat ALWAYS.
heartbeat "ok (patrol alive, ${NOTES:-resident alive}, stream alive, no unacknowledged alerts)"
exit 0
