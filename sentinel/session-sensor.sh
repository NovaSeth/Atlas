#!/usr/bin/env bash
# Event sensor for the LLM session. Emits a line ONLY when the state CHANGES to bad
# or when it returns to good. Silence = nothing changed.
#
# Why this exists: a patrol loop INSIDE an AI session re-reads the whole session context on
# every tick. Measured once: a context of ~800k tokens times ~130 ticks = about 100 million input
# tokens in one day, for a patrol that found nothing in 99% of cases. Polling was replaced by
# listening: run this script under the agent's Monitor-like tool; it costs 0 while nothing happens.
#
# NOTE: this sensor's silence is NOT proof of health - if it dies itself, it is silent
# just the same. That is what sentinel-escalation.timer is for (systemd, independent of this
# session), which mails the human when the patrol or the resident goes quiet.
set -uo pipefail
# Arguments: none (endless, under a Monitor tool) or `--once [--reset]` (D-KR-28/29/30): run as a background
# command that exits after the first burst, so the agent is woken once per real event and not every time a
# Monitor expires. --reset forgets the saved key (first arm of a session); later arms omit it.
ONCE=0; RESET=0
for arg in "$@"; do
    case "$arg" in
        --once) ONCE=1 ;;
        --reset) RESET=1 ;;
        *) echo "usage: session-sensor.sh [--once [--reset]]" >&2; exit 2 ;;
    esac
done
if [ "$RESET" = 1 ] && [ "$ONCE" != 1 ]; then
    echo "usage: session-sensor.sh [--once [--reset]]" >&2
    exit 2
fi
# Code location comes from this script's own path, never from the state dir.
SDIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ATLAS=${SENTINEL_ATLAS:-$SDIR/../atlas}
# shellcheck source-path=SCRIPTDIR source=../atlas/lib.sh
. "$SDIR/../atlas/lib.sh"
# D-AM-8: this runs as the operator, sentinel.env belongs to the Atlas account: settings only, never a command or a
# loader variable (SENTINEL_BUS_CMD, LD_PRELOAD, PYTHONPATH, BASH_ENV ...). SENTINEL_BUS_CMD stays environment-only.
atlas_load_env_restricted "$ATLAS"
ESCALATION_LOG=${SENTINEL_ESCALATION_LOG:-${SENTINEL_STATE:-$ATLAS/runtime}/escalation.log}
# Interval overridable ONLY for tests; 120 s in production.
INTERVAL=${SENTINEL_INTERVAL:-120}
# Real-time bus events: `bus.py follow` runs as a child of this script and writes
# straight to our stdout, so both streams reach the Monitor through ONE pipe. Each side emits whole
# lines (python flushed via PYTHONUNBUFFERED, bash echo), and a line below PIPE_BUF is atomic,
# so lines never interleave mid-line.
# --min-severity alert: info/warning events must not wake the session. --dedup-seconds 3600: the
# same fingerprint at most once an hour (a new fingerprint always passes). --from-end: no replay of
# old events on every restart. --redact-untrusted: events from sensors that carry attacker text show only
# their sensor name and a digest (audit 3). --max-per-hour: at most N lines an hour reach the agent, plus
# one summary line when an hour closes with suppressed events (audit 9).
# When bus.py is absent the sensor works exactly as before. SENTINEL_BUS_CMD (environment only) overrides it (tests).
REPO_ROOT=$(cd "$SDIR/.." && pwd)
BUS_CMD=${SENTINEL_BUS_CMD:-"python3 -I $REPO_ROOT/sentinel/bus.py"}
MAIN_PID=$$
BUS_FILE=${SENTINEL_BUS_FILE:-$ATLAS/events.jsonl}
STATE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/session-sensor.XXXXXX")
FIRED="$STATE_DIR/fired"   # --once: exists as soon as any line was printed (the burst has started)
ONCE_DIR=""; KEYF=""; MARKF=""; once_notice_done=0
if [ "$ONCE" = 1 ]; then
    umask 077
    # D-KR-30: state lives in the resident wake dir (bus.py wake-dir = wake_state_dir()), never the Atlas state
    # dir: the resident cannot write there. Files: sensor-key, sensor-bus-mark ("offset inode"), sensor-seen.
    # Not usable: the run goes on in memory and says so once on stdout (not part of the burst).
    once_unusable() {
        [ "$once_notice_done" = 1 ] && return 0
        once_notice_done=1
        echo "ATLAS SENSOR: once state not usable ($1); running in memory, a re-arm may repeat a standing alert"
    }
    # a state file that is a symlink is never written through: the whole once state is unusable then
    safe_write_target() { [ ! -L "$1" ]; }
    cand=${SENTINEL_SENSOR_STATE_DIR:-$(python3 -I "$SDIR/bus.py" wake-dir "$BUS_FILE" 2>/dev/null)}
    if [ -n "$cand" ] && { [ -d "$cand" ] || mkdir -m 700 "$cand" 2>/dev/null; } && [ -d "$cand" ] \
        && safe_write_target "$cand/sensor-seen" && safe_write_target "$cand/sensor-key" \
        && safe_write_target "$cand/sensor-bus-mark" \
        && ( : >> "$cand/sensor-seen" ) 2>/dev/null && ( : >> "$cand/sensor-key" ) 2>/dev/null; then
        ONCE_DIR=$cand
        KEYF="$ONCE_DIR/sensor-key"; MARKF="$ONCE_DIR/sensor-bus-mark"
        [ "$RESET" = 1 ] && : > "$KEYF"
        # keep only the last hour of the seen file: older entries no longer dedupe anything
        awk -v c="$(( $(date +%s) - 3600 ))" '$1 >= c' "$ONCE_DIR/sensor-seen" > "$STATE_DIR/seen.new" 2>/dev/null \
            && cat "$STATE_DIR/seen.new" > "$ONCE_DIR/sensor-seen" 2>/dev/null
    else
        if [ -n "$cand" ] && [ -d "$cand" ] && { [ -L "$cand/sensor-seen" ] || [ -L "$cand/sensor-key" ] \
            || [ -L "$cand/sensor-bus-mark" ]; }; then once_unusable "symlink in $cand"; else
            once_unusable "${cand:-no state directory}"; fi
    fi
    # Stops everything this run started, however it ends (normal, SIGTERM, SIGINT); SIGKILL is covered by
    # the orphan guard below.
    descendants() {
        local c
        for c in $(pgrep -P "$1" 2>/dev/null); do echo "$c"; descendants "$c"; done
    }
    once_cleanup() {
        trap - EXIT TERM INT
        # D-KR-30: the mark is never moved at exit: it stays the position recorded when the follower started, so
        # an alert appended just before exit and not yet read is replayed (and deduped via the seen file) next run.
        local pids p
        pids=$(descendants "$$")
        # shellcheck disable=SC2086
        [ -n "$pids" ] && kill $pids 2>/dev/null
        sleep 0.2
        for p in $pids; do kill -0 "$p" 2>/dev/null && kill -9 "$p" 2>/dev/null; done
        rm -rf "$STATE_DIR"
        return 0
    }
    trap once_cleanup EXIT
    trap 'exit 0' TERM INT
fi
if [ -n "${SENTINEL_BUS_CMD:-}" ] || [ -f "$REPO_ROOT/sentinel/bus.py" ]; then
    if [ -n "$ONCE_DIR" ]; then SEEN="$ONCE_DIR/sensor-seen"; else SEEN="$STATE_DIR/seen"; fi
    # "<epoch> <fingerprint>" of every bus line printed (live or replayed)
    { [ "$ONCE" = 1 ] && [ -n "$ONCE_DIR" ]; } || : > "$SEEN"
    # Replays the bus lines appended since byte offset $1 (inode $2 of the file at the time; a
    # different inode or a shorter file = rotation: replay from the start) through the same filter
    # as the follower: severity >= alert, a display key at most once per hour (shared via $SEEN).
    # stderr stays out of the stream; a state failure is reported by replay itself on stdout
    # ("ATLAS SENSOR: replay state not saved ...") and reaches the agent through this pipe.
    replay_gap() {
        python3 -I "$SDIR/bus.py" replay "$BUS_FILE" "$1" "$2" "$SEEN" --redact-untrusted 2>/dev/null
    }
    # Passes the follower's lines through. --once: the follower records seen keys itself, BEFORE it prints
    # (D-AM-7), so this only marks the burst. Monitor form: records every printed line's fingerprint (the
    # trailing [..]) so a replay after a follower restart does not print it again.
    track_seen() {
        local line fp
        while IFS= read -r line; do
            printf '%s\n' "$line"
            if [ "$ONCE" = 1 ]; then
                : > "$FIRED"
                continue
            fi
            fp=${line##*\[}; fp=${fp%\]*}
            printf '%s %s\n' "$(date +%s)" "$fp" >> "$SEEN"
        done
    }
    # Sets start_off/start_ino from the mark file ("offset inode [size]"); empty when there is none or it is damaged.
    load_mark() {
        start_off=""; start_ino=""
        if [ -n "$MARKF" ] && [ -r "$MARKF" ]; then read -r start_off start_ino _ < "$MARKF" || true; fi
        case "$start_off$start_ino" in *[!0-9]*) start_off=""; start_ino="" ;; esac
        [ -n "$start_ino" ] || start_off=""
    }
    (
        # A follower that exits (crash, EOF) is restarted after 30 s: a dead follower would be silence
        # that looks like health. 30 s keeps a crash loop from burning CPU on 1 vCPU.
        # --from-end alone would lose everything emitted during that gap, so the size and inode of the
        # bus file are recorded when each follower starts; the next one first replays what was
        # appended since (`bus.py replay`, with the same redaction). The first start has nothing to replay.
        # --once: the gap since the previous run is replayed first. The mark is the bus position the previous
        # follower had handled (it saves it as it goes, D-AM-7), so a re-arm replays only what is new; it is read
        # again after every follower restart. --reset keeps the mark, only the key goes.
        load_mark
        while kill -0 "$MAIN_PID" 2>/dev/null; do
            [ "$ONCE" = 1 ] && load_mark
            cur_ino=$(stat -c %i "$BUS_FILE" 2>/dev/null || echo 0)
            cur_off=$(stat -c %s "$BUS_FILE" 2>/dev/null || echo 0)
            if [ -n "$start_off" ]; then
                if [ "$ONCE" = 1 ]; then
                    replay_gap "$start_off" "$start_ino" | while IFS= read -r l; do printf '%s\n' "$l"; : > "$FIRED"; done
                else
                    replay_gap "$start_off" "$start_ino"
                fi
            fi
            start_off=$cur_off; start_ino=$cur_ino
            [ -n "$MARKF" ] && printf '%s %s\n' "$cur_off" "$cur_ino" > "$MARKF" 2>/dev/null
            # --once: the follower dedups through the seen file and saves its position in the mark file (D-AM-7)
            once_args=()
            if [ "$ONCE" = 1 ]; then
                once_args=(--seen-file "$SEEN")
                [ -n "$MARKF" ] && once_args+=(--mark-file "$MARKF")
            fi
            # shellcheck disable=SC2086  # BUS_CMD is deliberately word-split
            PYTHONUNBUFFERED=1 $BUS_CMD follow --min-severity alert --dedup-seconds 3600 --from-end \
                --redact-untrusted --max-per-hour "${SENTINEL_WAKE_MAX_PER_HOUR:-12}" "${once_args[@]}" > >(track_seen) &
            FPID=$!
            # Orphan guard: when this script is killed (even SIGKILL, which runs no trap), the
            # follower must not live on. Poll the parent every 2 s; cheap, no busy loop.
            while kill -0 "$MAIN_PID" 2>/dev/null && kill -0 "$FPID" 2>/dev/null; do sleep 2; done
            kill "$FPID" 2>/dev/null
            wait "$FPID" 2>/dev/null
            kill -0 "$MAIN_PID" 2>/dev/null && sleep "${SENTINEL_FOLLOW_RETRY:-30}"
        done
        [ "$ONCE" = 1 ] || rm -rf "$STATE_DIR"
    ) &
fi
# Change detection compares KEYS (full content hashes / normalised text); only the DISPLAYED
# text is truncated. prev holds the key of the last state.
prev=""
if [ -n "$KEYF" ]; then read -r prev < "$KEYF" || true; fi
while true; do
    cur=""   # displayed text
    key=""   # state key for change detection
    # We compare the alert CONTENT without the first line (timestamp of first appearance):
    # otherwise the same content would wake the session on every patrol run (SENTINEL anti-
    # pattern: a timestamp inside compared text). The content itself (from ALERT) is for the human.
    # An acknowledgement is valid only if ALERT.acked is at least as new as ALERT - exactly the
    # rule of escalation.sh; an older ack must not silence a newer alert.
    if [ -f "$ATLAS/ALERT" ]; then
        acked=0
        [ -f "$ATLAS/ALERT.acked" ] && \
            [ "$(stat -c %Y "$ATLAS/ALERT.acked" 2>/dev/null || echo 0)" -ge "$(stat -c %Y "$ATLAS/ALERT" 2>/dev/null || echo 0)" ] && acked=1
        if [ "$acked" -eq 0 ]; then
            body=$(tail -n +2 "$ATLAS/ALERT")
            # ANSI sequences, control and format characters (zero-width, bidi overrides) from untrusted
            # text in ALERT must not reach the terminal or the agent reading this line; letters in any
            # language stay (SENTINEL_LANG=pl). 300 characters, newlines become spaces.
            cur="ATLAS ALERT: $(printf '%s' "$body" | python3 -I "$SDIR/untrusted.py" clean-unicode 300)"
            key="alert:$(printf '%s' "$body" | sha256sum | cut -d' ' -f1)"
        fi
    fi
    if [ -f "$ATLAS/REPORT-TO-SEND" ]; then
        cur="${cur:+$cur | }REPORT waiting to be sent (REPORT-TO-SEND)"
        key="${key:+$key | }report"
    fi
    # B-AM-17 (D-AM-48): a report the patrol replaced is kept as REPORT-TO-SEND.undelivered.<sha256>. Only exact
    # names of regular files are used (never a symlink); the line names the newest in full, which is safe to print
    # because the name is 64 hex digits. The key holds the sorted names, so a new archive prints once, a re-arm
    # repeats nothing, and --reset repeats a standing one like a standing ALERT.
    arch_names=(); newest=""; newest_t=-1
    for f in "$ATLAS"/REPORT-TO-SEND.undelivered.*; do
        n=${f##*/}
        [[ $n =~ ^REPORT-TO-SEND\.undelivered\.[0-9a-f]{64}(\.[1-4])?$ ]] || continue
        if [ ! -f "$f" ] || [ -L "$f" ]; then continue; fi
        arch_names+=("$n")
        mt=$(stat -c %Y "$f" 2>/dev/null || echo 0)
        if [ "$mt" -ge "$newest_t" ]; then newest=$n; newest_t=$mt; fi
    done
    if [ "${#arch_names[@]}" -gt 0 ]; then
        cur="${cur:+$cur | }UNDELIVERED REPORT archive: $newest (${#arch_names[@]} waiting)"
        key="${key:+$key | }archives:$(printf '%s\n' "${arch_names[@]}" | sha256sum | cut -d' ' -f1)"
    fi
    last=$(tail -1 "$ESCALATION_LOG" 2>/dev/null || true)
    if [ -n "$last" ] && ! printf '%s' "$last" | grep -q ' ok ('; then
        # the log line is host text too: same filter as the ALERT excerpt (ANSI, control and format characters)
        last_clean=$(printf '%s' "$last" | python3 -I "$SDIR/untrusted.py" clean-unicode 300)
        cur="${cur:+$cur | }ESCALATION REPORTS: $last_clean"
        # the leading ISO timestamp differs on every run: compare the rest only
        key="${key:+$key | }escalation:${last#* }"
    fi
    if [ "$key" != "$prev" ]; then
        if [ -n "$KEYF" ]; then
            printf '%s\n' "$key" > "$KEYF" 2>/dev/null || once_unusable "write failed"
        fi
        if [ -n "$cur" ]; then
            echo "$(date '+%H:%M') $cur"
            [ "$ONCE" = 1 ] && : > "$FIRED"
        elif [ "$ONCE" != 1 ]; then
            # D-KR-28: in --once mode a transition to clear is saved but never printed and never ends the run
            echo "$(date '+%H:%M') clear — previous event has subsided"
        fi
    fi
    prev="$key"
    if [ "$ONCE" = 1 ]; then
        # D-KR-28: wait in 1 s ticks so a bus line ends the run promptly; after the first printed line wait
        # SENTINEL_ONCE_SETTLE (2 s) for lines of the same moment, then exit 0 (the EXIT trap stops all children).
        ticks=${INTERVAL%%.*}; [ "${ticks:-0}" -ge 1 ] 2>/dev/null || ticks=1
        i=0
        while [ "$i" -lt "$ticks" ] && [ ! -e "$FIRED" ]; do sleep 1; i=$((i + 1)); done
        if [ -e "$FIRED" ]; then
            sleep "${SENTINEL_ONCE_SETTLE:-2}"
            exit 0
        fi
    else
        sleep "$INTERVAL"
    fi
done
