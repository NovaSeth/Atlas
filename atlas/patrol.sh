#!/usr/bin/env bash
# Atlas patrol: the periodic tripwire, independent of any AI session. Run from cron every 30 min.
# Collects sensor results (atlas check, job contracts, SSH, resource/cert thresholds, HTTP probes,
# silent failures), writes drift to drift.log and raises the ALERT flag, which the session sensor reads
# cheaply. Report bridges ($SENTINEL_ATLAS/bridges.d/*) can hand a report to the human (REPORT-TO-SEND).
# The baseline is changed ONLY by a human or the resident, deliberately (atlas.py bless) - never here.
# Zero LLM: nothing here depends on a live session.
set -uo pipefail
# The whole run goes under nice -n 10: the patrol must not push services out (1 vCPU).
# Re-exec before cd, because $0 may be a relative path.
if [ -z "${PATROL_NICE:-}" ]; then
    export PATROL_NICE=1
    exec nice -n 10 bash "$0" "$@"
fi
# State files are never group- or other-writable, whatever umask cron gives us (login umask is 002 on Debian):
# a member of the state group (the resident) must not be able to edit the baseline or the logs by hand.
umask 027
# CODE = where this script lives (sensors are called by absolute path); STATE = where every file the
# patrol writes lives (SENTINEL_ATLAS, default: next to the code). The state dir is created when missing:
# a fresh deploy must not fail silently.
CODE=$(cd "$(dirname "$0")" && pwd) || exit 1
STATE=${SENTINEL_ATLAS:-$CODE}
mkdir -p "$STATE" || exit 1
cd "$STATE" || exit 1
export SENTINEL_ATLAS="$STATE"
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$CODE/lib.sh"
atlas_load_env "$STATE"     # $STATE/sentinel.env; variables already in the environment win

# Time limits for EACH sensor (s). A healthy full run takes about 30 s on one vCPU. The limit protects
# against a hung sensor that would block the whole patrol (and the heartbeat): exceeding it = "unknown",
# not silence.
T_CHECK=${PATROL_T_CHECK:-100}
T_JOBS=${PATROL_T_JOBS:-30}
T_SSH=${PATROL_T_SSH:-40}
T_THRESHOLDS=${PATROL_T_THRESHOLDS:-30}
T_SILENT=${PATROL_T_SILENT:-$T_THRESHOLDS}
T_REPORT=${PATROL_T_REPORT:-20}
# 10 vhosts x 10 s fetch timeout would be 100 s worst case; healthy runs take ~2 s. 90 s keeps the
# patrol well inside its 30 min cadence and turns a hang into "unknown".
T_HTTP=${PATROL_T_HTTP:-90}

STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)
SECTIONS=""    # alert body (no timestamps!); texts come from the i18n catalog (SENTINEL_LANG)
ALARMS=""      # names of sensors in alarm (for the heartbeat)
UNKNOWN=""     # names of sensors that could not judge
SEC_NAMES=()   # one entry per ALERT section (bus events are emitted per section)
SEC_BODIES=()
SEC_REASONS=()   # D-AM-10: cleaned UNKNOWN reasons shown in the bus evidence (the fingerprint keeps digests)
SEC_FINDINGS=()  # D-AM-10: cleaned findings printed next to an UNKNOWN contract

# Report bridges: every executable file in $STATE/bridges.d/ (sorted, each under the T_REPORT limit)
# may print a report that must reach the human through the session. Non-empty stdout becomes one
# section of REPORT-TO-SEND, which the session sensor announces. A bridge keeps its own "already
# reported" marker in $SENTINEL_ATLAS (exported above). Silent or failing bridges add nothing.
REPORTS=""
if [ -d "$STATE/bridges.d" ]; then
    for bridge in "$STATE"/bridges.d/*; do
        if [ ! -f "$bridge" ] || [ ! -x "$bridge" ]; then continue; fi
        bname=${bridge##*/}; bname=${bname%.*}
        out=$(timeout "$T_REPORT" "$bridge" 2>/dev/null)
        [ -n "$out" ] || continue
        { echo "=== $STAMP NEW REPORT ($bname) ==="; echo "$out"; } >> drift.log
        REPORTS+="${REPORTS:+$'\n'}$(t patrol.report_header bridge="$bname")"$'\n'"$out"
    done
fi
if [ -n "$REPORTS" ]; then
    # staging file, then reports.py publish: the session sensor polls REPORT-TO-SEND and must never see it half written,
    # and a report nobody delivered yet is never replaced unseen (D-AM-47): it is first kept as
    # REPORT-TO-SEND.undelivered.<sha256> (at most SENTINEL_UNDELIVERED_KEEP of them, D-AM-48). The staging file is
    # a fresh, exclusively created .REPORT-TO-SEND.new.<pid>.XXXXXX per run (the pid of this run: reports.py recovers a stage only when that pid is dead) (never a fixed name that could share an inode
    # with the waiting report); mktemp makes it 0600, the report is 0640 as before (the resident reads it by group).
    # When the helper cannot publish, the old report stays and the new text stays in the staging file (it is archived
    # by the next run) and in drift.log above.
    if STAGE=$(mktemp .REPORT-TO-SEND.new.$$.XXXXXX 2>/dev/null) && chmod 0640 "$STAGE" &&
        { echo "$STAMP"; echo "$REPORTS"; } > "$STAGE"; then
        python3 "$CODE/reports.py" publish "$STATE" "$STAGE" \
            || echo "$STAMP report not published, the new text is in $STAGE (see the NEW REPORT blocks above)" >> drift.log
    else
        echo "$STAMP report not published: the staging file could not be written (see the NEW REPORT blocks above)" >> drift.log
        if [ -n "${STAGE:-}" ]; then rm -f -- "$STAGE"; fi
    fi
fi

# The heartbeat must be INDEPENDENT of whether things are healthy: every run leaves a trace,
# and its CONTENT says in what state: ok / alarm (...) / unknown (...).
heartbeat() {
    echo "$STAMP $*" >> heartbeat.log
    tail -n 500 heartbeat.log > heartbeat.log.tmp && mv heartbeat.log.tmp heartbeat.log
}

# Sensor contract: 0 clean, 1 findings (stdout), 2 unknown (stderr says why), anything else or a timeout is
# also "unknown" - NEVER "clean". D-AM-10 extensions:
#  - exit 1 with EMPTY stdout is a crash (Python exits 1 on a traceback), not a finding: UNKNOWN;
#  - on exit 2 a sensor may ALSO print findings on stdout: they are appended under the reasons, and the
#    fingerprint carries a digest of the reasons and of the findings, so a changed reason or a new
#    finding is a new bus event (the 300 characters of stderr shown in ALERT are only an excerpt).
digest() { printf '%s' "$1" | sha256sum | cut -c1-12; }
# clean_lines <max-lines> <chars>: stdin as a list of cleaned lines for the bus evidence. First line of the
# output is "MORE=<n>" (non-blank lines left out), then the kept lines: the first max-1 and ALWAYS the last one
# (the newest finding is the one that changed the fingerprint). Each line goes through atlas_clean.
clean_lines() {
    local max="$1" lim="$2" all=() n i
    mapfile -t all < <(grep -v '^[[:space:]]*$')
    n=${#all[@]}
    if [ "$n" -le "$max" ]; then
        echo "MORE=0"
        for ((i = 0; i < n; i++)); do printf '%s' "${all[$i]}" | atlas_clean "$lim"; echo; done
    else
        echo "MORE=$((n - max))"
        for ((i = 0; i < max - 1; i++)); do printf '%s' "${all[$i]}" | atlas_clean "$lim"; echo; done
        printf '%s' "${all[$((n - 1))]}" | atlas_clean "$lim"; echo
    fi
}
# $1 name  $2 limit-s  $3 section-header  rest: command
run_sensor() {
    local name="$1" t="$2" header="$3" out err rc errfull errt body fp section reasons="" found=""
    shift 3
    # no temp file = no way to capture stderr: stop with one heartbeat line instead of running with 2>""
    err=$(mktemp) || { heartbeat "$(t patrol.mktemp_failed)"; exit 1; }
    out=$(timeout "$t" "$@" 2>"$err"); rc=$?
    errfull=$(cat "$err"); rm -f "$err"
    errt=$(printf '%s' "$errfull" | tr '\n' ' ' | head -c 300)
    case $rc in
        0) return ;;
        1) if [ -n "$out" ]; then
               ALARMS+="${ALARMS:+, }$name"; SECTIONS+="${SECTIONS:+$'\n'}== $header =="$'\n'"$out"
               SEC_NAMES+=("$header"); SEC_BODIES+=("$out"); SEC_REASONS+=(""); SEC_FINDINGS+=(""); return
           fi
           body=$(t patrol.empty_body stderr="$(printf '%s' "$errfull" | atlas_clean 300)")
           section=$(t patrol.unknown_empty name="$name" body="$body"); fp=$body; reasons=$(printf '%s\n' "$body" | clean_lines 10 200) ;;
        124) body="timeout ${t} s"
             section=$(t patrol.unknown_timeout name="$name" limit="$t"); fp=$body; reasons=$(printf '%s\n' "$body" | clean_lines 10 200) ;;
        *) section=$(t patrol.unknown_code name="$name" rc="$rc" stderr="$errt"); fp="code $rc"; reasons=$(printf '%s\n' "$errfull" | clean_lines 10 200)
           [ -n "$errfull" ] && fp+=" stderr:$(digest "$errfull")"
           if [ -n "$out" ]; then
               section+=$'\n'"$out"; fp+=" findings:$(digest "$out")"
               found=$(printf '%s\n' "$out" | clean_lines 20 200)
           fi ;;
    esac
    UNKNOWN+="${UNKNOWN:+, }$name"; SECTIONS+="${SECTIONS:+$'\n'}$section"
    SEC_NAMES+=("UNKNOWN: $name"); SEC_BODIES+=("$fp"); SEC_REASONS+=("$reasons"); SEC_FINDINGS+=("$found")
}
# Works for a sensor that, on exit 2, says why on stderr (atlas.py thresholds, ssh).
# Section headers are fixed English identifiers (they are part of the bus fingerprint), not catalog texts.
run_sensor 'atlas-drift' "$T_CHECK" 'ATLAS DRIFT' python3 "$CODE/atlas.py" check
run_sensor 'cron-jobs' "$T_JOBS" 'CRON JOBS' "$CODE/jobs.sh"
run_sensor 'ssh-logins' "$T_SSH" 'SSH: LOGINS FROM UNKNOWN IP' python3 "$CODE/sensors/ssh_logins.py" --text
run_sensor 'thresholds' "$T_THRESHOLDS" 'RESOURCE AND CERTIFICATE THRESHOLDS' python3 "$CODE/atlas.py" thresholds

# HTTP probes: every vhost answers with the expected first status code; optional extra URLs answer 200.
run_sensor 'http-probes' "$T_HTTP" 'HTTP PROBES' python3 "$CODE/sensors/http_probes.py"

# Silent failures live in `vitals`, which by design is NOT diffed (it changes
# every run). The diff will not catch them, so we ask about them directly - knowing about a failure
# without reporting it to anyone is an ornament. Same contract as every sensor: 0 clean,
# 1 failures (stdout), 2 cannot judge (stderr says why), timeout/other = unknown.
run_sensor 'silent-failures' "$T_SILENT" 'SILENT FAILURES (timer services ending in error)' python3 "$CODE/atlas.py" silent

# D-AM-47/D-AM-48: archives of undelivered reports (REPORT-TO-SEND.undelivered.<sha256>) wait for a human. The
# LLM-free escalation acts on ALERT only, so while any archive exists it is an ALERT section. Counted after this
# run's own archiving and pruning; the body has no timestamps (write_alert compares bodies). Names are matched
# exactly: a hostile or foreign file name is never counted and never printed.
undelivered_reports() {
    local f n names=() total shown=5 i body
    for f in "$STATE"/REPORT-TO-SEND.undelivered.*; do
        n=${f##*/}
        [[ $n =~ ^REPORT-TO-SEND\.undelivered\.[0-9a-f]{64}(\.[1-4])?$ ]] || continue
        if [ ! -f "$f" ] || [ -L "$f" ]; then continue; fi
        names+=("$n")
    done
    total=${#names[@]}
    if [ "$total" -eq 0 ]; then return 0; fi
    body=$(t patrol.undelivered_count count="$total")
    for ((i = 0; i < total && i < shown; i++)); do body+=$'\n'"  ${names[$i]}"; done
    if [ "$total" -gt "$shown" ]; then body+=$'\n'"  $(t patrol.undelivered_more count="$((total - shown))")"; fi
    body+=$'\n'"$(t patrol.undelivered_clear)"
    ALARMS+="${ALARMS:+, }undelivered-reports"; SECTIONS+="${SECTIONS:+$'\n'}== UNDELIVERED REPORTS =="$'\n'"$body"
    SEC_NAMES+=("UNDELIVERED REPORTS"); SEC_BODIES+=("$body"); SEC_REASONS+=(""); SEC_FINDINGS+=("")
}
undelivered_reports

# We change ALERT ONLY when the CONTENT changed (everything except the first line). The first
# line = time the content FIRST appeared. Reason: escalation.sh computes the alert age from the
# file's mtime and compares it with ALERT.acked; rewriting on every run reset the age (an alert
# with no recipient never escalated) and invalidated the acknowledgement.
# Implementation: a bash function (one text comparison, no extra file/language).
write_alert() {
    if [ -f ALERT ] && [ "$(tail -n +2 ALERT)" = "$1" ]; then
        return 0
    fi
    { echo "=== $STAMP ALERT CHANGED ==="; echo "$1"; } >> drift.log
    # A new continuous episode starts when ALERT is created from nothing. escalation.sh measures
    # the alert age from ALERT.since, so a body that changes every run still escalates.
    [ -f ALERT ] || : > ALERT.since
    # Atomic: temp file in the SAME directory, then mv (rename). A `>` truncation shows readers an
    # empty ALERT for a moment (seen in practice: the session sensor read it empty).
    { echo "$STAMP"; echo "$1"; } > ALERT.tmp && mv -f ALERT.tmp ALERT
}

# --- Bus wiring: one event per ALERT section that is NEW or CHANGED ---
# Only the CLI of sentinel/bus.py is used (emit --json). SENTINEL_BUS_CMD overrides it for tests.
# Fingerprint = section name + first 16 hex of sha256(body): no timestamps, and a changed
# body is a different fingerprint, so the bus dedup cannot swallow a real change.
# State file bus-sections.state holds the fingerprints already emitted successfully. A section
# whose emit failed is not recorded, so the next run retries it. State is rebuilt from the
# sections present now, so a cleared section that comes back emits again.
# Emit failures NEVER affect the patrol: at most one line in drift.log per run.
REPO_ROOT=$(cd "$CODE/.." && pwd)
BUS_CMD=${SENTINEL_BUS_CMD:-"python3 $REPO_ROOT/sentinel/bus.py"}
bus_available() {
    [ -n "${SENTINEL_BUS_CMD:-}" ] || [ -f "$REPO_ROOT/sentinel/bus.py" ]
}
section_json() {   # $1=name $2=fingerprint $3=body $4=confidence $5=message $6=reasons $7=findings
    # D-AM-10: UNKNOWN sections show cleaned text in the evidence; the digests stay in the fingerprint only
    python3 -I -c '
import json, sys
name, fp, body, conf, msg, reasons, found = sys.argv[1:8]
ev = {"section": name, "body": body[:500]}
def lines(text, cap):
    # first row "MORE=<n>", then the cleaned lines (clean_lines in patrol.sh)
    rows = text.split("\n") if text else []
    more = int(rows[0][5:]) if rows and rows[0].startswith("MORE=") else 0
    return [r[:200] for r in rows[1:] if r][:cap], more
if reasons or found:
    rl, rmore = lines(reasons, 10)
    fl, fmore = lines(found, 20)
    ev = {"section": name, "reasons": rl, "findings": fl,
          "body": (" ".join(rl) + (" " if rl and fl else "") + " ".join(fl))[:600]}
    if rmore:
        ev["reasons_more"] = rmore
    if fmore:
        ev["findings_more"] = fmore
print(json.dumps({"sensor": "atlas.patrol", "severity": "alert", "confidence": conf,
                  "what": "ALERT section: " + name, "message": msg, "evidence": ev,
                  "command": "bash atlas/patrol.sh", "fingerprint": fp}))' "$1" "$2" "$3" "$4" "$5" "$6" "$7"
}
emit_sections() {
    local i name body fp conf json failed=0 newstate="" prev=""
    [ -f bus-sections.state ] && prev=$(cat bus-sections.state)
    if ! bus_available; then
        echo "$STAMP bus unavailable (no sentinel/bus.py): ALERT section events not emitted" >> drift.log
        return 0
    fi
    for i in "${!SEC_NAMES[@]}"; do
        name=${SEC_NAMES[$i]}; body=${SEC_BODIES[$i]}
        fp="atlas.patrol:${name}:$(printf '%s' "$body" | sha256sum | cut -c1-16)"
        if printf '%s\n' "$prev" | grep -qxF -- "$fp"; then
            newstate+="$fp"$'\n'
            continue
        fi
        conf=measured; case $name in UNKNOWN:*) conf=unknown ;; esac
        json=$(section_json "$name" "$fp" "$body" "$conf" "$(t patrol.section_message section="$name")" "${SEC_REASONS[$i]}" "${SEC_FINDINGS[$i]}") || { failed=1; continue; }
        # shellcheck disable=SC2086  # BUS_CMD is deliberately word-split (command + script path)
        if timeout 20 $BUS_CMD emit --json "$json" >/dev/null 2>&1; then
            newstate+="$fp"$'\n'
        else
            failed=1
        fi
    done
    [ "$failed" -eq 1 ] && echo "$STAMP bus emit failed for at least one ALERT section (retry next run)" >> drift.log
    printf '%s' "$newstate" > bus-sections.state.tmp && mv -f bus-sections.state.tmp bus-sections.state
    return 0
}

if [ -n "$SECTIONS" ]; then
    write_alert "$SECTIONS"
    emit_sections || true
    if [ -n "$UNKNOWN" ]; then
        heartbeat "unknown ($UNKNOWN)${ALARMS:+; alarm ($ALARMS)}"
    else
        heartbeat "alarm ($ALARMS)"
    fi
    exit 1
fi

# An alarm must be able to GO OUT. An alarm that does not go out on its own is the same problem
# as an alarm that burns for a week: it teaches that red means nothing.
if [ -f ALERT ]; then
    echo "$STAMP alert cleared (clean run)" >> drift.log
    rm -f ALERT ALERT.since bus-sections.state
fi
heartbeat "ok"
exit 0
