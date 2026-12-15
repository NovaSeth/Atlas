#!/usr/bin/env bash
# Starts the AI resident session in `screen` after a (re)boot. Run by atlas-resident.service
# (examples/systemd/atlas-resident.service); not an official Claude Code feature.
#
# Config: an env file (RESIDENT_ENV, default /etc/atlas/resident.env), see examples/resident/resident.env.
# Exit codes: 0 = started, or nothing to do (off switch, session already running);
#             1 = network down; 2 = bad setup (env file, RESIDENT_DIR, RESIDENT_EXTRA_ARGS);
#             3 = a login is missing (human must log in); 4 = claude binary missing.
# Exit 3 makes systemd mark the unit failed; Atlas's escalation (SENTINEL_RESIDENT_UNIT=atlas-resident.service)
# then reports the resident dead to the human.
# --dry-run prints every decision and the final command line instead of executing (used by the tests).
set -uo pipefail

DRY=0
[ "${1:-}" = "--dry-run" ] && DRY=1

log() { echo "start-resident: $*" >&2; }

# D-AM-63: where the root revive leaves its stamp (sentinel/revive.py). Read from this script's own environment BEFORE the
# env file is parsed, like RESIDENT_ENV_TRUSTED_*: harness-only (tests), never an env-file key, so the agent account
# cannot point it elsewhere.
REVIVE_DIR="${RESIDENT_REVIVE_DIR:-/var/lib/atlas-revive}"
# The uid that must own the stamp and its ancestors: the env-file trusted uid (root) unless a harness says otherwise
# (RESIDENT_REVIVE_TRUSTED_UID, tests only, same rules as RESIDENT_ENV_TRUSTED_UID).
REVIVE_TRUSTED_UID="${RESIDENT_REVIVE_TRUSTED_UID:-${RESIDENT_ENV_TRUSTED_UID:-0}}"

ENV_FILE="${RESIDENT_ENV:-/etc/atlas/resident.env}"
if [ ! -r "$ENV_FILE" ]; then
    log "env file $ENV_FILE not readable"
    exit 2
fi
# The file is parsed (never executed) and sets the trust level (RESIDENT_PERMISSION_MODE, RESIDENT_EXTRA_ARGS): the
# agent account must never be able to raise its own trust level. So only a regular file owned by the trusted uid
# (root, 0) that nobody else can write is accepted. RESIDENT_ENV_TRUSTED_UID is read from this script's own
# environment BEFORE anything is sourced, so the env file cannot change it; it is set only by a test harness,
# never in the env file or the unit.
if [ ! -f "$ENV_FILE" ] || [ -L "$ENV_FILE" ]; then
    log "env file $ENV_FILE must be owned by root and not group/other-writable (it is not a regular file)"
    exit 2
fi
read -r env_uid env_mode < <(stat -c '%u %a' "$ENV_FILE")
if [ "$env_uid" != "${RESIDENT_ENV_TRUSTED_UID:-0}" ] || [ $((8#$env_mode & 8#022)) -ne 0 ]; then
    log "env file $ENV_FILE must be owned by root and not group/other-writable"
    exit 2
fi
# A SENTINEL_ATLAS from the unit wins over the one in the env file.
unit_atlas="${SENTINEL_ATLAS:-}"
# The process environment must not decide anything the env file decides (B1): clear every accepted key before parsing,
# so only the root-owned file or the script defaults count. (A harness-only RESIDENT_ENV_TRUSTED_* is read elsewhere.)
unset RESIDENT_DIR RESIDENT_SESSION RESIDENT_NAME RESIDENT_PERMISSION_MODE RESIDENT_CLAUDE SENTINEL_ATLAS ATLAS_CODE RESIDENT_EXTRA_ARGS RESIDENT_AUTH_CHECKS RESIDENT_MODEL RESIDENT_EFFORT RESIDENT_NOTES_DIR RESIDENT_PLUGINS RESIDENT_MCP_CONFIG
# The env file is PARSED, never executed: one KEY=VALUE per line, a known key, and a value that is either a bare
# word or a "double-quoted string" without $, backtick, backslash or inner quote. Anything else is refused.
env_bad() {
    log "env file $ENV_FILE line $1: $2"
    exit 2
}
lineno=0
while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    line="${line%"${line##*[![:space:]]}"}"
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in '' | '#'*) continue ;; esac
    if [[ ! $line =~ ^([A-Z_][A-Z0-9_]*)=(.*)$ ]]; then
        env_bad "$lineno" "not a KEY=VALUE line (quote values with spaces: KEY=\"a b\")"
    fi
    key="${BASH_REMATCH[1]}"
    val="${BASH_REMATCH[2]}"
    case "$key" in
    RESIDENT_DIR | RESIDENT_SESSION | RESIDENT_NAME | RESIDENT_PERMISSION_MODE | RESIDENT_CLAUDE | SENTINEL_ATLAS | ATLAS_CODE | RESIDENT_EXTRA_ARGS | RESIDENT_AUTH_CHECKS | RESIDENT_MODEL | RESIDENT_EFFORT | RESIDENT_NOTES_DIR | RESIDENT_PLUGINS | RESIDENT_MCP_CONFIG) ;;
    *) env_bad "$lineno" "unknown key $key" ;;
    esac
    if [[ $val =~ ^\"([^\"\$\`\\]*)\"$ ]]; then
        val="${BASH_REMATCH[1]}"
    elif [[ ! $val =~ ^[^[:space:]\$\`\\\;\|\&\<\>\(\)\"\']*$ ]]; then
        env_bad "$lineno" "value of $key is not a bare word or a plain double-quoted string (quote values with spaces: $key=\"a b\"; no \$, backtick, backslash, ; | & < > ( ) or inner quotes)"
    fi
    case "$key" in RESIDENT_DIR | RESIDENT_CLAUDE | RESIDENT_NOTES_DIR) [[ $val == \~/* ]] && val="$HOME/${val#\~/}" ;; esac
    printf -v "$key" '%s' "$val"
done <"$ENV_FILE"
[ -n "$unit_atlas" ] && SENTINEL_ATLAS="$unit_atlas"

RESIDENT_SESSION="${RESIDENT_SESSION:-claude}"
RESIDENT_NAME="${RESIDENT_NAME:-atlas-server}"
RESIDENT_PERMISSION_MODE="${RESIDENT_PERMISSION_MODE:-}"
RESIDENT_CLAUDE="${RESIDENT_CLAUDE:-claude}"
RESIDENT_AUTH_CHECKS="${RESIDENT_AUTH_CHECKS:-}"
RESIDENT_EXTRA_ARGS="${RESIDENT_EXTRA_ARGS:-}"
RESIDENT_MODEL="${RESIDENT_MODEL:-}"
RESIDENT_EFFORT="${RESIDENT_EFFORT:-}"
RESIDENT_NOTES_DIR="${RESIDENT_NOTES_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/atlas-resident}"
SENTINEL_ATLAS="${SENTINEL_ATLAS:-/var/lib/atlas}"
ATLAS_CODE="${ATLAS_CODE:-/opt/atlas}"
# D-AM-11: harness and sensor need both; the unset above dropped the export attribute.
export SENTINEL_ATLAS ATLAS_CODE

# a. Off switch for the human.
if [ -e "$SENTINEL_ATLAS/RESIDENT-OFF" ]; then
    log "off switch present ($SENTINEL_ATLAS/RESIDENT-OFF): not starting"
    exit 0
fi

# Prerequisites: a missing program must not look like a down network or a missing session.
for prog in screen curl; do
    if ! command -v "$prog" >/dev/null 2>&1; then
        log "required program not found: $prog (install it, e.g. apt-get install $prog)"
        exit 4
    fi
done

# b. Never two sessions.
# D-AM-22 (AG-17): the session name is compared as a string; it is never part of a regular expression
# (a name such as `a.b` or `.*` would match other sessions).
session_exists() {
    local first
    while read -r first _; do
        if [[ $first =~ ^[0-9]+\.(.+)$ ]] && [[ ${BASH_REMATCH[1]} == "$RESIDENT_SESSION" ]]; then
            return 0
        fi
    done < <(screen -ls 2>/dev/null)
    return 1
}
if session_exists; then
    log "session '$RESIDENT_SESSION' already exists: not starting a second one"
    exit 0
fi

# Setup checks before any waiting, each with its own result.
# The trust level is the human's explicit choice: no default.
case "$RESIDENT_PERMISSION_MODE" in
default | acceptEdits | plan | bypassPermissions) ;;
*)
    log "choose a permission mode: set RESIDENT_PERMISSION_MODE in $ENV_FILE (see docs/resident.md)"
    exit 2
    ;;
esac
model_re='^[a-z0-9][]a-z0-9.[-]{1,63}$'
if [ -n "$RESIDENT_MODEL" ] && [[ ! $RESIDENT_MODEL =~ ${model_re} ]]; then
    log "RESIDENT_MODEL '$RESIDENT_MODEL' is not a model id: allowed form ^[a-z0-9][a-z0-9.[]-]{1,63}$, e.g. claude-opus-5-5 or opus (see docs/resident.md)"
    exit 2
fi
case "$RESIDENT_EFFORT" in
'' | low | medium | high | xhigh | max) ;;
*)
    log "RESIDENT_EFFORT '$RESIDENT_EFFORT' is not an effort level: allowed values low|medium|high|xhigh|max (or empty)"
    exit 2
    ;;
esac
# The resident's own notes (BOOT, AFTER-REBOOT.md) live in a directory the resident owns, never in the Atlas state
# dir, which is read-only for the resident. An absolute path without a ".." part.
notes_bad() {
    log "RESIDENT_NOTES_DIR '$RESIDENT_NOTES_DIR' must be an absolute path (or ~/<dir>) below the home directory: no '.' or '..' part, not / and not the home itself"
    exit 2
}
NOTES="$RESIDENT_NOTES_DIR"
while [ "${#NOTES}" -gt 1 ] && [ "${NOTES%/}" != "$NOTES" ]; do NOTES="${NOTES%/}"; done
case "$NOTES" in
*$'\n'* | *[\$\`\(\)\;\|\&\<\>\*]*) notes_bad ;;
/*) ;;
*) notes_bad ;;
esac
IFS=/ read -ra parts <<<"$NOTES"
for part in "${parts[@]}"; do
    [ "$part" = "." ] || [ "$part" = ".." ] && notes_bad
done
# Compare canonical paths, not strings: repeated separators and symlinks must not reach the home directory.
if ! command -v realpath >/dev/null 2>&1; then
    log "realpath (GNU coreutils) not found: cannot validate RESIDENT_NOTES_DIR"
    exit 2
fi
canon=$(realpath -m -- "$NOTES")
lexical=$(realpath -m -s -- "$NOTES")
home_canon=$(realpath -m -- "$HOME")
if [ -z "$canon" ] || [ -z "$lexical" ] || [ -z "$home_canon" ]; then
    log "RESIDENT_NOTES_DIR '$RESIDENT_NOTES_DIR' cannot be resolved"
    exit 2
fi
if [ "$canon" != "$lexical" ]; then
    log "RESIDENT_NOTES_DIR '$RESIDENT_NOTES_DIR' goes through a symlink (resolves to $canon): name the real directory"
    exit 2
fi
if [ "$canon" = "/" ] || [ "$canon" = "$home_canon" ] || [[ $home_canon == "$canon"/* ]]; then
    notes_bad
fi
NOTES="$canon"
case "$RESIDENT_EXTRA_ARGS" in
*$'\n'*)
    log "RESIDENT_EXTRA_ARGS must not contain a newline"
    exit 2
    ;;
esac
# Toolset (A36; D-KR-25: minimum by default, also for an env file that predates the keys). Both keys come from the
# root-owned env file or from a root-owned file it names, so the agent account cannot widen its own tools.
RESIDENT_PLUGINS="${RESIDENT_PLUGINS:-atlas-resident@atlas}"
RESIDENT_MCP_CONFIG="${RESIDENT_MCP_CONFIG:-}"
plugin_re='^[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9._-]*$'
allow=()
case "$RESIDENT_PLUGINS" in
all | none) ;;
*)
    set -f
    read -r -a allow <<<"$RESIDENT_PLUGINS"
    set +f
    [ "${#allow[@]}" -gt 0 ] || allow=("!")
    for id in "${allow[@]}"; do
        if [[ ! $id =~ $plugin_re ]]; then
            log "RESIDENT_PLUGINS '$RESIDENT_PLUGINS' is invalid: use 'all', 'none', or space-separated plugin ids like name@marketplace (see docs/resident.md)"
            exit 2
        fi
    done
    ;;
esac
mcp_bad() {
    log "RESIDENT_MCP_CONFIG '$RESIDENT_MCP_CONFIG' $1: use 'all', empty, or an absolute path (no ~) to a regular file; the file and every directory above it must be owned by the trusted uid and not group/other-writable, with no symlink in the path"
    exit 2
}
# The launcher runs as the agent uid: an agent-owned or agent-writable ancestor would let it swap the file after this
# check. So the file AND every ancestor directory up to / (a sticky directory such as /tmp is refused too) must be
# trusted. The file's CONTENT is not inlined: an MCP config can hold tokens and argv is world-readable.
# RESIDENT_ENV_TRUSTED_ROOT (test harness only, read from this script's own environment, never from the env file)
# stops the walk at that directory, because a test tmp dir sits below root-owned directories.
mcp_trusted() { # path
    local u m
    read -r u m < <(stat -c '%u %a' "$1") || return 1
    [ "$u" = "${RESIDENT_ENV_TRUSTED_UID:-0}" ] && [ $((8#$m & 8#1022)) -eq 0 ]
}
case "$RESIDENT_MCP_CONFIG" in
'' | all) ;;
/*)
    command -v realpath >/dev/null 2>&1 || mcp_bad "cannot be checked (realpath not found)"
    mcp_real=$(realpath -e -- "$RESIDENT_MCP_CONFIG" 2>/dev/null) || mcp_bad "does not exist"
    [ "$mcp_real" = "$RESIDENT_MCP_CONFIG" ] || mcp_bad "goes through a symlink or a non-canonical path (resolves to $mcp_real)"
    [ -f "$RESIDENT_MCP_CONFIG" ] || mcp_bad "is not a regular file"
    mcp_trusted "$RESIDENT_MCP_CONFIG" || mcp_bad "has the wrong owner or is group/other-writable"
    mcp_dir="$RESIDENT_MCP_CONFIG"
    while :; do
        mcp_dir="${mcp_dir%/*}"
        [ -n "$mcp_dir" ] || mcp_dir="/"
        mcp_trusted "$mcp_dir" || mcp_bad "has an ancestor directory ($mcp_dir) with the wrong owner or group/other-writable (or sticky-world-writable)"
        { [ "$mcp_dir" = "/" ] || [ "$mcp_dir" = "${RESIDENT_ENV_TRUSTED_ROOT:-/}" ]; } && break
    done
    ;;
*) mcp_bad "is not an absolute path" ;;
esac
if [ -z "${RESIDENT_DIR:-}" ] || [ ! -d "$RESIDENT_DIR" ]; then
    log "RESIDENT_DIR '${RESIDENT_DIR:-}' is not set or not a directory"
    exit 2
fi
case "$RESIDENT_CLAUDE" in
*/*) [ -x "$RESIDENT_CLAUDE" ] && [ -f "$RESIDENT_CLAUDE" ] && found=1 || found=0 ;;
*) command -v "$RESIDENT_CLAUDE" >/dev/null 2>&1 && found=1 || found=0 ;;
esac
if [ "$found" != 1 ]; then
    log "claude not found at $RESIDENT_CLAUDE"
    exit 4
fi

# c. Network: without it claude starts and dies on the API.
up=0
for _ in $(seq 1 30); do
    if curl -s -o /dev/null --max-time 3 https://api.anthropic.com/; then
        up=1
        break
    fi
    sleep 2
done
if [ "$up" != 1 ]; then
    log "network still down after up to 150 s of trying: giving up (exit 1)"
    exit 1
fi
log "network up"

# d. Login check. Output is discarded: it can hold account data.
if ! "$RESIDENT_CLAUDE" auth status >/dev/null 2>&1; then
    log "agent not logged in: run \`claude auth login\` as $(id -un) over SSH"
    exit 3
fi
log "claude login ok"

# e. Extra providers: ';'-separated commands, each must exit 0. Never print their output.
IFS=';' read -ra checks <<<"$RESIDENT_AUTH_CHECKS"
for c in "${checks[@]}"; do
    [ -n "${c// /}" ] || continue
    read -ra argv <<<"$c"
    if ! "${argv[@]}" >/dev/null 2>&1; then
        log "auth check failed: $c (log in again over SSH as $(id -un))"
        exit 3
    fi
    log "auth check ok: $c"
done

if ! cd "$RESIDENT_DIR"; then
    log "cannot enter RESIDENT_DIR=$RESIDENT_DIR"
    exit 1
fi

# f. A trace for the session: when and how the machine came up. No log text.
if [ "$DRY" = 1 ]; then
    log "dry run: notes dir $NOTES"
    log "dry run: would write $NOTES/BOOT"
else
    if ! mkdir -p "$NOTES" || ! chmod 0700 "$NOTES"; then
        log "RESIDENT_NOTES_DIR $NOTES cannot be created or protected (0700)"
        exit 2
    fi
fi

# f2. Toolset (A36). MCP: restricted unless the operator said "all" (D-KR-25); never fails open (D-KR-26).
toolset=()
mcp_word="all"
case "$RESIDENT_MCP_CONFIG" in
all) ;;
'')
    mcp_word="none"
    toolset+=(--strict-mcp-config --mcp-config '{"mcpServers":{}}')
    ;;
*)
    mcp_word="$RESIDENT_MCP_CONFIG"
    toolset+=(--strict-mcp-config --mcp-config "$RESIDENT_MCP_CONFIG")
    ;;
esac
# Plugins: the CLI --settings layer overrides the user's enabledPlugins both ways, so every installed plugin
# not on the allowlist is switched off. The file is regenerated on every start and passed by path.
plugins_word="$RESIDENT_PLUGINS"
toolset_warn=""
if [ "$RESIDENT_PLUGINS" != all ]; then
    # The JSON is built by python from argv/stdin, never by string concatenation. A failure to list plugins fails
    # OPEN for plugins only (D-KR-26): the resident is the alarm responder and must come up, loudly.
    py_settings='import json, sys
data = json.load(sys.stdin)
if not isinstance(data, list):
    sys.exit(1)
ids = []
for item in data:
    if not isinstance(item, dict) or not isinstance(item.get("id"), str):
        sys.exit(1)
    if item["id"] not in ids:
        ids.append(item["id"])
allow = sys.argv[1:]
print(json.dumps({"enabledPlugins": {i: i in allow for i in ids}}, separators=(",", ":")))
for a in allow:
    if a not in ids:
        print(a)'
    if ! command -v python3 >/dev/null 2>&1; then
        toolset_warn="python3 not found"
    elif plist_out=$(if command -v timeout >/dev/null 2>&1; then timeout 60 "$RESIDENT_CLAUDE" plugin list --json 2>/dev/null; else "$RESIDENT_CLAUDE" plugin list --json 2>/dev/null; fi); then
        if settings_out=$(python3 -I -c "$py_settings" "${allow[@]}" <<<"$plist_out" 2>/dev/null); then
            settings_json="${settings_out%%$'\n'*}"
            rest=""
            [ "$settings_out" != "$settings_json" ] && rest="${settings_out#*$'\n'}"
            while IFS= read -r missing; do
                [ -n "$missing" ] && log "warning: plugin $missing is on RESIDENT_PLUGINS but not installed: left out"
            done <<<"$rest"
        else
            toolset_warn="the plugin list was not a JSON array of plugins"
        fi
    else
        toolset_warn="listing plugins failed"
    fi
    if [ -n "$toolset_warn" ]; then
        log "Toolset WARNING: the plugin allowlist was NOT applied ($toolset_warn); the resident starts with the account's plugins. Fix it and restart; the MCP setting still applies."
    else
        # Inline (A1): a settings file in the agent-owned notes dir could be edited by the agent during the session.
        [ "$DRY" = 1 ] && log "dry run: settings $settings_json"
        toolset+=(--settings "$settings_json")
    fi
fi
log "toolset: plugins $plugins_word"
log "toolset: MCP $mcp_word"
# B2: look at the parsed words (tabs and repeated spaces split too), not at a space-delimited string.
if [ "$RESIDENT_PLUGINS" != all ]; then
    set -f
    read -r -a chrome_words <<<"$RESIDENT_EXTRA_ARGS"
    set +f
    for w in "${chrome_words[@]}"; do
        if [ "$w" = "--chrome" ]; then
            log "warning: --chrome in RESIDENT_EXTRA_ARGS loads the claude-in-chrome tools whatever the plugin allowlist says (kept: your explicit choice, D-KR-27)"
            break
        fi
    done
fi

# f3. Did Atlas itself restart this session (D-AM-63)? The stamp /var/lib/atlas-revive/last is written by the root revive
# unit; it is accepted only when it cannot have come from the agent account: a regular file, not a symlink, trusted on
# the file and on every ancestor (same walk as the MCP config), at most 512 bytes, exactly one line of the stamp form, from
# THIS boot (a real reboot has a new boot id), fresh (15 min) and not yet used by an earlier start (revive-seen). It is
# read into a variable and matched; it is never sourced, evaluated or printed raw, and only the validated fields are used.
revive_id="" revive_when="" revive_unit="" revive_min=""
revive_re='^v1 ([0-9a-f]{16}) ([0-9]{1,12}) ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) ([A-Za-z0-9@._:-]{1,120}[.]service) ([0-9]{1,6}) (pending|ok)$'
revive_trusted() { # path: owned by the stamp's trusted uid and not group/other-writable (a sticky world-writable dir is refused too)
    local u m
    read -r u m < <(stat -c '%u %a' "$1") || return 1
    [ "$u" = "$REVIVE_TRUSTED_UID" ] && [ $((8#$m & 8#1022)) -eq 0 ]
}
revive_stamp() {
    local f="$REVIVE_DIR/last" real dir line boot now seen epoch
    [ -f "$f" ] && [ ! -L "$f" ] || return 1
    command -v realpath >/dev/null 2>&1 || return 1
    real=$(realpath -e -- "$f" 2>/dev/null) && [ "$real" = "$f" ] || return 1
    revive_trusted "$f" || return 1
    dir="$f"
    while :; do
        dir="${dir%/*}"
        [ -n "$dir" ] || dir="/"
        revive_trusted "$dir" || return 1
        { [ "$dir" = "/" ] || [ "$dir" = "${RESIDENT_ENV_TRUSTED_ROOT:-/}" ]; } && break
    done
    [ "$(wc -c <"$f" 2>/dev/null)" -le 512 ] 2>/dev/null || return 1
    line=$(head -c 513 "$f" 2>/dev/null)
    [[ $line =~ $revive_re ]] || return 1
    epoch=$((10#${BASH_REMATCH[2]}))
    read -r boot </proc/sys/kernel/random/boot_id 2>/dev/null || return 1
    [ "$boot" = "${BASH_REMATCH[3]}" ] || return 1
    now=$(date +%s)
    [ "$epoch" -ge $((now - 900)) ] && [ "$epoch" -le $((now + 60)) ] || return 1
    seen=$(head -c 64 "$NOTES/revive-seen" 2>/dev/null)
    [ "$seen" != "${BASH_REMATCH[1]}" ] || return 1
    revive_id="${BASH_REMATCH[1]}"
    revive_unit="${BASH_REMATCH[4]}"
    revive_min=$((10#${BASH_REMATCH[5]}))
    revive_when=$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) || return 1
}
revive_stamp || revive_id=""

if [ "$DRY" != 1 ]; then
    {
        date -u +%Y-%m-%dT%H:%M:%SZ
        if [ -n "$revive_id" ]; then
            echo "Session restarted by Atlas revive at $revive_when ($revive_unit ran $revive_min minutes without its session sensor); the machine did not reboot. Uptime: $(uptime -p 2>/dev/null || cut -d' ' -f1 /proc/uptime)"
        else
            echo "Machine came up after a restart. Uptime when the resident started: $(uptime -p 2>/dev/null || cut -d' ' -f1 /proc/uptime)"
        fi
        echo "Kernel: $(uname -r)"
        echo "Toolset: plugins $plugins_word; MCP $mcp_word"
        if [ -n "$toolset_warn" ]; then echo "Toolset WARNING: the plugin allowlist was NOT applied ($toolset_warn); this session has the account's plugins."; fi
    } >"$NOTES/BOOT" || log "could not write BOOT (continuing)"
    # the id is consumed once the session has been told, so a later crash restart or an operator restart is not a revive
    if [ -n "$revive_id" ]; then
        (umask 077 && printf '%s\n' "$revive_id" >"$NOTES/revive-seen") || log "could not write $NOTES/revive-seen (continuing)"
    fi
elif [ -n "$revive_id" ]; then
    log "dry run: revive start $revive_id"
fi

# g. Fresh session (no --continue): cheap and predictable; context comes from the note files.
legacy=""
tool_line=""
# Only when something is restricted: with plugins and MCP both "all" the prompt stays byte-identical to before A36.
[ "${#toolset[@]}" -gt 0 ] && tool_line="Your plugins and MCP servers are limited on purpose to what $NOTES/BOOT lists; widening them is the human's change in the env file, not yours.
"
[ -r "$SENTINEL_ATLAS/AFTER-REBOOT.md" ] && legacy=" A legacy note also exists at $SENTINEL_ATLAS/AFTER-REBOOT.md (read it; you cannot delete it)."
first_sentence="The machine (re)started and I was started automatically by atlas-resident.service."
[ -n "$revive_id" ] && first_sentence="Atlas revive restarted me at $revive_when because $revive_unit ran $revive_min minutes without its session sensor; the machine did not reboot."
PROMPT="$first_sentence Follow $ATLAS_CODE/AGENTS.md.
Read $NOTES/BOOT and, if it exists, $NOTES/AFTER-REBOOT.md (a note the previous session left) and carry it out.$legacy
Check Atlas: the stream is active, the heartbeat is fresh, and \`python3 $ATLAS_CODE/atlas/atlas.py check\` is clean.
Arm the session sensor: if your harness can run a command in the background and wake you when it exits (Claude Code: Bash with run_in_background), run exactly: SENTINEL_ATLAS=$SENTINEL_ATLAS $ATLAS_CODE/sentinel/session-sensor.sh --once --reset ; after you have handled what it printed, run it again without --reset. Otherwise arm your monitor tool on the same command without --once and --reset, and re-arm it when it expires.
${tool_line}Report a short result to the human. Never start a polling loop."

# Extra claude flags: split on whitespace only (no eval, no globbing).
set -f
read -r -a extra <<<"$RESIDENT_EXTRA_ARGS"
set +f
# Model and effort: the operator's choice (docs/resident.md), right after --permission-mode; empty = account default.
chosen=()
[ -n "$RESIDENT_MODEL" ] && chosen+=(--model "$RESIDENT_MODEL")
[ -n "$RESIDENT_EFFORT" ] && chosen+=(--effort "$RESIDENT_EFFORT")
cmd=(screen -DmS "$RESIDENT_SESSION" "$RESIDENT_CLAUDE" --remote-control "$RESIDENT_NAME" -n "$RESIDENT_NAME"
    --permission-mode "$RESIDENT_PERMISSION_MODE" "${chosen[@]}" "${toolset[@]}" "${extra[@]}" "$PROMPT")

if [ "$DRY" = 1 ]; then
    log "dry run: would exec:"
    printf '%q ' "${cmd[@]}"
    echo
    exit 0
fi
log "starting session '$RESIDENT_SESSION' (remote-control '$RESIDENT_NAME', permission mode '$RESIDENT_PERMISSION_MODE')"
exec "${cmd[@]}"
