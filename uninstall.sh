#!/usr/bin/env bash
# uninstall.sh - reverse install.sh: units (the AI resident unit and /etc/atlas/resident.env too), Apache snippet, sudoers drop-in, managed crontab lines.
#
#   ./uninstall.sh [--state DIR] [--user NAME] [--purge] [--dry-run]
#
# The state directory (baseline, config, logs, runtime/) is kept unless --purge is given. The code directory
# and the user account are left alone (remove them by hand if you want to).
set -uo pipefail

STATE=/var/lib/atlas
AUSER=atlas
DRY=0 PURGE=0 CRON_FAILED=0
SYSTEMD_DIR=${ATLAS_SYSTEMD_DIR:-/etc/systemd/system}
ETC_DIR=${ATLAS_ETC_DIR:-/etc/atlas}
SUDOERS_DIR=${ATLAS_SUDOERS_DIR:-/etc/sudoers.d}
APACHE_CONF_DIR=${ATLAS_APACHE_CONF_DIR:-/etc/apache2/conf-available}
UNITS=(sentinel-stream.service sentinel-escalation.service sentinel-escalation.timer)
REVIVE_UNITS=(atlas-resident-revive.service atlas-resident-revive.timer)   # D-AM-64
REVIVE_DIR=${ATLAS_REVIVE_DIR:-/var/lib/atlas-revive}   # tests only: production removes the StateDirectory of the revive unit
export PATH="$PATH:/usr/sbin:/sbin"

while [ $# -gt 0 ]; do
    case $1 in
        --state) STATE=${2:?--state needs a directory}; shift 2 ;;
        --user) AUSER=${2:?--user needs a name}; shift 2 ;;
        --purge) PURGE=1; shift ;;
        --dry-run|-n) DRY=1; shift ;;
        -h|--help) sed -n '2,8p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "uninstall.sh: unknown option: $1" >&2; exit 2 ;;
    esac
done

# D-AM-9: --purge deletes the state dir as root: only a real Atlas state directory (sentinel.env inside), never a
# system root or a symlink. Checked before any action, dry run included.
if [ "$PURGE" -eq 1 ]; then
    RSTATE=$(realpath -m "$STATE")
    case $RSTATE in
        /|/etc|/usr|/bin|/sbin|/lib|/lib[0-9]*|/boot|/dev|/proc|/sys|/run|/root|/home|/var|/var/lib|/var/log|/opt|/srv|/tmp|/var/tmp)
            echo "uninstall.sh: refusing --purge: $STATE is a system directory" >&2; exit 2 ;;
    esac
    if [ -L "$STATE" ] || [ ! -f "$RSTATE/sentinel.env" ]; then
        echo "uninstall.sh: refusing --purge: $STATE is a symlink or has no sentinel.env (not an Atlas state directory)" >&2
        exit 2
    fi
fi

run() {
    if [ "$DRY" -eq 1 ]; then
        printf '[dry-run]'; printf ' %q' "$@"; printf '\n'
    else
        "$@"
    fi
}
say() { printf '==> %s\n' "$*"; }
present() { [ "$DRY" -eq 1 ] || [ -e "$1" ]; }   # a dry run shows every step

if [ "$DRY" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    echo "uninstall.sh: run as root, or use --dry-run" >&2
    exit 1
fi

if present "$SYSTEMD_DIR/atlas-resident.service"; then
    say "stopping and removing the AI resident unit and its env file"
    run systemctl disable --now atlas-resident.service || true
    run rm -f "$SYSTEMD_DIR/atlas-resident.service"
    run rm -f "$ETC_DIR/resident.env"
    run rmdir "$ETC_DIR" 2>/dev/null || true
fi

say "stopping and removing the units"
run systemctl disable --now sentinel-stream.service sentinel-escalation.timer sentinel-escalation.service || true
run systemctl disable --now atlas-resident-revive.timer atlas-resident-revive.service || true
for u in "${UNITS[@]}" "${REVIVE_UNITS[@]}"; do
    present "$SYSTEMD_DIR/$u" && run rm -f "$SYSTEMD_DIR/$u"
done
run systemctl daemon-reload
# a removed unit that last ended in error stays listed by `systemctl --failed` until reset
run systemctl reset-failed sentinel-stream.service sentinel-escalation.service atlas-resident.service atlas-resident-revive.service 2>/dev/null || true

# D-AM-64 (C-F5): the revive's own state directory (root's, written only by the revive unit). NEVER removed recursively:
# only the file names revive.py writes (and its temp names .<name>.<hex>) are removed, then a non-recursive rmdir; a
# directory that holds anything else stays and says so. Only when it is a root-owned directory and not a symlink; a dry
# run prints the commands.
REVIVE_NAMES=(absent-since backoff last status lock)
if [ "$DRY" -eq 1 ] || { [ -d "$REVIVE_DIR" ] && [ ! -L "$REVIVE_DIR" ] && [ "$(stat -c %u "$REVIVE_DIR")" = 0 ]; }; then
    say "removing the revive state files in $REVIVE_DIR"
    revive_files=()
    for n in "${REVIVE_NAMES[@]}"; do revive_files+=("$REVIVE_DIR/$n"); done
    run rm -f -- "${revive_files[@]}"
    # revive.py's temp names are exactly .<name>.<8 lowercase hex> (secrets.token_hex(4)); the whole basename is matched
    revive_tmp_re='^\.(absent-since|backoff|last|status)\.[0-9a-f]{8}$'
    for t in "$REVIVE_DIR"/.[!.]*; do
        [[ ${t##*/} =~ $revive_tmp_re ]] && [ -f "$t" ] && [ ! -L "$t" ] && run rm -f -- "$t"
    done
    run rmdir -- "$REVIVE_DIR" 2>/dev/null || say "$REVIVE_DIR kept: it holds files that are not the revive's own"
fi

if present "$APACHE_CONF_DIR/sentinel-sensitive.conf"; then
    say "removing the Apache snippet"
    run a2disconf -q sentinel-sensitive || true
    run rm -f "$APACHE_CONF_DIR/sentinel-sensitive.conf"
    run apache2ctl configtest && run systemctl reload apache2
fi

present "$SUDOERS_DIR/atlas" && run rm -f "$SUDOERS_DIR/atlas"

if [ "$DRY" -eq 1 ]; then
    printf '[dry-run] crontab -u %q -  (atlas-managed lines removed)\n' "$AUSER"
elif CT=$(mktemp -d "${TMPDIR:-/tmp}/atlas-uninstall.XXXXXX"); then
    # D-AM-25: read ONCE; only a read that succeeded (or the one "no crontab for" message) is ever written back, from a
    # file. A failed read used to look like an empty crontab and wiped the user's lines.
    LC_ALL=C crontab -u "$AUSER" -l > "$CT/old" 2> "$CT/err"
    rc=$?
    if [ "$rc" -eq 1 ] && grep -q '^no crontab for ' "$CT/err"; then : > "$CT/old"; rc=0; fi
    if [ "$rc" -ne 0 ]; then
        echo "uninstall.sh: cannot read the crontab of $AUSER ($(head -c 200 "$CT/err" | tr -cd '[:print:]')); it was left as it is" >&2
        CRON_FAILED=1
    elif grep -q 'atlas-managed' "$CT/old"; then
        grep -v 'atlas-managed' "$CT/old" > "$CT/new"
        if [ $? -le 1 ] && crontab -u "$AUSER" "$CT/new"; then
            say "removed the atlas-managed crontab lines of $AUSER"
        else
            echo "uninstall.sh: could not rewrite the crontab of $AUSER; it was left as it is" >&2
            CRON_FAILED=1
        fi
    fi
    rm -rf "$CT"
else
    echo "uninstall.sh: cannot create a temp directory; the crontab of $AUSER was left as it is" >&2
    CRON_FAILED=1
fi

if [ "$PURGE" -eq 1 ]; then
    say "purging the state directory $STATE"
    run rm -rf --one-file-system "$STATE"
else
    say "state kept in $STATE (use --purge to delete it)"
fi
[ "$CRON_FAILED" -eq 0 ] || exit 1   # D-AM-25: no "done" over a crontab that could not be handled
say "done$([ "$DRY" -eq 1 ] && echo ' (dry run: nothing was changed)')"
