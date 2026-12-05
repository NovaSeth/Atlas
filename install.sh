#!/usr/bin/env bash
# install.sh - install Atlas + Sentinel on a Debian/Ubuntu host with systemd (Apache optional).
#
#   ./install.sh [--code DIR] [--state DIR] [--user NAME] [--with-apache] [--install-cron] [--yes] [--dry-run]
#                [--resident-user NAME --permission-mode MODE [--resident-name NAME]
#                 [--model ID] [--effort LEVEL]]
#
# Idempotent: run it again after an update. It never overwrites an existing sentinel.env (or any other
# file in the state directory). --dry-run prints every action instead of doing it; every system
# command goes through run(), which is what makes the dry run honest (and testable).
# Defaults: code /opt/atlas, state /var/lib/atlas, user atlas. Reverse: uninstall.sh.
set -uo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CODE=/opt/atlas
STATE=/var/lib/atlas
AUSER=atlas
DRY=0 APACHE=0 CRON=0 YES=0
RUSER='' PMODE='' RNAME='' RMODEL='' REFFORT=''
# Tests only: ATLAS_ETC_DIR points the resident config at a private dir; production uses /etc/atlas.
ETC_DIR=${ATLAS_ETC_DIR:-/etc/atlas}
SYSTEMD_DIR=${ATLAS_SYSTEMD_DIR:-/etc/systemd/system}
SUDOERS_DIR=${ATLAS_SUDOERS_DIR:-/etc/sudoers.d}
APACHE_CONF_DIR=${ATLAS_APACHE_CONF_DIR:-/etc/apache2/conf-available}
UNITS=(sentinel-stream.service sentinel-escalation.service sentinel-escalation.timer)
# Every top-level entry that belongs to the product (tests/test_install.py checks that nothing tracked is
# forgotten). A (re)install REPLACES each of them in the code dir, so they must never hold state.
# D-AM-3: VERSION (what `atlas.py --version` reads) and CHANGELOG.md are product files too
PRODUCT=(atlas sentinel i18n examples docs agent AGENTS.md README.md CHANGELOG.md VERSION LICENSE install.sh uninstall.sh)
export PATH="$PATH:/usr/sbin:/sbin"
say() { printf '==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
STAGE_ONLY=''   # tests only: --stage-only DIR stages the code into DIR and exits (no root, no other action)

# --- Code staging (D-AM-9: tracked files only, then root-owned) ----------------------------------------
# D-AM-9: ignored state never travels to /opt
# S-F1: the checkout may belong to the agent account, so its .git/config, hooks and .gitattributes are attacker
# controlled. Layer 1: every git call neutralises them (no fsmonitor, no hooks, no global/system config, no lock
# files). Layer 2: as root, git runs as the checkout's owner (never as root), so whatever it still executes
# carries only the owner's own rights.
is_root() {   # a real EUID 0, or (dry run only, tests) ATLAS_INSTALL_FAKE_ROOT=1 to show the root-only plan
    [ "$(id -u)" -eq 0 ] || { [ "$DRY" -eq 1 ] && [ "${ATLAS_INSTALL_FAKE_ROOT:-}" = 1 ]; }
}
have_privdrop() {   # $1 runuser|setpriv; dry run only (tests): ATLAS_INSTALL_HIDE_PRIVDROP=1 hides both
    [ "$DRY" -eq 1 ] && [ "${ATLAS_INSTALL_HIDE_PRIVDROP:-}" = 1 ] && return 1
    command -v "$1" >/dev/null 2>&1
}
GIT_PFX=() GIT_REFUSED=0
init_git() {   # called after the options are parsed (DRY is known)
    is_root || return 0
    local gown
    gown=$(stat -c %U "$REPO" 2>/dev/null || echo UNKNOWN)
    [ "$gown" != root ] || return 0
    if [ "$gown" = UNKNOWN ]; then
        GIT_REFUSED=1
    elif have_privdrop runuser; then
        GIT_PFX=(runuser -u "$gown" --)
    elif have_privdrop setpriv; then
        GIT_PFX=(setpriv "--reuid=$(stat -c %u "$REPO")" "--regid=$(stat -c %g "$REPO")" --init-groups --)
    else
        GIT_REFUSED=1
    fi
    if [ "$GIT_REFUSED" -eq 1 ] && [ -e "$REPO/.git" ]; then   # F3: never fall back to the owner's working tree
        echo "install.sh: $REPO is a git checkout owned by $gown, but git cannot be run as that account (no" \
             "runuser or setpriv, or no such account): install util-linux (runuser), or install from a tarball" \
             "instead of a git checkout" >&2
        exit 1
    fi
}
GIT_BASE=(env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_OPTIONAL_LOCKS=0
          git -c core.fsmonitor=false -c core.hooksPath=/dev/null -C "$REPO")
git_exec() {   # run git on the checkout; as the owner when root (a faked root in the dry run executes plainly)
    if [ "$(id -u)" -eq 0 ]; then "${GIT_PFX[@]}" "${GIT_BASE[@]}" "$@"; else "${GIT_BASE[@]}" "$@"; fi
}
is_git_checkout() {   # the checkout itself is the work tree (not a tarball unpacked inside some other repo)
    [ "$GIT_REFUSED" -eq 0 ] && command -v git >/dev/null 2>&1 &&
        [ "$(git_exec rev-parse --show-toplevel 2>/dev/null)" = "$(realpath "$REPO")" ]
}
filtered_copy() {   # $1 destination; a checkout without git: the product minus what .gitignore would exclude
    (cd "$REPO" && find "${PRODUCT[@]}" \
        \( -name __pycache__ -o -path atlas/runtime -o -path atlas/snapshots -o -path atlas/jobs.d \
           -o -path atlas/bridges.d \) -prune -o \
        ! \( -name '*.pyc' -o -name '*.bak' -o -name '*.bak-*' -o -name '*.token' -o -name '*.key' -o -name '*.pem' \
           -o \( -name '*.env' ! -path 'examples/*' \) \
           -o -path 'atlas/baseline.json' -o -path 'atlas/current.json' -o -path 'atlas/known-ips.txt' \
           -o -path 'atlas/http-expected.json' -o -path 'atlas/ALERT*' -o -path 'atlas/.ALERT.*' \
           -o -path 'atlas/*.marker' -o -path 'atlas/*.tmp' -o -path 'atlas/events.jsonl*' \
           -o -path atlas/events.lock -o -path atlas/RESIDENT-OFF -o -path atlas/REPORT-TO-SEND \
           -o -path atlas/bus-sections.state -o -path atlas/drift.log -o -path atlas/heartbeat.log \
           -o \( -path 'atlas/pauses/*' ! -name README.md \) \) -print0 |
        tar -c --no-recursion --null -T - -f -) | tar -x --no-same-owner -C "$1"
}
refuse_symlinks() {   # S-F2: $1 staging dir. The product has no symlinks; a staged one would become a root-owned link
    local links                                                  # to a target the agent account may write.
    links=$(find "$1" -type l -printf '%P\n' 2>/dev/null | head -n 10)
    [ -z "$links" ] && return 0
    printf 'install.sh: refusing: the product tree holds symbolic links (the product has none):\n' >&2
    printf '  %s\n' "${links//$'\n'/$'\n'  }" >&2
    return 1
}
stage_code() {   # $1 staging dir (exists, empty). One step in the plan; no ownership change here
    if is_git_checkout; then
        say "staging: git archive HEAD"
        if [ "$DRY" -eq 1 ]; then
            printf '[dry-run]'; printf ' %q' "${GIT_PFX[@]}" "${GIT_BASE[@]}"
            printf ' archive --format=tar HEAD --'
            printf ' %q' "${PRODUCT[@]}"; printf ' | tar -x --no-same-owner -C %q\n' "$1"
        else
            git_exec archive --format=tar HEAD -- "${PRODUCT[@]}" | tar -x --no-same-owner -C "$1" || return 1
            [ "${PIPESTATUS[0]}" -eq 0 ] || return 1
        fi
    else
        [ "$GIT_REFUSED" -eq 0 ] || warn "cannot run git as the owner of $REPO (no runuser or setpriv, or no such account)"
        say "staging: filtered copy of the working tree (no git checkout here)"
        if [ "$DRY" -eq 1 ]; then
            printf '[dry-run] filtered_copy %q %q\n' "$REPO" "$1"
        else
            filtered_copy "$1" || return 1
        fi
    fi
    [ "$DRY" -eq 1 ] || refuse_symlinks "$1"
}
warn_uncommitted() {   # D-AM-9: only HEAD is installed
    is_git_checkout || return 0
    local changed
    changed=$(git_exec status --porcelain -- "${PRODUCT[@]}" 2>/dev/null | sed 's/^...//' | tr '\n' ' ')
    [ -z "$changed" ] || warn "uncommitted changes in ${changed% } are not installed (only HEAD is)"
}

usage() {
    sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    cat <<'EOF'

Options:
  --code DIR       where the code lives (copied there from this checkout if different); default /opt/atlas
  --state DIR      state directory (SENTINEL_ATLAS): config, baseline, logs, runtime/; default /var/lib/atlas
  --user NAME      unprivileged account that runs Atlas (created if missing); default atlas
  --with-apache    also install the Apache sensitive-path log snippet (a2enconf + reload)
  --install-cron   install the crontab lines for the Atlas user (otherwise they are only printed)
  --resident-user NAME   also set up the AI resident (screen session started at boot) for this account: renders
                   /etc/atlas/resident.env and atlas-resident.service; does NOT enable or start it
  --permission-mode MODE  REQUIRED with --resident-user, the trust level, your explicit choice:
                     default            the agent asks you before risky actions (answered from the Claude app)
                     acceptEdits        file edits go through without asking, other risky actions still ask
                     plan               the agent only reads and plans
                     bypassPermissions  the agent acts WITHOUT asking (also needs --allow-dangerously-skip-permissions,
                                        which the installer then writes into RESIDENT_EXTRA_ARGS)
  --resident-name NAME   name shown in the Claude app (Remote Control); default the host name
  --model ID       Claude Code model id or alias the resident always starts with (RESIDENT_MODEL); default: account default
  --effort LEVEL   low|medium|high|xhigh|max, the effort the resident always starts with (RESIDENT_EFFORT); default: account default
  --yes            do not ask before accepting the first snapshot as the baseline
  --dry-run        print every action, change nothing
EOF
}

while [ $# -gt 0 ]; do
    case $1 in
        --code) CODE=${2:?--code needs a directory}; shift 2 ;;
        --state) STATE=${2:?--state needs a directory}; shift 2 ;;
        --user) AUSER=${2:?--user needs a name}; shift 2 ;;
        --with-apache) APACHE=1; shift ;;
        --install-cron) CRON=1; shift ;;
        --resident-user) RUSER=${2:?--resident-user needs a name}; shift 2 ;;
        --permission-mode) PMODE=${2:?--permission-mode needs a value}; shift 2 ;;
        --resident-name) RNAME=${2:?--resident-name needs a name}; shift 2 ;;
        --model) RMODEL=${2:?--model needs a value}; shift 2 ;;
        --effort) REFFORT=${2:?--effort needs a value}; shift 2 ;;
        --stage-only) STAGE_ONLY=${2:?--stage-only needs a directory}; shift 2 ;;
        --yes|-y) YES=1; shift ;;
        --dry-run|-n) DRY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "install.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done
init_git
if [ -n "$STAGE_ONLY" ]; then   # tests only
    [ "$(id -u)" -ne 0 ] || { echo "install.sh: --stage-only is a test hook, not for root" >&2; exit 2; }
    if [ ! -d "$STAGE_ONLY" ] || [ -L "$STAGE_ONLY" ]; then echo "install.sh: --stage-only: no such directory" >&2; exit 2
    fi
    [ -O "$STAGE_ONLY" ] || { echo "install.sh: --stage-only: the directory must be owned by you" >&2; exit 2; }
    [ -z "$(ls -A "$STAGE_ONLY")" ] || { echo "install.sh: --stage-only: the directory must be empty" >&2; exit 2; }
    stage_code "$STAGE_ONLY"; exit $?
fi
# Both paths are substituted into sed expressions, unit files, sudoers and cron lines: anything outside a
# plain path alphabet (space, | & % backslash, newline ...) would break the rendering or inject. Before any action.
valid_path() {   # $1 value
    [[ $1 =~ ^[A-Za-z0-9._/@+-]+$ ]]
}
if ! valid_path "$CODE" || ! valid_path "$STATE"; then
    echo "install.sh: --code/--state may contain only letters, digits and . _ / @ + -" >&2; exit 2
fi
[[ $AUSER =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || {
    echo 'install.sh: --user must match ^[a-z_][a-z0-9_-]{0,31}$' >&2; exit 2; }
case $CODE in /*) ;; *) echo "install.sh: --code must be an absolute path" >&2; exit 2 ;; esac
case $STATE in /*) ;; *) echo "install.sh: --state must be an absolute path" >&2; exit 2 ;; esac
CODE=${CODE%/}; STATE=${STATE%/}
[ -n "$CODE" ] || { echo "install.sh: --code must not be /" >&2; exit 2; }
# Code and state must not overlap: the code step replaces product directories wholesale, and a state
# dir inside one of them (e.g. --state /opt/atlas/atlas) would lose its baseline, config and history.
# Real paths, so a symlink cannot hide the overlap. Checked before any action, dry run included.
RCODE=$(realpath -m "$CODE"); RSTATE=$(realpath -m "$STATE")
# D-AM-9: the state dir is chowned and chmodded as root: never a system directory, never somebody else's data.
case $RSTATE in
    /|/etc|/usr|/bin|/sbin|/lib|/lib[0-9]*|/boot|/dev|/proc|/sys|/run|/root|/home|/var|/var/lib|/var/log|/opt|/srv|/tmp|/var/tmp)
        echo "install.sh: refusing: --state $STATE is a system directory; use a directory of its own" \
             "(default /var/lib/atlas)" >&2; exit 2 ;;
esac
# An upgrade target of a foreign-owned dir holds sentinel.env (the installer writes it, D-AM-9); nothing else counts.
is_atlas_state() {   # $1 real path
    [ -e "$1/sentinel.env" ]
}
if [ -d "$RSTATE" ] && [ -n "$(ls -A "$RSTATE" 2>/dev/null)" ] && ! is_atlas_state "$RSTATE" \
   && [ "$(stat -c %U "$RSTATE" 2>/dev/null)" != "$AUSER" ]; then
    echo "install.sh: refusing: --state $STATE is a non-empty directory that is neither owned by $AUSER nor an" \
         "Atlas state (no sentinel.env); it would be chowned and chmodded" >&2; exit 2
fi
case "$RCODE/" in
    "$RSTATE"/*) echo "install.sh: refusing: the code dir $CODE is inside (or equal to) the state dir $STATE;" \
                      "keep state in its own directory" >&2; exit 2 ;;
esac
if [ "$RCODE" != "$REPO" ]; then
    # Anywhere inside the code dir, not only inside a product entry: the staging and cleanup steps below work
    # inside the code dir too, and state there is never a valid layout.
    case "$RSTATE/" in
        "$RCODE"/*) echo "install.sh: refusing: the state dir $STATE is inside the code dir $CODE, which the install" \
                         "replaces; keep state in its own directory (default /var/lib/atlas)" >&2; exit 2 ;;
    esac
fi

# --- AI resident options (optional): validated before any action ---------------------------------------
RESIDENT_EXTRA=''
MODE_HELP='  default            the agent asks you before risky actions (answered from the Claude app)
  acceptEdits        file edits go through without asking, other risky actions still ask
  plan               the agent only reads and plans
  bypassPermissions  the agent acts WITHOUT asking: it runs any command the account may run, unattended'
if [ -n "$RUSER" ]; then
    [[ $RUSER =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || {
        echo 'install.sh: --resident-user must match ^[a-z_][a-z0-9_-]{0,31}$' >&2; exit 2; }
    if [ -z "$PMODE" ] && [ -t 0 ] && [ "$YES" -eq 0 ]; then
        printf 'Choose the trust level of the AI resident (type the exact word):\n%s\n> ' "$MODE_HELP" >&2
        read -r PMODE
    fi
    case $PMODE in
        default|acceptEdits|plan|bypassPermissions) ;;
        *) printf 'install.sh: --resident-user needs --permission-mode, an explicit choice, one of:\n%s\n' \
               "$MODE_HELP" >&2
           exit 2 ;;
    esac
    [ -n "$RNAME" ] || RNAME=$(hostname 2>/dev/null || echo atlas-server)
    [[ $RNAME =~ ^[A-Za-z0-9._-]{1,64}$ ]] || {
        echo 'install.sh: --resident-name may contain only letters, digits and . _ -' >&2; exit 2; }
    RHOME=$(getent passwd "$RUSER" | cut -d: -f6)
    if [ -z "$RHOME" ]; then
        if [ "$DRY" -eq 1 ]; then RHOME="<home of $RUSER>"
        else echo "install.sh: --resident-user $RUSER does not exist (create the account first)" >&2; exit 2; fi
    fi
    [ "$RHOME" = "<home of $RUSER>" ] || valid_path "$RHOME" || { echo "install.sh: the home directory of $RUSER has characters outside the path alphabet" >&2; exit 2; }
    model_re='^[a-z0-9][]a-z0-9.[-]{1,63}$'
    if [ -n "$RMODEL" ] && [[ ! $RMODEL =~ ${model_re} ]]; then
        echo 'install.sh: --model must match ^[a-z0-9][a-z0-9.[]-]{1,63}$ (for example claude-opus-5-5 or opus)' >&2; exit 2
    fi
    case $REFFORT in ''|low|medium|high|xhigh|max) ;;
        *) echo 'install.sh: --effort must be one of low|medium|high|xhigh|max' >&2; exit 2 ;;
    esac
    [ "$PMODE" = bypassPermissions ] && RESIDENT_EXTRA='--allow-dangerously-skip-permissions'
elif [ -n "$PMODE" ] || [ -n "$RNAME" ] || [ -n "$RMODEL" ] || [ -n "$REFFORT" ]; then
    echo "install.sh: --permission-mode, --resident-name, --model and --effort need --resident-user" >&2; exit 2
fi

run() {   # every action that changes the system goes through here
    if [ "$DRY" -eq 1 ]; then
        printf '[dry-run]'; printf ' %q' "$@"; printf '\n'
    else
        "$@"
    fi
}

# --- 1. Prerequisites ---------------------------------------------------------------------------
say "checking prerequisites"
missing=()
need() { command -v "$1" >/dev/null 2>&1 || missing+=("$1 (package: $2)"); }
need systemctl systemd
need journalctl systemd
need python3 python3
need sudo sudo
need visudo sudo
need ss iproute2
need crontab cron
need timeout coreutils
need runuser util-linux
if command -v python3 >/dev/null 2>&1 && ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
    missing+=("python3 >= 3.11 (found $(python3 -c 'import platform; print(platform.python_version())'))")
fi
if [ "$APACHE" -eq 1 ]; then
    need apache2ctl apache2
    need a2enconf apache2
fi
command -v mail >/dev/null 2>&1 || warn "no 'mail' command: escalation cannot mail anyone (install bsd-mailx or mailutils and an MTA)"
for opt in certbot ufw fail2ban-client docker screen; do
    command -v "$opt" >/dev/null 2>&1 || say "optional tool not installed (fine, Atlas skips it): $opt"
done
if [ "${#missing[@]}" -gt 0 ]; then
    printf 'MISSING: %s\n' "${missing[@]}" >&2
    if [ "$DRY" -eq 1 ]; then
        warn "continuing because this is a dry run"
    else
        exit 1
    fi
fi
if [ "$DRY" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    echo "install.sh: run as root (sudo ./install.sh ...), or use --dry-run" >&2
    exit 1
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/atlas-install.XXXXXX") || exit 1
trap 'rm -rf "$TMP"' EXIT
# C-F1: after the code step every template is read from the installed, root-owned $CODE (in an in-place install
# that is the checkout itself, which warn_loose_code reports). A dry run installs nothing, so it reads the
# checkout instead but prints the path it would read.
if [ "$(realpath -m "$CODE")" = "$REPO" ] || [ "$DRY" -eq 0 ]; then READ_ROOT=$CODE; else READ_ROOT=$REPO; fi
rd() { printf '%s/%s' "$READ_ROOT" "$1"; }   # $1 path relative to the code root
render() {   # $1 template (relative to the code root)  $2 output
    [ "$DRY" -eq 0 ] || printf '[dry-run] render %s/%s\n' "$CODE" "$1"
    sed -e "s|@ATLAS_CODE@|$CODE|g" -e "s|@ATLAS_STATE@|$STATE|g" -e "s|@ATLAS_USER@|$AUSER|g" \
        -e "s|@RESIDENT_USER@|${RUSER:-}|g" -e "s|@RESIDENT_HOME@|${RHOME:-}|g" "$(rd "$1")" > "$2"
}

# --- 2. The Atlas user --------------------------------------------------------------------------
if id -u "$AUSER" >/dev/null 2>&1; then
    say "user $AUSER exists"
    AGROUP=$(id -gn "$AUSER")
else
    say "creating system user $AUSER"
    run useradd --system --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$AUSER"
    AGROUP=$AUSER
fi
if [ "$AUSER" != root ]; then
    # read access to the system journal and to /var/log/apache2 (root:adm 0640)
    for g in adm systemd-journal; do
        getent group "$g" >/dev/null 2>&1 && run usermod -a -G "$g" "$AUSER"
    done
fi

warn_loose_code() {   # D-AM-9: an in-place install copies nothing, so it cannot fix ownership; say so loudly
    local loose
    loose=$(cd "$REPO" && find "${PRODUCT[@]}" \( ! -user root -o -perm /022 \) ! -type l -print 2>/dev/null | head -n 3)
    [ -z "$loose" ] && return 0
    warn "in-place install: these product files are not owned by root or writable by group/other, so the account" \
         "that owns them can rewrite what runs as root (first three):"
    printf '  %s/%s\n' "$REPO" "${loose//$'\n'/$'\n'  $REPO/}" >&2
    warn "fix: chown -R root:root $REPO && chmod -R go-w $REPO  (or install to a separate --code dir)"
}

# --- 3. Code ------------------------------------------------------------------------------------
if [ "$(realpath -m "$CODE")" = "$REPO" ]; then
    say "code already in place: $CODE"
    warn_loose_code
else
    say "copying the code to $CODE"
    run install -d -m 0755 "$CODE"
    # Stage the new tree next to the target (same file system), then swap entry by entry with two
    # renames: the code dir never lacks an entry for longer than a rename, a file removed from the
    # product does not linger, and files in the code dir that are not product entries are left alone.
    NEW_DIR="$CODE/.atlas-install-new"; OLD_DIR="$CODE/.atlas-install-old"
    for d in "$NEW_DIR" "$OLD_DIR"; do   # leftovers of an interrupted run
        if [ -e "$d" ] || [ -L "$d" ]; then run rm -rf "$d"; fi
    done
    run install -d -m 0755 "$NEW_DIR" "$OLD_DIR"
    warn_uncommitted
    stage_code "$NEW_DIR" || {
        echo "install.sh: copying the code failed; $CODE is unchanged" >&2; exit 1; }
    # D-AM-9: root-owned, never group/other-writable: the agent account must not rewrite what runs as root
    run chown -R root:root "$NEW_DIR" || { echo "install.sh: cannot make the new code root-owned; $CODE is unchanged" >&2; exit 1; }
    run chmod -R go-w "$NEW_DIR" || { echo "install.sh: cannot make the new code read-only; $CODE is unchanged" >&2; exit 1; }
    for e in "${PRODUCT[@]}"; do
        if [ -e "$CODE/$e" ] || [ -L "$CODE/$e" ]; then
            run mv "$CODE/$e" "$OLD_DIR/$e" || { echo "install.sh: cannot move $CODE/$e aside" >&2; exit 1; }
        fi
        run mv "$NEW_DIR/$e" "$CODE/$e" || {
            [ -e "$OLD_DIR/$e" ] && mv "$OLD_DIR/$e" "$CODE/$e"
            echo "install.sh: cannot put the new $e in place; the old one was restored" >&2; exit 1; }
    done
    run rm -rf "$NEW_DIR" "$OLD_DIR"
fi

# --- 4. State directory and the one config file --------------------------------------------------
say "state directory $STATE"
run install -d -m 0750 -o "$AUSER" -g "$AGROUP" "$STATE"
# D-AM-9: the atlas account owns the state dir and can plant a symlink or hand over a directory; as root, install -d
# and the later writes would chown or write through it. A subdir that is a symlink or not owned by it is skipped.
# S-F3: residual race: the atlas account may still swap a subdir for a symlink between this check and the use. That
# is harmless because every mutation below runs AS the atlas user (as_atlas), so a swap can only touch what atlas
# already owns; root never chowns, chmods or writes through anything inside $STATE. Creating $STATE itself stays root
# (install -d -o): its parent is root-owned.
as_atlas() { run runuser -u "$AUSER" -- "$@"; }
SKIPPED=()
safe_subdir() {   # $1 path: true when it is absent or a real directory owned by the atlas user
    if [ -L "$1" ] || { [ -e "$1" ] && [ "$(stat -c %U "$1" 2>/dev/null)" != "$AUSER" ]; }; then
        warn "skipping $1: it is a symlink or not owned by $AUSER; left as it is, nothing is changed through it"
        SKIPPED+=("$1"); return 1
    fi
}
for d in jobs.d bridges.d pauses snapshots runtime; do
    safe_subdir "$STATE/$d" && as_atlas install -d -m 0750 "$STATE/$d"
done
# State files are never group/other-writable (cron used to create them 0664 under a 002 umask). Regular files only,
# same filesystem, symlinks not followed.
loose=0
[ -d "$STATE" ] && loose=$(find "$STATE" -xdev -type f ! -type l -perm /022 | wc -l)
if [ "$DRY" -eq 1 ]; then
    say "state files made non-group-writable: would fix $loose (dry run)"
else
    say "state files made non-group-writable: $loose"
fi
# D-AM-9: skipped subdirs are pruned, symlinks are never touched
prune=()
for d in "${SKIPPED[@]}"; do prune+=(-path "$d" -o); done
if [ "${#prune[@]}" -gt 0 ]; then
    as_atlas find "$STATE" -xdev \( "${prune[@]}" -false \) -prune -o -type f ! -type l -perm /022 -exec chmod go-w {} +
else
    as_atlas find "$STATE" -xdev -type f ! -type l -perm /022 -exec chmod go-w {} +
fi
install_if_absent() {   # $1 source (root-owned code dir, world-readable)  $2 destination in $STATE  $3 mode
    # Fix round 2 F1: written AS the atlas user, never by root: a destination symlink swapped in after this check can
    # only make atlas write what atlas may already write (the file ends up owned by it, group = its primary group).
    if [ -L "$2" ]; then
        warn "skipping $2: it is a symlink"
    elif [ -e "$2" ]; then
        say "keeping existing $2"
    else
        as_atlas install -m "$3" "$1" "$2"
    fi
}
install_if_absent "$CODE/examples/sentinel.env" "$STATE/sentinel.env" 0640
is_example() {   # $1 file  $2 example: absent, or still the untouched example (a fresh state)
    [ ! -e "$1" ] || cmp -s "$1" "$2"
}
is_example "$STATE/known-ips.txt" "$(rd examples/known-ips.txt)" && FRESH_IPS=1 || FRESH_IPS=0
is_example "$STATE/http-expected.json" "$(rd examples/http-expected.json)" && FRESH_HTTP=1 || FRESH_HTTP=0
install_if_absent "$CODE/examples/known-ips.txt" "$STATE/known-ips.txt" 0640
install_if_absent "$CODE/examples/http-expected.json" "$STATE/http-expected.json" 0640
if [[ " ${SKIPPED[*]} " != *" $STATE/pauses "* ]]; then
    install_if_absent "$CODE/atlas/pauses/README.md" "$STATE/pauses/README.md" 0640
fi

# Runtime state used to live in a world-writable directory (default /var/tmp/sentinel). Move it into
# $STATE/runtime once, but only a real directory (not a symlink) that the Atlas user owns: anyone else could have
# planted it, and an rm -rf on a path we do not own is exactly what must not happen as root.
LEGACY=${ATLAS_LEGACY_STATE:-/var/tmp/sentinel}
# Never touch it when it equals or contains/is inside the (real) state or code dir: the rm -rf below would delete
# the live state or the code (e.g. --state /var/tmp/sentinel). Real paths, so symlinks cannot hide the overlap.
RLEGACY=$(realpath -m "$LEGACY")
overlaps() {   # $1 $2 real paths: equal, or one inside the other
    case "$1/" in "$2"/*) return 0 ;; esac
    case "$2/" in "$1"/*) return 0 ;; esac
    return 1
}
if [ -e "$LEGACY" ] && { overlaps "$RLEGACY" "$RSTATE" || overlaps "$RLEGACY" "$RCODE"; }; then
    warn "legacy state $LEGACY overlaps the state dir $STATE or the code dir $CODE; not migrated and never removed"
elif [[ " ${SKIPPED[*]} " == *" $STATE/runtime "* ]] && [ -e "$LEGACY" ]; then
    warn "legacy state $LEGACY not migrated: $STATE/runtime was skipped (symlink or foreign owner)"
elif [ -d "$LEGACY" ] && [ ! -L "$LEGACY" ] && [ "$(stat -c %U "$LEGACY")" = "$AUSER" ]; then
    say "migrating the legacy runtime state $LEGACY -> $STATE/runtime"
    migrated=1
    for f in "$LEGACY"/escalation.log "$LEGACY"/router-sent.json "$LEGACY"/sent-*; do
        if [ ! -f "$f" ] || [ -L "$f" ]; then continue; fi
        if [ ! -e "$STATE/runtime/${f##*/}" ]; then
            as_atlas mv "$f" "$STATE/runtime/${f##*/}" || { warn "could not move $f"; migrated=0; }
        fi
    done
    if [ "$migrated" -eq 1 ]; then
        run rm -rf --one-file-system "$LEGACY"
    else
        warn "legacy state $LEGACY kept: not every file could be moved"
    fi
elif [ -e "$LEGACY" ] || [ -L "$LEGACY" ]; then
    warn "legacy state $LEGACY not migrated (owner $(stat -c %U "$LEGACY" 2>/dev/null || echo '?') or a symlink); remove it by hand"
fi

# --- 5. systemd units ---------------------------------------------------------------------------
say "systemd units -> $SYSTEMD_DIR"
for u in "${UNITS[@]}"; do
    render "sentinel/units/$u" "$TMP/$u"
    run install -m 0644 "$TMP/$u" "$SYSTEMD_DIR/$u"
done
run systemctl daemon-reload
# The escalation timer is enabled in step 9, after the first patrol: before it there is no heartbeat yet and
# escalation would mail "patrol missing" on a perfectly healthy fresh install.
run systemctl enable --now sentinel-stream.service
# an upgrade replaced the code under a running stream: restart it (a no-op when it is not running)
run systemctl try-restart sentinel-stream.service

# --- 5b. AI resident (optional): files only, never enabled or started here -----------------------
if [ -n "$RUSER" ]; then
    say "AI resident for $RUSER (trust level: $PMODE)"
    for f in examples/resident/resident.env examples/systemd/atlas-resident.service; do
        [ -s "$(rd "$f")" ] || { echo "install.sh: the template $CODE/$f is missing or empty" >&2; exit 1; }
    done
    render "examples/systemd/atlas-resident.service" "$TMP/atlas-resident.service"
    [ "$DRY" -eq 0 ] || printf '[dry-run] render %s/examples/resident/resident.env\n' "$CODE"
    sed -e "s|^RESIDENT_NAME=.*|RESIDENT_NAME=\"$RNAME\"|" \
        -e "s|^RESIDENT_PERMISSION_MODE=.*|RESIDENT_PERMISSION_MODE=\"$PMODE\"|" \
        -e "s|^RESIDENT_MODEL=.*|RESIDENT_MODEL=\"$RMODEL\"|" -e "s|^RESIDENT_EFFORT=.*|RESIDENT_EFFORT=\"$REFFORT\"|" \
        -e "s|^RESIDENT_EXTRA_ARGS=.*|RESIDENT_EXTRA_ARGS=\"$RESIDENT_EXTRA\"|" \
        -e "s|^SENTINEL_ATLAS=.*|SENTINEL_ATLAS=\"$STATE\"|" -e "s|^ATLAS_CODE=.*|ATLAS_CODE=\"$CODE\"|" \
        "$(rd examples/resident/resident.env)" > "$TMP/resident.env"
    if [ ! -s "$TMP/resident.env" ] || ! grep -q '^RESIDENT_PERMISSION_MODE=' "$TMP/resident.env"; then
        echo "install.sh: the rendered resident.env is empty or has no RESIDENT_PERMISSION_MODE line" >&2; exit 1
    fi
    if grep -hE '@[A-Z_]+@' "$TMP/atlas-resident.service" "$TMP/resident.env" >/dev/null; then
        echo "install.sh: a placeholder was left in the rendered resident files" >&2; exit 1
    fi
    if [ "$DRY" -eq 1 ]; then
        say "rendered resident.env:"; grep -v '^#' "$TMP/resident.env" | grep -v '^$' | sed 's/^/    /'
        say "rendered atlas-resident.service:"; grep -v '^#' "$TMP/atlas-resident.service" | grep -v '^$' | sed 's/^/    /'
    fi
    run install -d -m 0755 -o root -g root "$ETC_DIR"
    if [ -e "$ETC_DIR/resident.env" ]; then
        say "keeping existing $ETC_DIR/resident.env (your choices stay; to change them edit RESIDENT_PERMISSION_MODE, RESIDENT_MODEL, RESIDENT_EFFORT as root, then systemctl restart atlas-resident: that ends the current session)"
    else
        run install -m 0644 -o root -g root "$TMP/resident.env" "$ETC_DIR/resident.env"
    fi
    run install -m 0644 "$TMP/atlas-resident.service" "$SYSTEMD_DIR/atlas-resident.service"
    run systemctl daemon-reload
    # SENTINEL_RESIDENT_UNIT is NOT set here: the unit is not started yet (the human logs in first), so Atlas would
    # report "resident dead" at once. The final steps print the line to run after `systemctl enable --now`.
    if [ "$PMODE" = bypassPermissions ]; then
        warn "bypassPermissions: the AI resident will act WITHOUT asking, started at boot, unattended, with every" \
             "right the account $RUSER has. Only you can undo this choice: edit RESIDENT_PERMISSION_MODE."
    fi
fi

# --- 6. Apache snippet (optional) ---------------------------------------------------------------
if [ "$APACHE" -eq 1 ]; then
    say "Apache sensitive-path log snippet"
    run install -m 0644 "$CODE/sentinel/apache/sentinel-sensitive.conf" "$APACHE_CONF_DIR/sentinel-sensitive.conf"
    run a2enconf -q sentinel-sensitive
    run apache2ctl configtest
    run systemctl reload apache2
else
    say "skipping the Apache snippet (use --with-apache)"
fi

# --- 7. sudoers drop-in: exactly the read-only commands Atlas runs -------------------------------
if [ "$AUSER" = root ]; then
    say "user is root: no sudoers drop-in needed"
else
    render "examples/sudoers.d/atlas" "$TMP/sudoers-atlas"
    if command -v visudo >/dev/null 2>&1; then
        # a check of a temp file, harmless, so it runs in a dry run too
        if ! visudo -cf "$TMP/sudoers-atlas" >/dev/null; then
            echo "install.sh: the rendered sudoers file does not parse (sudo >= 1.9.10 needed); nothing installed" >&2
            exit 1
        fi
        say "sudoers drop-in parses (visudo -cf)"
    fi
    run install -m 0440 -o root -g root "$TMP/sudoers-atlas" "$SUDOERS_DIR/atlas"
fi

# --- 8. crontab ---------------------------------------------------------------------------------
render "sentinel/units/crontab.example" "$TMP/crontab"
say "crontab lines for user $AUSER:"
grep -v '^#' "$TMP/crontab" | sed 's/^/    /'
if [ "$CRON" -eq 1 ]; then
    if [ "$DRY" -eq 1 ]; then
        printf '[dry-run] crontab -u %q -  (existing atlas-managed lines replaced by the lines above)\n' "$AUSER"
    else
        { crontab -u "$AUSER" -l 2>/dev/null | grep -v 'atlas-managed'; grep -v '^#' "$TMP/crontab"; } | crontab -u "$AUSER" -
        say "crontab installed"
    fi
else
    say "not installed: add them with 'crontab -u $AUSER -e', or rerun with --install-cron"
fi

# --- 9. First snapshot and baseline -------------------------------------------------------------
as_user() {
    if [ "$AUSER" = "$(id -un)" ]; then
        run env SENTINEL_ATLAS="$STATE" "$@"
    else
        run sudo -u "$AUSER" env SENTINEL_ATLAS="$STATE" "$@"
    fi
}
say "first snapshot"
as_user python3 "$CODE/atlas/atlas.py" snap
if [ -e "$STATE/baseline.json" ]; then
    # A reinstall or an update never accepts the current state on its own (not even with --yes):
    # drift since the last bless, an intruder's account included, would silently become the baseline.
    say "keeping the existing baseline; review the drift first:"
    say "    sudo -u $AUSER env SENTINEL_ATLAS=$STATE python3 $CODE/atlas/atlas.py check   (then bless if it is yours)"
elif [ "$YES" -eq 1 ]; then
    as_user python3 "$CODE/atlas/atlas.py" bless
elif [ "$DRY" -eq 1 ]; then
    say "would ask before accepting the snapshot as the baseline (bless); --yes skips the question"
    as_user python3 "$CODE/atlas/atlas.py" bless
else
    read -r -p "Accept this snapshot as the baseline now (atlas.py bless)? [y/N] " answer
    case $answer in
        [yY]*) as_user python3 "$CODE/atlas/atlas.py" bless ;;
        *) say "later: sudo -u $AUSER env SENTINEL_ATLAS=$STATE python3 $CODE/atlas/atlas.py bless"
           say "until then the patrol reports UNKNOWN (no baseline yet)" ;;
    esac
fi

# --- 9b. First-run quiet: the operator's address, the vhosts' current answers, one patrol --------------
# Without these the first patrol alarms for the operator's own login and for every vhost ("unknown expectation").
valid_ip() {   # $1 candidate; prints the normalized address, fails when it is not an IP (a zone id is refused)
    case $1 in *%*) return 1 ;; esac   # Python accepts a zone id; a known address has none
    python3 -I -c 'import ipaddress, sys; print(ipaddress.ip_address(sys.argv[1]))' "$1" 2>/dev/null
}
KNOWN_HOW="add your address: echo 'YOUR.IP.ADDRESS' | sudo tee -a $STATE/known-ips.txt"
if [ "$FRESH_IPS" -ne 1 ]; then
    say "keeping existing $STATE/known-ips.txt"
elif [ -n "${SSH_CONNECTION:-}" ]; then
    CLIENT_IP=${SSH_CONNECTION%% *}
    if ! CLIENT_IP=$(valid_ip "$CLIENT_IP"); then
        warn "the SSH client address is not a valid IP address; known-ips.txt left alone"
        say "$KNOWN_HOW"
    else
        add=0
        if [ "$YES" -eq 1 ]; then add=1
        elif [ -t 0 ] && [ "$DRY" -eq 0 ]; then
            read -r -p "Add your SSH address $CLIENT_IP to known-ips.txt (no alarm for your own logins)? [y/N] " answer
            case $answer in [yY]*) add=1 ;; esac
        fi
        if [ "$add" -eq 1 ]; then
            say "known-ips.txt: adding the operator address $CLIENT_IP"
            # shellcheck disable=SC2016  # the $1..$3 belong to the inner sh
            as_user sh -c 'printf "# %s\n%s\n" "$1" "$2" >> "$3"' sh \
                "operator address added by the installer $(date +%F)" "$CLIENT_IP" "$STATE/known-ips.txt"
        else
            say "not added. $KNOWN_HOW   (until then your own SSH login alarms)"
        fi
    fi
else
    say "no SSH session detected. $KNOWN_HOW   (until then your own SSH login alarms)"
fi

SITES_DIR=${HTTP_SITES_DIR:-/etc/apache2/sites-enabled}
LEARN_PY=$(cat <<'PY'
import json
import sys

sys.path.insert(0, sys.argv[1] + "/atlas/sensors")
import http_probes as h

learned = {}
for name in h.vhosts():
    try:
        learned[name] = [h.fetch("https://%s/" % name)]
    except h.FetchError as e:
        print("skipped %s: %s" % (name, e))
if not learned:
    print("no vhost answered: the example http-expected.json stays")
    sys.exit(0)
data = {"_extra_urls_cmd": ""}
data.update(learned)
with open(sys.argv[2], "w") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
for name, codes in learned.items():
    print("recorded %s -> %s" % (name, codes))
PY
)
if [ "$FRESH_HTTP" -ne 1 ]; then
    say "keeping existing $STATE/http-expected.json"
elif [ "$APACHE" -eq 1 ] && grep -rqsi '^[[:space:]]*ServerName' "$SITES_DIR" 2>/dev/null; then
    say "http-expected.json: recording the current first status code of each enabled vhost"
    as_user "HTTP_SITES_DIR=$SITES_DIR" python3 -I -c "$LEARN_PY" "$CODE" "$STATE/http-expected.json" || \
        warn "could not record the vhost answers; the example http-expected.json stays"
    say "REVIEW $STATE/http-expected.json: these are today's answers, not necessarily the right ones"
fi

say "first patrol (so the heartbeat exists before the escalation timer starts)"
as_user "$CODE/atlas/patrol.sh" || warn "the first patrol reported a problem; read $STATE/ALERT"
run systemctl enable --now sentinel-escalation.timer

if [ ! -e "$STATE/sentinel.env" ] || ! grep -qE '^SENTINEL_EMAIL=.+' "$STATE/sentinel.env" 2>/dev/null; then
    say "NEXT: set SENTINEL_EMAIL in $STATE/sentinel.env - until then escalation reports UNKNOWN (no recipient)"
fi
if [ -n "$RUSER" ]; then
    say "AI resident model $([ -n "$RMODEL" ] && echo "$RMODEL" || echo 'account default'), effort $([ -n "$REFFORT" ] && echo "$REFFORT" || echo 'account default')"
    say "AI resident: NOT started. Remaining steps, as $RUSER over SSH:"
    say "    1. claude auth login          (open the URL on your own computer, paste the code back)"
    say "    2. cd to RESIDENT_DIR in $ETC_DIR/resident.env, run claude once, answer the trust and Remote Control prompts"
    say "    3. sudo systemctl enable --now atlas-resident"
    say "    4. then tell Atlas the unit exists (otherwise it never reports the resident dead):"
    say "       sudo sed -i 's|^SENTINEL_RESIDENT_UNIT=.*|SENTINEL_RESIDENT_UNIT=atlas-resident.service|' $STATE/sentinel.env"
    say "    (screen must be installed: sudo apt-get install -y screen; details in docs/quickstart.md step 9)"
elif [ -r "$ETC_DIR/resident.env" ]; then
    # An upgrade run without --resident-user: report what is configured, never touch the file.
    renv() { sed -n "s/^$1=\"\{0,1\}\([^\"]*\)\"\{0,1\}[[:space:]]*$/\1/p" "$ETC_DIR/resident.env" | head -n 1; }
    cm=$(renv RESIDENT_PERMISSION_MODE); cmodel=$(renv RESIDENT_MODEL); ceffort=$(renv RESIDENT_EFFORT)
    say "AI resident: configured (trust level ${cm:-not set}, model ${cmodel:-account default}, effort ${ceffort:-account default}); edit $ETC_DIR/resident.env to change"
else
    say "AI resident (optional): not set up. To start an AI session at boot you must choose its trust level:"
    say "    ./install.sh --resident-user NAME --permission-mode default|acceptEdits|plan|bypassPermissions"
    say "    (see docs/quickstart.md step 9)"
fi
say "done$([ "$DRY" -eq 1 ] && echo ' (dry run: nothing was changed)')"
