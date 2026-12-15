#!/usr/bin/env bash
# install.sh - install Atlas + Sentinel on a Debian/Ubuntu host with systemd (Apache optional).
#
#   ./install.sh [--code DIR] [--state DIR] [--user NAME] [--with-apache] [--install-cron] [--yes] [--dry-run]
#                [--resident-user NAME --permission-mode MODE [--resident-name NAME]
#                 [--model ID] [--effort LEVEL]]
#
# Idempotent: run it again after an update. It never overwrites an existing sentinel.env (or any other
# file in the state directory). --dry-run prints every action instead of doing it; every system
# command goes through step/act, which is what makes the dry run honest (and testable) and the install
# fail closed (D-AM-25): the first failed step stops it, names the step and lists what changed.
# Exit codes: 0 only after "done"; 1 a failed step or prerequisite; 2 a usage error or refusal before any action.
# Defaults: code /opt/atlas, state /var/lib/atlas, user atlas. Reverse: uninstall.sh.
set -uo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CODE=/opt/atlas
STATE=/var/lib/atlas
AUSER=atlas
DRY=0 APACHE=0 CRON=0 YES=0
RUSER='' PMODE='' RNAME='' RMODEL='' REFFORT='' RNAME_SET=0
# Tests only: ATLAS_ETC_DIR points the resident config at a private dir; production uses /etc/atlas.
ETC_DIR=${ATLAS_ETC_DIR:-/etc/atlas}
SYSTEMD_DIR=${ATLAS_SYSTEMD_DIR:-/etc/systemd/system}
SUDOERS_DIR=${ATLAS_SUDOERS_DIR:-/etc/sudoers.d}
APACHE_CONF_DIR=${ATLAS_APACHE_CONF_DIR:-/etc/apache2/conf-available}
UNITS=(sentinel-stream.service sentinel-escalation.service sentinel-escalation.timer)
# D-AM-64: the root revive (restarts an active resident whose session sensor stays absent): always installed, inert until
# SENTINEL_RESIDENT_REVIVE_AFTER is set; its timer is enabled in step 9 only when sentinel.env names the fixed resident unit.
REVIVE_UNITS=(atlas-resident-revive.service atlas-resident-revive.timer)
# Every top-level entry that belongs to the product (tests/test_install.py checks that nothing tracked is
# forgotten). A (re)install REPLACES each of them in the code dir, so they must never hold state.
# D-AM-3: VERSION (what `atlas.py --version` reads) and CHANGELOG.md are product files too
PRODUCT=(atlas sentinel i18n examples docs agent AGENTS.md README.md CHANGELOG.md VERSION LICENSE install.sh uninstall.sh)
export PATH="$PATH:/usr/sbin:/sbin"
say() { printf '==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
STAGE_ONLY=''   # tests only: --stage-only DIR stages the code into DIR and exits (no root, no other action)

# --- Fail closed (D-AM-25): act / step / fail ----------------------------------------------------------
# D-AM-25: every system change is a step or an act. CHANGED lists the steps that completed, in order, each once
# (an idempotent re-apply counts: it "may have changed"); a dry run records nothing. step/act/fail are never
# called inside $( ), a pipeline or ( ): their exit would end only the subshell and the install would go on.
CHANGED=() CUR_STEP=''
note_changed() {   # $1 step name
    local c
    for c in "${CHANGED[@]}"; do [ "$c" != "$1" ] || return 0; done
    CHANGED+=("$1")
}
fail() {   # $1 step  $2 exit code of the failed command  $3 optional detail; exit 1, nothing is rolled back
    local list=nothing
    if [ "${#CHANGED[@]}" -gt 0 ]; then
        printf -v list '%s, ' "${CHANGED[@]}"; list=${list%, }
    elif [ "$DRY" -eq 1 ]; then
        list='nothing (dry run)'
    fi
    printf 'install: step %s failed (exit %s); changed so far: %s\n' "$1" "$2" "$list" >&2
    [ -z "${3:-}" ] || printf 'install: %s\n' "$3" >&2
    printf 'install: nothing was rolled back; fix the cause and run install.sh again (it is idempotent)\n' >&2
    exit 1
}
act() {   # $1 step name, then the command: returns its status (best effort or local recovery); step = act + fail
    local name=$1 rc
    shift
    if [ "$DRY" -eq 1 ]; then
        printf '[dry-run]'; printf ' %q' "$@"; printf '\n'
        return 0
    fi
    CUR_STEP=$name
    "$@"; rc=$?
    CUR_STEP=''
    [ "$rc" -ne 0 ] || note_changed "$name"
    return "$rc"
}
step() {   # $1 step name, then the command: a failure stops the install
    act "$@" || fail "$1" $?
}
check() {   # a command that changes nothing (never recorded): printed in a dry run, returns its status
    if [ "$DRY" -eq 1 ]; then
        printf '[dry-run]'; printf ' %q' "$@"; printf '\n'
        return 0
    fi
    "$@"
}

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
           -o -path 'atlas/REPORT-TO-SEND.undelivered.*' -o -path 'atlas/.REPORT-TO-SEND.*' \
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
        # B-AM-5 (D-AM-25): a tree with .git that git (installed) cannot read is never copied as a working tree
        if [ "$GIT_REFUSED" -eq 0 ] && [ -e "$REPO/.git" ] && command -v git >/dev/null 2>&1; then
            fail code-stage 1 "$REPO has a .git that git cannot read; refusing to copy its working tree (uncommitted changes included): repair the checkout or install from a tarball"
        fi
        [ "$GIT_REFUSED" -eq 0 ] || warn "cannot run git as the owner of $REPO (no runuser or setpriv, or no such account)"
        say "staging: filtered copy of the working tree (no git checkout here)"
        if [ "$DRY" -eq 1 ]; then
            printf '[dry-run] filtered_copy %q %q\n' "$REPO" "$1"
        else
            filtered_copy "$1" || return 1
        fi
    fi
    [ "$DRY" -eq 1 ] || { refuse_symlinks "$1" && note_changed code-stage; }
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
        --resident-name) RNAME=${2:?--resident-name needs a name}; RNAME_SET=1; shift 2 ;;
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
# D-AM-64 (C-F5): the revive's own directory is deleted by uninstall.sh; code or state at, above or below it would be
# deleted or replaced with it. ATLAS_REVIVE_DIR is a test seam, like the other ATLAS_*_DIR variables.
RREVIVE=$(realpath -m "${ATLAS_REVIVE_DIR:-/var/lib/atlas-revive}")
for rp in "$RCODE" "$RSTATE"; do
    case "$rp/" in
        "$RREVIVE"/* ) revive_clash=1 ;;
        *) case "$RREVIVE/" in "$rp"/*) revive_clash=1 ;; *) revive_clash=0 ;; esac ;;
    esac
    if [ "$revive_clash" = 1 ]; then
        echo "install.sh: refusing: --code/--state ($rp) equals, contains or lies inside the revive directory $RREVIVE" \
             "(it is owned by the revive unit and removed by uninstall.sh)" >&2; exit 2
    fi
done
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
    need a2disconf apache2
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
# D-AM-40 (B-AM-7): STAGED_OWN=1 while this run's staged sudoers drop-in exists and is not renamed yet; every exit
# path (a signal reaches fail, which exits) removes it. Only the staged name is ever removed, never the live drop-in.
STAGED='' STAGED_OWN=0
trap 'rm -rf "$TMP"; [ "$STAGED_OWN" -eq 0 ] || rm -f "$STAGED"' EXIT
# D-AM-25: a signal names the step it interrupted (SIGKILL prints nothing; the next run cleans its leftovers)
trap 'fail "${CUR_STEP:-between-steps}" 130 "interrupted by a signal"' INT TERM
# D-AM-25: a configuration that is broken before Atlas touches it stops the install with nothing changed
if [ "$APACHE" -eq 1 ]; then
    check apache2ctl configtest || fail apache-precheck $? "apache2ctl configtest fails before the install changed anything; fix the Apache configuration first"
fi
# C-F1: after the code step every template is read from the installed, root-owned $CODE (in an in-place install
# that is the checkout itself, which warn_loose_code reports). A dry run installs nothing, so it reads the
# checkout instead but prints the path it would read.
if [ "$(realpath -m "$CODE")" = "$REPO" ] || [ "$DRY" -eq 0 ]; then READ_ROOT=$CODE; else READ_ROOT=$REPO; fi
rd() { printf '%s/%s' "$READ_ROOT" "$1"; }   # $1 path relative to the code root
render() {   # $1 template (relative to the code root)  $2 output; D-AM-25: non-zero on any failure, never an empty unit
    [ "$DRY" -eq 0 ] || printf '[dry-run] render %s/%s\n' "$CODE" "$1"
    sed -e "s|@ATLAS_CODE@|$CODE|g" -e "s|@ATLAS_STATE@|$STATE|g" -e "s|@ATLAS_USER@|$AUSER|g" \
        -e "s|@RESIDENT_USER@|${RUSER:-}|g" -e "s|@RESIDENT_HOME@|${RHOME:-}|g" "$(rd "$1")" > "$2" || return 1
    [ -s "$2" ] || return 1
    ! grep -qE '@[A-Z_]+@' "$2"
}

# --- 2. The Atlas user --------------------------------------------------------------------------
if id -u "$AUSER" >/dev/null 2>&1; then
    say "user $AUSER exists"
    AGROUP=$(id -gn "$AUSER")
else
    say "creating system user $AUSER"
    step user useradd --system --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$AUSER"
    AGROUP=$AUSER
fi
if [ "$AUSER" != root ]; then
    # read access to the system journal and to /var/log/apache2 (root:adm 0640)
    for g in adm systemd-journal; do
        if getent group "$g" >/dev/null 2>&1; then step user-groups usermod -a -G "$g" "$AUSER"; fi
    done
fi

# D-AM-64 (Codex r3 F5): the revive unit runs as root and executes and imports files of the code dir. An in-place install
# runs the checkout itself, so those files (and their directories) must be root-owned, not group/other-writable and not
# symlinks; a copied install makes them so. REVIVE_ACTIVE lists the revive units this run installs.
REVIVE_ACTIVE=("${REVIVE_UNITS[@]}")
revive_code_check() {
    local rel bad
    for rel in "" sentinel atlas sentinel/revive.py sentinel/resident-sensor.sh atlas/envfile.py; do
        bad=$(find "$REPO/$rel" -maxdepth 0 \( -type l -o ! -user root -o -perm /022 \) -print 2>/dev/null)
        if [ -n "$bad" ] || [ ! -e "$REPO/$rel" ]; then
            REVIVE_ACTIVE=()
            warn "revive units not installed: the code dir is used in place and ${bad:-$REPO/$rel} is not root-owned, is group/other-writable," \
                 "a symlink or missing; the root revive unit must not run code that account can rewrite. Install with a separate root-owned --code" \
                 "(for example ./install.sh --code /opt/atlas) to get the revive."
            return 0
        fi
    done
}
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
    revive_code_check
else
    say "copying the code to $CODE"
    step code-dir install -d -m 0755 "$CODE"
    # Stage the new tree next to the target (same file system), then swap entry by entry with two
    # renames: the code dir never lacks an entry for longer than a rename, a file removed from the
    # product does not linger, and files in the code dir that are not product entries are left alone.
    NEW_DIR="$CODE/.atlas-install-new"; OLD_DIR="$CODE/.atlas-install-old"
    for d in "$NEW_DIR" "$OLD_DIR"; do   # leftovers of an interrupted run
        if [ -e "$d" ] || [ -L "$d" ]; then step code-cleanup rm -rf "$d"; fi
    done
    step code-dir install -d -m 0755 "$NEW_DIR" "$OLD_DIR"
    warn_uncommitted
    stage_code "$NEW_DIR" || fail code-stage 1 "copying the code failed; $CODE is unchanged"
    # D-AM-9: root-owned, never group/other-writable: the agent account must not rewrite what runs as root
    act code-owner chown -R root:root "$NEW_DIR" || fail code-owner $? "cannot make the new code root-owned; $CODE is unchanged"
    act code-owner chmod -R go-w "$NEW_DIR" || fail code-owner $? "cannot make the new code read-only; $CODE is unchanged"
    for e in "${PRODUCT[@]}"; do
        if [ -e "$CODE/$e" ] || [ -L "$CODE/$e" ]; then
            act code-swap mv "$CODE/$e" "$OLD_DIR/$e" || fail code-swap $? "cannot move $CODE/$e aside"
        fi
        act code-swap mv "$NEW_DIR/$e" "$CODE/$e" || {
            rc=$?
            if [ ! -e "$OLD_DIR/$e" ]; then detail="cannot put the new $e in place"
            elif mv "$OLD_DIR/$e" "$CODE/$e"; then detail="cannot put the new $e in place; the old one was restored"
            else detail="cannot put the new $e in place and the old one could NOT be restored: it is in $OLD_DIR/$e"
            fi
            fail code-swap "$rc" "$detail"; }
    done
    step code-cleanup rm -rf "$NEW_DIR" "$OLD_DIR"
fi

# --- 4. State directory and the one config file --------------------------------------------------
say "state directory $STATE"
step state-dir install -d -m 0750 -o "$AUSER" -g "$AGROUP" "$STATE"
# D-AM-9: the atlas account owns the state dir and can plant a symlink or hand over a directory; as root, install -d
# and the later writes would chown or write through it. A subdir that is a symlink or not owned by it is skipped.
# S-F3: residual race: the atlas account may still swap a subdir for a symlink between this check and the use. That
# is harmless because every mutation below runs AS the atlas user (as_atlas), so a swap can only touch what atlas
# already owns; root never chowns, chmods or writes through anything inside $STATE. Creating $STATE itself stays root
# (install -d -o): its parent is root-owned.
as_atlas() { step "$1" runuser -u "$AUSER" -- "${@:2}"; }   # $1 step name, then the command
SKIPPED=()
safe_subdir() {   # $1 path: true when it is absent or a real directory owned by the atlas user
    if [ -L "$1" ] || { [ -e "$1" ] && [ "$(stat -c %U "$1" 2>/dev/null)" != "$AUSER" ]; }; then
        warn "skipping $1: it is a symlink or not owned by $AUSER; left as it is, nothing is changed through it"
        SKIPPED+=("$1"); return 1
    fi
}
for d in jobs.d bridges.d pauses snapshots runtime; do
    if safe_subdir "$STATE/$d"; then as_atlas state-subdirs install -d -m 0750 "$STATE/$d"; fi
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
    as_atlas state-perms find "$STATE" -xdev \( "${prune[@]}" -false \) -prune -o -type f ! -type l -perm /022 -exec chmod go-w {} +
else
    as_atlas state-perms find "$STATE" -xdev -type f ! -type l -perm /022 -exec chmod go-w {} +
fi
install_if_absent() {   # $1 source (root-owned code dir, world-readable)  $2 destination in $STATE  $3 mode
    # Fix round 2 F1: written AS the atlas user, never by root: a destination symlink swapped in after this check can
    # only make atlas write what atlas may already write (the file ends up owned by it, group = its primary group).
    if [ -L "$2" ]; then
        warn "skipping $2: it is a symlink"
    elif [ -e "$2" ]; then
        say "keeping existing $2"
    else
        as_atlas state-files install -m "$3" "$1" "$2"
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
            # D-AM-25: best effort by design (a file that stays behind keeps the legacy dir, see below)
            act legacy-migrate runuser -u "$AUSER" -- mv "$f" "$STATE/runtime/${f##*/}" || { warn "could not move $f"; migrated=0; }
        fi
    done
    if [ "$migrated" -eq 1 ]; then
        step legacy-migrate rm -rf --one-file-system "$LEGACY"
    else
        warn "legacy state $LEGACY kept: not every file could be moved"
    fi
elif [ -e "$LEGACY" ] || [ -L "$LEGACY" ]; then
    warn "legacy state $LEGACY not migrated (owner $(stat -c %U "$LEGACY" 2>/dev/null || echo '?') or a symlink); remove it by hand"
fi

# --- 5. systemd units ---------------------------------------------------------------------------
say "systemd units -> $SYSTEMD_DIR"
# D-AM-25: all three are rendered and checked before the first is installed, and nothing is enabled before
# every unit is in place and systemd has reloaded: a broken unit is never enabled
for u in "${UNITS[@]}" "${REVIVE_ACTIVE[@]}"; do
    render "sentinel/units/$u" "$TMP/$u" || fail units-render 1 "cannot render the template $CODE/sentinel/units/$u (missing, empty or a placeholder left)"
done
for u in "${UNITS[@]}"; do
    step units install -m 0644 "$TMP/$u" "$SYSTEMD_DIR/$u"
done
for u in "${REVIVE_ACTIVE[@]}"; do
    step revive-units install -m 0644 "$TMP/$u" "$SYSTEMD_DIR/$u"
done
# D-AM-64 (Codex r3 F5): units the code dir may not run are not installed, and stale ones are taken away in the same run
if [ "${#REVIVE_ACTIVE[@]}" -eq 0 ] && { [ -e "$SYSTEMD_DIR/${REVIVE_UNITS[0]}" ] || [ -e "$SYSTEMD_DIR/${REVIVE_UNITS[1]}" ]; }; then
    say "removing the existing revive units: the code dir is not root-owned"
    step revive-remove systemctl disable --now atlas-resident-revive.timer atlas-resident-revive.service
    step revive-remove rm -f "$SYSTEMD_DIR/${REVIVE_UNITS[0]}" "$SYSTEMD_DIR/${REVIVE_UNITS[1]}"
fi
step daemon-reload systemctl daemon-reload
# The escalation timer is enabled in step 9, after the first patrol: before it there is no heartbeat yet and
# escalation would mail "patrol missing" on a perfectly healthy fresh install.
step stream-start systemctl enable --now sentinel-stream.service
# an upgrade replaced the code under a running stream: restart it (a no-op when it is not running)
step stream-start systemctl try-restart sentinel-stream.service

# --- 5b. AI resident (optional): files only, never enabled or started here -----------------------
# D-AM-25 (IN-8): an existing resident.env is never overwritten, so it, not the flags, decides what the summary
# reports. EFF_* = what is (or will be) on disk; a differing explicit flag is listed as ignored.
declare -A RENV=()
RENV_BAD=''
renv_load() {   # parse $ETC_DIR/resident.env into RENV; never executed or sourced (D-AM-25 fix r1, F1)
    # Reference: the env-file parser of examples/resident/start-resident.sh, whose rules are mirrored here: lines are
    # trimmed; blank and whole-line # comments skipped; every other line must be KEY=VALUE (key [A-Z_][A-Z0-9_]*) with a
    # bare word or a "double-quoted string" without $ ` \ or inner quote; the LAST assignment of a key wins. A line the
    # launcher would refuse sets RENV_BAD (the launcher exits on it), an unknown key included. Not mirrored: its
    # ownership/mode check of the file and the ~ expansion of path keys (irrelevant to the keys reported here).
    local line key val n=0
    RENV=() RENV_BAD=''
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        line="${line%"${line##*[![:space:]]}"}"
        line="${line#"${line%%[![:space:]]*}"}"
        case "$line" in '' | '#'*) continue ;; esac
        if [[ ! $line =~ ^([A-Z_][A-Z0-9_]*)=(.*)$ ]]; then RENV_BAD=$n; return 0; fi
        key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]}
        case $key in   # the launcher's list of known keys; any other key refuses the file there
            RESIDENT_DIR | RESIDENT_SESSION | RESIDENT_NAME | RESIDENT_PERMISSION_MODE | RESIDENT_CLAUDE | SENTINEL_ATLAS | ATLAS_CODE | RESIDENT_EXTRA_ARGS | RESIDENT_AUTH_CHECKS | RESIDENT_MODEL | RESIDENT_EFFORT | RESIDENT_NOTES_DIR | RESIDENT_PLUGINS | RESIDENT_MCP_CONFIG) ;;
            *) RENV_BAD=$n; return 0 ;;
        esac
        if [[ $val =~ ^\"([^\"\$\`\\]*)\"$ ]]; then
            val=${BASH_REMATCH[1]}
        elif [[ ! $val =~ ^[^[:space:]\$\`\\\;\|\&\<\>\(\)\"\']*$ ]]; then
            RENV_BAD=$n; return 0
        fi
        RENV[$key]=$val
    done < "$ETC_DIR/resident.env"
}
renv() {   # $1 key: its value after renv_load, printable characters only
    printf '%s' "${RENV[$1]:-}" | tr -cd '[:print:]'
}
ignored_flag() {   # $1 flag  $2 value given  $3 value in the file
    IGNORED+="${IGNORED:+, }$1 $2 (file: $3)"
}
if [ -n "$RUSER" ]; then
    KEPT=0 IGNORED='' EFF_MODE=$PMODE EFF_MODEL=$RMODEL EFF_EFFORT=$REFFORT FROM=''
    if [ -e "$ETC_DIR/resident.env" ]; then
        KEPT=1 FROM=', from the existing resident.env'
        if [ -r "$ETC_DIR/resident.env" ] && renv_load && [ -n "$RENV_BAD" ]; then
            EFF_MODE='invalid (the launcher refuses this file)' EFF_MODEL=$EFF_MODE EFF_EFFORT=$EFF_MODE FILE_NAME=$EFF_MODE
        elif [ -r "$ETC_DIR/resident.env" ]; then
            EFF_MODE=$(renv RESIDENT_PERMISSION_MODE); EFF_MODE=${EFF_MODE:-not set}
            EFF_MODEL=$(renv RESIDENT_MODEL); EFF_EFFORT=$(renv RESIDENT_EFFORT); FILE_NAME=$(renv RESIDENT_NAME)
        else
            EFF_MODE='unknown (not readable)' EFF_MODEL=$EFF_MODE EFF_EFFORT=$EFF_MODE FILE_NAME=$EFF_MODE
        fi
        [ "$PMODE" = "$EFF_MODE" ] || ignored_flag --permission-mode "$PMODE" "$EFF_MODE"
        [ -z "$RMODEL" ] || [ "$RMODEL" = "$EFF_MODEL" ] || ignored_flag --model "$RMODEL" "${EFF_MODEL:-account default}"
        [ -z "$REFFORT" ] || [ "$REFFORT" = "$EFF_EFFORT" ] || ignored_flag --effort "$REFFORT" "${EFF_EFFORT:-account default}"
        [ "$RNAME_SET" -eq 0 ] || [ "$RNAME" = "$FILE_NAME" ] || ignored_flag --resident-name "$RNAME" "$FILE_NAME"
    fi
    say "AI resident for $RUSER (trust level: $EFF_MODE$FROM)"
    for f in examples/resident/resident.env examples/systemd/atlas-resident.service; do
        [ -s "$(rd "$f")" ] || fail resident-render 1 "the template $CODE/$f is missing or empty"
    done
    render "examples/systemd/atlas-resident.service" "$TMP/atlas-resident.service" ||
        fail resident-render 1 "cannot render the template $CODE/examples/systemd/atlas-resident.service"
    [ "$DRY" -eq 0 ] || printf '[dry-run] render %s/examples/resident/resident.env\n' "$CODE"
    sed -e "s|^RESIDENT_NAME=.*|RESIDENT_NAME=\"$RNAME\"|" \
        -e "s|^RESIDENT_PERMISSION_MODE=.*|RESIDENT_PERMISSION_MODE=\"$PMODE\"|" \
        -e "s|^RESIDENT_MODEL=.*|RESIDENT_MODEL=\"$RMODEL\"|" -e "s|^RESIDENT_EFFORT=.*|RESIDENT_EFFORT=\"$REFFORT\"|" \
        -e "s|^RESIDENT_EXTRA_ARGS=.*|RESIDENT_EXTRA_ARGS=\"$RESIDENT_EXTRA\"|" \
        -e "s|^SENTINEL_ATLAS=.*|SENTINEL_ATLAS=\"$STATE\"|" -e "s|^ATLAS_CODE=.*|ATLAS_CODE=\"$CODE\"|" \
        "$(rd examples/resident/resident.env)" > "$TMP/resident.env" ||
        fail resident-render 1 "cannot render the template $CODE/examples/resident/resident.env"
    if [ ! -s "$TMP/resident.env" ] || ! grep -q '^RESIDENT_PERMISSION_MODE=' "$TMP/resident.env"; then
        fail resident-render 1 "the rendered resident.env is empty or has no RESIDENT_PERMISSION_MODE line"
    fi
    if grep -hE '@[A-Z_]+@' "$TMP/atlas-resident.service" "$TMP/resident.env" >/dev/null; then
        fail resident-render 1 "a placeholder was left in the rendered resident files"
    fi
    if [ "$DRY" -eq 1 ]; then
        if [ "$KEPT" -eq 1 ]; then say "rendered resident.env (not installed: the existing file is kept):"
        else say "rendered resident.env:"; fi
        grep -v '^#' "$TMP/resident.env" | grep -v '^$' | sed 's/^/    /'
        say "rendered atlas-resident.service:"; grep -v '^#' "$TMP/atlas-resident.service" | grep -v '^$' | sed 's/^/    /'
    fi
    step resident-env install -d -m 0755 -o root -g root "$ETC_DIR"
    if [ "$KEPT" -eq 1 ]; then
        say "keeping existing $ETC_DIR/resident.env${IGNORED:+; flags ignored (the file decides): $IGNORED} (your choices stay; to change them edit RESIDENT_PERMISSION_MODE, RESIDENT_MODEL, RESIDENT_EFFORT as root, then systemctl restart atlas-resident: that ends the current session)"
        [ -z "$IGNORED" ] || warn "flags not applied: $ETC_DIR/resident.env exists and is kept"
    else
        step resident-env install -m 0644 -o root -g root "$TMP/resident.env" "$ETC_DIR/resident.env"
    fi
    step resident-unit install -m 0644 "$TMP/atlas-resident.service" "$SYSTEMD_DIR/atlas-resident.service"
    step daemon-reload systemctl daemon-reload
    # SENTINEL_RESIDENT_UNIT is NOT set here: the unit is not started yet (the human logs in first), so Atlas would
    # report "resident dead" at once. The final steps print the line to run after `systemctl enable --now`.
    if [ "$EFF_MODE" = bypassPermissions ]; then   # the mode that will run, not the flag
        warn "bypassPermissions: the AI resident will act WITHOUT asking, started at boot, unattended, with every" \
             "right the account $RUSER has. Only you can undo this choice: edit RESIDENT_PERMISSION_MODE."
    fi
fi

# --- 6. Apache snippet (optional) ---------------------------------------------------------------
if [ "$APACHE" -eq 1 ]; then
    say "Apache sensitive-path log snippet"
    step apache-conf install -m 0644 "$CODE/sentinel/apache/sentinel-sensitive.conf" "$APACHE_CONF_DIR/sentinel-sensitive.conf"
    step apache-enable a2enconf -q sentinel-sensitive
    # D-AM-25: a broken config that stays enabled takes the web server down at its next start (a reboot): when the
    # test fails, the snippet is disabled again (the only compensating action) and Apache is never reloaded
    check apache2ctl configtest || {
        rc=$?
        if act apache-enable a2disconf -q sentinel-sensitive; then
            detail="apache2ctl configtest failed with the Atlas snippet enabled; the snippet was disabled again (a2disconf); Apache was not reloaded"
        else
            detail="apache2ctl configtest failed with the Atlas snippet enabled and it could NOT be disabled: run a2disconf -q sentinel-sensitive before Apache restarts"
        fi
        fail apache-configtest "$rc" "$detail"; }
    step apache-reload systemctl reload apache2
else
    say "skipping the Apache snippet (use --with-apache)"
fi

# --- 7. sudoers drop-in: exactly the read-only commands Atlas runs -------------------------------
if [ "$AUSER" = root ]; then
    say "user is root: no sudoers drop-in needed"
else
    render "examples/sudoers.d/atlas" "$TMP/sudoers-atlas" ||
        fail sudoers-render 1 "cannot render the template $CODE/examples/sudoers.d/atlas"
    if command -v visudo >/dev/null 2>&1; then
        # a check of a temp file, harmless, so it runs in a dry run too
        visudo -cf "$TMP/sudoers-atlas" >/dev/null ||
            fail sudoers-validate $? "the rendered sudoers file does not parse (sudo >= 1.9.10 needed); nothing installed"
        say "sudoers drop-in parses (visudo -cf)"
    fi
    # D-AM-25: sudo parses every file in the directory at once and a parse error disables sudo for everyone, so
    # the target never holds unvalidated bytes: stage as .atlas.new (sudo skips names with a dot), validate that
    # copy (catches a partial write), then rename (atomic, same directory). A failure removes our staged file.
    STAGED="$SUDOERS_DIR/.atlas.new"
    [ "$DRY" -eq 1 ] || STAGED_OWN=1
    act sudoers install -m 0440 -o root -g root "$TMP/sudoers-atlas" "$STAGED" || {
        rc=$?; rm -f "$STAGED"; fail sudoers "$rc" "cannot stage the sudoers drop-in; $SUDOERS_DIR/atlas is unchanged"; }
    check visudo -cf "$STAGED" || {
        rc=$?; rm -f "$STAGED"
        fail sudoers-validate "$rc" "the staged sudoers drop-in does not parse; it was removed and $SUDOERS_DIR/atlas is unchanged"; }
    act sudoers mv -f "$STAGED" "$SUDOERS_DIR/atlas" || {
        rc=$?; rm -f "$STAGED"; fail sudoers "$rc" "cannot move the validated drop-in into place; $SUDOERS_DIR/atlas is unchanged"; }
    STAGED_OWN=0   # renamed: the staged name no longer exists
fi

crontab_read() {   # D-AM-25: $TMP/crontab.old = the current crontab; 0 also when there is none yet, else the failing rc
    local rc
    LC_ALL=C crontab -u "$AUSER" -l > "$TMP/crontab.old" 2> "$TMP/crontab.err"
    rc=$?
    [ "$rc" -ne 0 ] || return 0
    if [ "$rc" -eq 1 ] && grep -q '^no crontab for ' "$TMP/crontab.err"; then
        : > "$TMP/crontab.old"; return 0   # the one message that means "empty"; any other text fails closed
    fi
    return "$rc"
}

# --- 8. crontab ---------------------------------------------------------------------------------
render "sentinel/units/crontab.example" "$TMP/crontab" || fail crontab 1 "cannot render the template $CODE/sentinel/units/crontab.example"
say "crontab lines for user $AUSER:"
grep -v '^#' "$TMP/crontab" | sed 's/^/    /'
if [ "$CRON" -eq 1 ]; then
    if [ "$DRY" -eq 1 ]; then
        printf '[dry-run] crontab -u %q -  (existing atlas-managed lines replaced by the lines above)\n' "$AUSER"
    else
        # D-AM-25: the account's crontab is replaced only from a read that SUCCEEDED (a failed read used to look like
        # an empty crontab and wiped the user's lines). The new crontab is built in a file, written from that file.
        crontab_read || {
            rc=$?
            fail crontab-read "$rc" "cannot read the crontab of $AUSER, so it was not touched ($(head -c 200 "$TMP/crontab.err" | tr -cd '[:print:]')); if the account has no crontab yet and this cron prints another text for that, create an empty one (printf '' | crontab -u $AUSER -) and run install.sh again, or run it without --install-cron"; }
        grep -v 'atlas-managed' "$TMP/crontab.old" > "$TMP/crontab.new"   # rc 1 = no line left, fine; rc >= 2 is an error
        rc=$?
        [ "$rc" -le 1 ] || fail crontab-read "$rc" "cannot filter the current crontab of $AUSER; it was not touched"
        grep -v '^#' "$TMP/crontab" > "$TMP/crontab.lines"
        grep -q 'atlas-managed' "$TMP/crontab.lines" || fail crontab 1 "the rendered crontab has no atlas-managed line; the crontab of $AUSER was not touched"
        cat "$TMP/crontab.lines" >> "$TMP/crontab.new" || fail crontab $? "cannot assemble the new crontab; the crontab of $AUSER was not touched"
        step crontab crontab -u "$AUSER" "$TMP/crontab.new"
        say "crontab installed"
    fi
else
    say "not installed: add them with 'crontab -u $AUSER -e', or rerun with --install-cron"
fi

# --- 9. First snapshot and baseline -------------------------------------------------------------
if [ "$AUSER" = "$(id -un)" ]; then   # the command prefix that runs a step as the Atlas user
    USER_PFX=(env SENTINEL_ATLAS="$STATE")
else
    USER_PFX=(sudo -u "$AUSER" env SENTINEL_ATLAS="$STATE")
fi
say "first snapshot"
step snapshot "${USER_PFX[@]}" python3 "$CODE/atlas/atlas.py" snap
if [ -e "$STATE/baseline.json" ]; then
    # A reinstall or an update never accepts the current state on its own (not even with --yes):
    # drift since the last bless, an intruder's account included, would silently become the baseline.
    say "keeping the existing baseline; review the drift first:"
    say "    sudo -u $AUSER env SENTINEL_ATLAS=$STATE python3 $CODE/atlas/atlas.py check   (then bless if it is yours)"
elif [ "$YES" -eq 1 ]; then
    step baseline "${USER_PFX[@]}" python3 "$CODE/atlas/atlas.py" bless
elif [ "$DRY" -eq 1 ]; then
    say "would ask before accepting the snapshot as the baseline (bless); --yes skips the question"
    step baseline "${USER_PFX[@]}" python3 "$CODE/atlas/atlas.py" bless
else
    read -r -p "Accept this snapshot as the baseline now (atlas.py bless)? [y/N] " answer
    case $answer in
        [yY]*) step baseline "${USER_PFX[@]}" python3 "$CODE/atlas/atlas.py" bless ;;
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
            step known-ips "${USER_PFX[@]}" sh -c 'printf "# %s\n%s\n" "$1" "$2" >> "$3"' sh \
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
    act http-expected "${USER_PFX[@]}" "HTTP_SITES_DIR=$SITES_DIR" python3 -I -c "$LEARN_PY" "$CODE" "$STATE/http-expected.json" || \
        warn "could not record the vhost answers; the example http-expected.json stays"
    say "REVIEW $STATE/http-expected.json: these are today's answers, not necessarily the right ones"
fi

say "first patrol (so the heartbeat exists before the escalation timer starts)"
act patrol "${USER_PFX[@]}" "$CODE/atlas/patrol.sh" || warn "the first patrol reported a problem; read $STATE/ALERT"
step escalation-timer systemctl enable --now sentinel-escalation.timer

# D-AM-64: the revive timer is enabled only when sentinel.env already names the unit its unit file fixes. sentinel.env is
# read as text (a regular file, not a symlink, the last matching line, one pair of quotes stripped), never sourced. A first
# install never has the key (the human sets it after logging the resident in), so it says how; the installer never
# disables the timer.
revive_key=''
if [ -f "$STATE/sentinel.env" ] && [ ! -L "$STATE/sentinel.env" ]; then
    revive_key=$(grep -E '^SENTINEL_RESIDENT_UNIT=' "$STATE/sentinel.env" 2>/dev/null | tail -n 1)
    revive_key=${revive_key#SENTINEL_RESIDENT_UNIT=}
    revive_key=${revive_key%$'\r'}
    if [[ "$revive_key" =~ ^\"(.*)\"$ ]] || [[ "$revive_key" =~ ^\'(.*)\'$ ]]; then revive_key=${BASH_REMATCH[1]}; fi
fi
if [ "${#REVIVE_ACTIVE[@]}" -eq 0 ]; then
    :   # not installed (see the warning in step 3)
elif [ "$revive_key" = atlas-resident.service ]; then
    step revive-timer systemctl enable --now atlas-resident-revive.timer
else
    say "resident revive timer not enabled: SENTINEL_RESIDENT_UNIT in $STATE/sentinel.env is not atlas-resident.service; after setting it: sudo systemctl enable --now atlas-resident-revive.timer (and SENTINEL_RESIDENT_REVIVE_AFTER, docs/resident.md)"
fi

if [ ! -e "$STATE/sentinel.env" ] || ! grep -qE '^SENTINEL_EMAIL=.+' "$STATE/sentinel.env" 2>/dev/null; then
    say "NEXT: set SENTINEL_EMAIL in $STATE/sentinel.env - until then escalation reports UNKNOWN (no recipient)"
fi
if [ -n "$RUSER" ]; then
    say "AI resident: trust level $EFF_MODE, model ${EFF_MODEL:-account default}, effort ${EFF_EFFORT:-account default}"
    say "AI resident: NOT started. Remaining steps, as $RUSER over SSH:"
    say "    1. claude auth login          (open the URL on your own computer, paste the code back)"
    say "    2. cd to RESIDENT_DIR in $ETC_DIR/resident.env, run claude once, answer the trust and Remote Control prompts"
    say "    3. sudo systemctl enable --now atlas-resident"
    say "    4. then tell Atlas the unit exists (otherwise it never reports the resident dead):"
    say "       sudo sed -i 's|^SENTINEL_RESIDENT_UNIT=.*|SENTINEL_RESIDENT_UNIT=atlas-resident.service|' $STATE/sentinel.env"
    say "    5. optional, revive: to restart the resident when its session sensor stays absent, set SENTINEL_RESIDENT_REVIVE_AFTER=120 in $STATE/sentinel.env"
    say "       and enable the timer: sudo systemctl enable --now atlas-resident-revive.timer (docs/resident.md)"
    say "    (screen must be installed: sudo apt-get install -y screen; details in docs/quickstart.md step 9)"
elif [ -r "$ETC_DIR/resident.env" ]; then
    # An upgrade run without --resident-user: report what is configured, never touch the file.
    renv_load
    if [ -n "$RENV_BAD" ]; then RENV=([RESIDENT_PERMISSION_MODE]='invalid (the launcher refuses this file)'); fi
    cm=$(renv RESIDENT_PERMISSION_MODE); cmodel=$(renv RESIDENT_MODEL); ceffort=$(renv RESIDENT_EFFORT)
    say "AI resident: configured (trust level ${cm:-not set}, model ${cmodel:-account default}, effort ${ceffort:-account default}); edit $ETC_DIR/resident.env to change"
else
    say "AI resident (optional): not set up. To start an AI session at boot you must choose its trust level:"
    say "    ./install.sh --resident-user NAME --permission-mode default|acceptEdits|plan|bypassPermissions"
    say "    (see docs/quickstart.md step 9)"
fi
say "done$([ "$DRY" -eq 1 ] && echo ' (dry run: nothing was changed)')"
