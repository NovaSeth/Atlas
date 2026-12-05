# shellcheck shell=bash
# Shared bash helpers for every Atlas/Sentinel entrypoint. Source it; it defines functions only.
#
#   atlas_load_env <state dir>   read <state dir>/sentinel.env (KEY=VALUE lines, no shell code);
#                                a variable already set in the environment wins (so cron needs only
#                                SENTINEL_ATLAS, and systemd's EnvironmentFile= gives the same result)
#   atlas_load_env_restricted <state dir>
#                                the same for a process that runs as another user than the file's owner (the session
#                                sensor, D-AM-8): an explicit allowlist of value-only settings (SENTINEL_LANG,
#                                _WAKE_MAX_PER_HOUR, _INTERVAL, _ONCE_SETTLE, _FOLLOW_RETRY); no path, command or file
#                                variable, so the file cannot name a program, a state directory or a file to write
#   i18n_load                    load the message catalog for SENTINEL_LANG (en default) into I18N
#   t <key> [name=value ...]     print the message <key> with {name} placeholders filled in
ATLAS_LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

atlas_load_env() { _atlas_read_env "${1:-.}" 0; }

atlas_load_env_restricted() { _atlas_read_env "${1:-.}" 1; }

# _atlas_read_env <state dir> <restricted 0|1>
_atlas_read_env() {
    local f="$1/sentinel.env" line k v
    [ -r "$f" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%$'\r'}
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        [[ $line =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || continue
        k=${BASH_REMATCH[2]}
        v=${BASH_REMATCH[3]}
        # D-AM-8: operator-side readers take an allowlist of value settings, never paths, commands or loader variables
        if [ "$2" = 1 ]; then [[ $k =~ ^SENTINEL_(LANG|WAKE_MAX_PER_HOUR|INTERVAL|ONCE_SETTLE|FOLLOW_RETRY)$ ]] || continue; fi
        if [[ $v =~ ^\"(.*)\"$ ]] || [[ $v =~ ^\'(.*)\'$ ]]; then v=${BASH_REMATCH[1]}; fi
        [ -n "${!k+x}" ] && continue      # the environment wins
        export "$k=$v"
    done < "$f"
}

declare -gA I18N=()
i18n_load() {
    local k v
    I18N=()
    while IFS= read -r -d '' k && IFS= read -r -d '' v; do
        I18N[$k]=$v
    done < <(python3 "$ATLAS_LIB_DIR/i18n.py" --dump 2>/dev/null)
}

t() {
    local key=$1 tmpl a name
    shift
    [ "${#I18N[@]}" -gt 0 ] || i18n_load
    tmpl=${I18N[$key]:-$key}
    # bash 5.2 treats & in a substitution replacement as the match; values must stay literal
    shopt -u patsub_replacement 2>/dev/null || true
    for a in "$@"; do
        name=${a%%=*}
        tmpl=${tmpl//"{$name}"/"${a#*=}"}
    done
    printf '%s' "$tmpl"
}
