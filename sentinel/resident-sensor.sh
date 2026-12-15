#!/usr/bin/env bash
# The session-sensor measurement shared by sentinel/escalation.sh (atlas user) and sentinel/revive.py (root):
# one rule, one implementation (D-AM-57). Read-only: it lists the processes of a unit's cgroup and reads their
# command lines and start times; it writes nothing.
#
# Sourced: defines proc_start_epoch and resident_sensor_state. Run directly (`bash resident-sensor.sh <unit>`) it
# prints the state line and exits 0: `found <epoch>` | `found` | `absent` | `unmeasurable:<reason>`; a missing or
# invalid unit argument prints `unmeasurable:no unit`.
# Seams (tests, non-default mounts): SENTINEL_CGROUP_ROOT, SENTINEL_PROC_ROOT; PROBE_TIMEOUT caps each external call.
CGROOT=${CGROOT:-${SENTINEL_CGROUP_ROOT:-/sys/fs/cgroup}}
PROCROOT=${PROCROOT:-${SENTINEL_PROC_ROOT:-/proc}}
PROBE_TIMEOUT=${PROBE_TIMEOUT:-10}

# Prints the start time (epoch seconds) of process $1, or nothing when it cannot be measured (hidepid, a process
# that is gone, no btime): /proc/<pid>/stat field 22 (token 20 after the last ") ", the command name may hold one),
# /proc/stat btime and CLK_TCK. D-AM-20: "handled" = the sensor started after the event.
proc_start_epoch() {
    local st rest btime clk
    local -a f
    st=$(cat "$PROCROOT/$1/stat" 2>/dev/null) || return 0
    rest=${st##*) }
    [ "$rest" != "$st" ] || return 0
    read -r -a f <<< "$rest"
    [[ "${f[19]:-}" =~ ^[0-9]{1,15}$ ]] || return 0
    btime=$(awk '$1 == "btime" {print $2; exit}' "$PROCROOT/stat" 2>/dev/null)
    [[ "$btime" =~ ^[0-9]{1,12}$ ]] || return 0
    clk=$(timeout "$PROBE_TIMEOUT" getconf CLK_TCK 2>/dev/null)
    [[ "$clk" =~ ^[1-9][0-9]{0,5}$ ]] || return 0
    echo $(( 10#$btime + 10#${f[19]} / clk ))
}

# Prints `found <epoch>` (the newest session sensor started then), `found` (a sensor runs, its start time is not
# readable), absent or unmeasurable:<reason>.
resident_sensor_state() {
    local unit=${1:-${RES_UNIT:-}}
    local cg procs pids pid w base readable=0 i start newest=0 matched=no is_sensor
    local -a argv
    cg=$(timeout "$PROBE_TIMEOUT" systemctl show -p ControlGroup --value "$unit" 2>/dev/null | head -n 1)
    [ -n "$cg" ] || { echo "unmeasurable:no control group for the unit"; return 0; }
    case "$cg" in /*) ;; *) echo "unmeasurable:unexpected control group path"; return 0 ;; esac
    case "$cg/" in */../* | */./*) echo "unmeasurable:unexpected control group path"; return 0 ;; esac
    procs="$CGROOT$cg/cgroup.procs"
    pids=$(cat "$procs" 2>/dev/null) || { echo "unmeasurable:cgroup.procs unreadable"; return 0; }
    for pid in $pids; do
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        # A process may exit between the listing and the read: that one is skipped, not an error.
        mapfile -d '' -t argv < "$PROCROOT/$pid/cmdline" 2>/dev/null || continue
        [ "${#argv[@]}" -gt 0 ] || continue
        readable=$((readable + 1))
        base=${argv[0]##*/}
        is_sensor=no
        if [ "$base" = session-sensor.sh ]; then is_sensor=yes; fi
        case "$base" in
            sh | bash | dash | ash | ksh | zsh)
                for ((i = 1; i < ${#argv[@]}; i++)); do
                    w=${argv[i]}
                    [[ "$w" == -* ]] && continue
                    # the first word that is not an option is the script the shell runs
                    [ "${w##*/}" = session-sensor.sh ] && is_sensor=yes
                    break
                done
                ;;
        esac
        if [ "$is_sensor" = yes ]; then
            matched=yes
            start=$(proc_start_epoch "$pid")
            [ -z "$start" ] || [ "$start" -le "$newest" ] || newest=$start
        fi
    done
    if [ "$matched" = yes ]; then
        if [ "$newest" -gt 0 ]; then echo "found $newest"; else echo found; fi
        return 0
    fi
    [ "$readable" -gt 0 ] || { echo "unmeasurable:no process command line readable"; return 0; }
    echo absent
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    if [[ "${1:-}" =~ ^[A-Za-z0-9@._:-]{1,120}[.]service$ ]] && [[ "$1" != -* ]]; then
        resident_sensor_state "$1"
    else
        echo "unmeasurable:no unit"
    fi
fi
