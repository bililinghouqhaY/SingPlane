#!/bin/sh
# After verifying the alternate egress, run as root on the target node:
#   TIMEOUT=90 sh safe-switch-watchdog.sh NEW_BINARY NEW_CONFIG tcp:8443 udp:8444
# After testing connectivity externally, run: sh safe-switch-watchdog.sh confirm SWITCH_ID
# All ports are LOCAL listen ports. The switch ID and log path are printed at launch.
# SINGBOX_BIN and SINGBOX_WORKDIR can match nondefault service launch settings.
set -eu
umask 077
lock=/run/singplane-singbox-switch
die() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "Run as root"

clock_seconds() { cut -d. -f1 /proc/uptime; }
service_action() {
    seconds=$1 service_name=$2 action=$3
    if [ -d /run/systemd/system ]; then
        if [ "$action" = status ]; then
            timeout -k 2 "$seconds" systemctl is-active --quiet "$service_name"
        else
            timeout -k 2 "$seconds" systemctl "$action" "$service_name"
        fi
    else
        timeout -k 2 "$seconds" rc-service "$service_name" "$action"
    fi
}
listening() {
    proto=${1%:*}
    number=${1#*:}
    hex=$(printf '%04X' "$number")
    case "$proto" in tcp) state=0A ;; udp) state=07 ;; esac
    set -- "/proc/net/$proto"
    if [ -r "/proc/net/${proto}6" ]; then set -- "$@" "/proc/net/${proto}6"; fi
    awk -v port="$hex" -v state="$state" '
        $4 == state { split($2, addr, ":"); if (addr[2] == port) found=1 }
        END { exit !found }
    ' "$@"
}
healthy() {
    [ -f "$operation/confirmed" ] || return 1
    service_action 3 sing-box status >/dev/null 2>&1 || return 1
    for port in "$@"; do listening "$port" || return 1; done
}

# Save metadata separately so even backups of executable or public files are private.
backup_file() {
    stat -c '%u:%g %a' "$1" > "$2.attrs"
    cat "$1" > "$2"
    chmod 0600 "$2"
}

replace_file() (
    set -e
    src=$1 dest=$2 attrs=$3
    staging=$(mktemp "${dest%/*}/.singplane-switch.XXXXXXXX") || exit 1
    trap 'rm -f "$staging"' EXIT
    read -r owner mode < "$attrs.attrs" &&
        cat "$src" > "$staging" && chown "$owner" "$staging" &&
        chmod "$mode" "$staging" && mv -f "$staging" "$dest"
)

rollback() {
    echo "Rolling back sing-box from $work"
    success=0
    replace_file "$work/old-bin" "$core" "$work/old-bin" || success=1
    replace_file "$work/old-config" "$config" "$work/old-config" || success=1
    if [ -f "$work/old-realm" ] && ! cmp -s "$work/old-realm" "$realm"; then
        replace_file "$work/old-realm" "$realm" "$work/old-realm" || success=1
        if [ -f "$work/realm-active" ]; then service_action 45 realm restart || success=1; fi
    fi
    service_action 45 sing-box restart || success=1
    service_action 5 sing-box status || success=1
    return "$success"
}

if [ "${1:-}" = confirm ]; then
    [ "$#" = 2 ] || die "Usage: $0 confirm SWITCH_ID"
    case "$2" in ''|*[!0-9a-f-]*) die "Invalid switch ID" ;; esac
    # Pin the operation directory even if the lock is released and reused.
    cd "$lock/$2" 2>/dev/null || die "Switch ID is stale"
    [ -f ready ] || die "Switch is not ready"
    # The ready file and confirmation marker must belong to the same switch.
    ln -f ready confirmed || die "Switch has already settled"
    echo "Confirmation submitted"
    exit
fi
if [ -n "${SINGBOX_BIN:-}" ]; then
    core=$(readlink -f "$SINGBOX_BIN")
elif [ -f /usr/local/bin/sing-box ]; then
    core=$(readlink -f /usr/local/bin/sing-box)
else
    core=$(readlink -f /usr/bin/sing-box)
fi
config=$(readlink -f /etc/sing-box/config.json)
realm=/etc/realm/config.toml
if [ -f "$realm" ]; then realm=$(readlink -f "$realm"); fi

if [ "${1:-}" = --watch ]; then
    work=$2
    operation=$lock/$3
    shift 3
    [ "$(cat "$lock/backup")" = "$work" ] || die "Invalid switch lock"
    [ -d "$operation" ] || die "Invalid switch ID"
    switched=false
    # Invoked by the detached watcher's EXIT trap.
    # shellcheck disable=SC2317
    finish() {
        code=$?
        trap - EXIT
        trap '' INT TERM
        rm -f "$operation/ready"
        if [ "$code" -ne 0 ] && [ "$switched" = true ]; then
            if ! rollback; then
                echo "ROLLBACK FAILED. Inspect $work and $lock." >&2
                exit 1
            fi
            echo 'Previous service restored'
        fi
        # The old files and the staged candidate are needed only until settlement.
        rm -f "$work"/old-* "$work"/new-* "$work/realm-active"
        rm -f "$operation/confirmed" "$lock/backup"
        rmdir "$operation"
        rmdir "$lock"
        exit "$code"
    }
    trap finish EXIT
    trap 'exit 1' INT TERM
    deadline=$(( $(clock_seconds) + TIMEOUT ))
    touch "$work/running"
    check_dir=/
    [ ! -d /var/lib/sing-box ] || check_dir=/var/lib/sing-box
    remaining=$(( deadline - $(clock_seconds) ))
    [ "$remaining" -gt 0 ] || die "Preflight exceeded switch deadline"
    (cd "${SINGBOX_WORKDIR:-$check_dir}" &&
     timeout -k 1 "$remaining" "$work/new-bin" check -c "$work/new-config") ||
        die "Candidate preflight failed or timed out"
    [ "$(clock_seconds)" -lt "$deadline" ] || die "Preflight exceeded switch deadline"
    switched=true
    replace_file "$work/new-bin" "$core" "$work/old-bin"
    replace_file "$work/new-config" "$config" "$work/old-config"
    remaining=$(( deadline - $(clock_seconds) ))
    [ "$remaining" -gt 0 ] && service_action "$remaining" sing-box restart || exit 1
    touch "$operation/ready"
    echo 'Service restarted. Awaiting confirmation and all requested listeners.'
    while [ "$(clock_seconds)" -lt "$deadline" ]; do
        if healthy "$@" && [ "$(clock_seconds)" -lt "$deadline" ]; then
            echo 'Switch confirmed'
            exit 0
        fi
        sleep 1
    done
    echo 'Confirmation deadline expired'
    exit 1
fi

[ "$#" -ge 3 ] || die "Usage: $0 NEW_BINARY NEW_CONFIG tcp:PORT|udp:PORT [...]"
new_bin=$1 new_config=$2
shift 2
TIMEOUT=${TIMEOUT:-90}
case "$TIMEOUT" in ''|0*|*[!0-9]*) die "TIMEOUT must be a positive integer in seconds" ;; esac
export TIMEOUT
for port in "$@"; do
    case "$port" in tcp:*|udp:*) ;; *) die "Expected tcp:PORT or udp:PORT" ;; esac
    number=${port#*:}
    case "$number" in ''|0*|*[!0-9]*) die "Invalid port" ;; esac
    [ "$number" -le 65535 ] || die "Invalid port"
done
for file in "$new_bin" "$new_config" "$core" "$config"; do
    [ -f "$file" ] || die "Missing candidate or installed file: $file"
done
for cmd in timeout setsid nohup; do command -v "$cmd" >/dev/null || die "Missing $cmd"; done
service_action 5 sing-box status >/dev/null || die "Expected the existing sing-box service to be running"
mkdir "$lock" || die "Switch already active. Inspect $lock before retrying."
work=
operation=
cleanup_setup() {
    if [ -n "$work" ]; then rm -rf "$work"; fi
    if [ -n "$operation" ]; then rmdir "$operation"; fi
    rm -f "$lock/backup"
    rmdir "$lock"
}
trap cleanup_setup EXIT
nonce=$(cat /proc/sys/kernel/random/uuid)
operation=$lock/$nonce
mkdir "$operation"
mkdir -p /var/lib/singplane-switch
work=$(mktemp -d /var/lib/singplane-switch/backup.XXXXXXXX)
printf '%s\n' "$work" > "$lock/backup"
backup_file "$core" "$work/old-bin"
backup_file "$config" "$work/old-config"
if [ -f "$realm" ]; then
    backup_file "$realm" "$work/old-realm"
    if service_action 5 realm status >/dev/null 2>&1; then touch "$work/realm-active"; fi
fi
cp "$new_bin" "$work/new-bin"
chmod 700 "$work/new-bin"
cat "$new_config" > "$work/new-config"
chmod 0600 "$work/new-config"
self=$(readlink -f "$0")
cp "$self" "$work/watchdog.sh"
nohup setsid sh "$work/watchdog.sh" --watch "$work" "$nonce" "$@" </dev/null > "$work/watchdog.log" 2>&1 &
# The detached shell now owns the lock and the complete rollback transaction.
trap - EXIT
tries=0
while [ ! -f "$work/running" ]; do
    tries=$((tries+1))
    [ "$tries" -le 5 ] || die "Watchdog failed to arm. Inspect $work/watchdog.log"
    sleep 1
done
# An operator following the printed command must test the candidate service.
launch_deadline=$(( $(clock_seconds) + TIMEOUT ))
while [ ! -f "$operation/ready" ]; do
    if [ ! -d "$operation" ] || [ "$(clock_seconds)" -ge "$launch_deadline" ]; then
        die "Switch did not become ready. Inspect $work/watchdog.log"
    fi
    sleep 1
done
echo "Candidate service restarted. Log: $work/watchdog.log"
echo "After testing connectivity, confirm with: sh $0 confirm $nonce"
