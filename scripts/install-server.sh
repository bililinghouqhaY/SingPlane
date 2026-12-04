#!/bin/sh
set -eu
umask 077

die() { printf '%s\n' "$*" >&2; exit 1; }
release_base_default=''
usage() {
    cat <<'HELP'
Usage: sh install-server.sh [--upgrade] [--release-base URL | --binary PATH] [options]
       sh install-server.sh --uninstall [--purge] [--dry-run]

  --release-base URL     Directory containing release assets and SHA256SUMS.
                         Defaults to SINGPLANE_RELEASE_BASE or the packaged URL.
                         HTTPS is required except for literal loopback test URLs.
  --binary PATH          Local binary with an adjacent release SHA256SUMS.
                         Offline installs need curl for the local health check.
  --skip-checksum        Trust a local --binary explicitly (development builds).
  --rp-id HOST           Private panel hostname for passkeys (default localhost).
  --rp-origins CSV       Browser origins (default https://HOST or http://localhost:3002).
  --rp-name NAME         Passkey display name (default SingPlane).
  --listen ADDR          Host:port or [IPv6]:port (default 127.0.0.1:3002).
  --data-dir DIR         Dedicated absolute directory (default /var/lib/singplane).
  --install-script-url URL  HTTPS node installer on the configured subscription origin.
  --upgrade              Keep configuration and data. Back up and replace the binary,
                         restart, and restore the old binary on activation failure.
  --uninstall            Stop and disable the service, remove its definition and binaries.
  --purge                Also delete /etc/singplane and /var/lib/singplane.
                         Custom data directories and the service account are retained.
  --dry-run              Validate and preview without writes or downloads.
  -h, --help             Show this help.

Examples (run as root, except for --dry-run):
  sh install-server.sh --release-base https://sub.example.com/downloads --rp-id dash.example.com
  sh install-server.sh --upgrade --binary ./singplane-server-linux-amd64
  sh install-server.sh --dry-run --uninstall
HELP
}

base=${SINGPLANE_RELEASE_BASE:-$release_base_default}
binary= rp_id=localhost origins= rp_name=SingPlane listen=127.0.0.1:3002
data=/var/lib/singplane script_url=
mode=install dry=false purge=false skip=false explicit_base=false configure=false
while [ "$#" -gt 0 ]; do
    option=$1
    shift
    case "$option" in
        -h|--help) usage; exit 0 ;;
        --upgrade|--uninstall)
            [ "$mode" = install ] || die "Select one installer mode"
            mode=${option#--}; continue ;;
        --dry-run) dry=true; continue ;;
        --skip-checksum) skip=true; continue ;;
        --purge) purge=true; continue ;;
        --release-base|--binary|--rp-id|--rp-origins|--rp-name|--listen|--data-dir|--install-script-url)
            case "${1:-}" in ''|--*) die "Expected a value for $option" ;; esac ;;
        *) die "Unknown installer option: $option (see --help)" ;;
    esac
    case "$1" in *[[:cntrl:]]*) die "Control character in $option" ;; esac
    case "$option" in
        --binary) binary=$1 ;;
        --release-base) base=$1; explicit_base=true ;;
        --rp-id) rp_id=$1; configure=true ;;
        --rp-origins) origins=$1; configure=true ;;
        --rp-name) rp_name=$1; configure=true ;;
        --listen) listen=$1; configure=true ;;
        --data-dir) data=$1; configure=true ;;
        --install-script-url) script_url=$1; configure=true ;;
    esac
    shift
done
[ "$purge" = false ] || [ "$mode" = uninstall ] || die "--purge requires --uninstall"
[ "$skip" = false ] || [ -n "$binary" ] || die "--skip-checksum requires --binary"
[ "$explicit_base" = false ] || [ -z "$binary" ] || die "Select one binary source"
[ "$configure" = false ] || [ "$mode" = install ] || die "Configuration flags apply to fresh installations"
if [ "$mode" = uninstall ]; then
    [ "$explicit_base" = false ] && [ -z "$binary" ] || die "Uninstall takes no binary source"
fi

# Validate a DNS name, IPv4 address, or bracketed IPv6 literal and optional TCP port.
authority_ok() {
    printf '%s\n' "$1" | LC_ALL=C awk '
    function ipv4(s,    a,n,i) {
        n=split(s,a,"."); if (n!=4) return 0
        for (i=1;i<=n;i++) if (a[i]!~/^(0|[1-9][0-9]*)$/ || a[i]+0>255) return 0
        return 1
    }
    function groups(s,    a,n,i) {
        if (s=="") return 0
        n=split(s,a,":")
        for (i=1;i<=n;i++) if (a[i]!~/^[[:xdigit:]]+$/ || length(a[i])>4) return 99
        return n
    }
    function ipv6(s,    k,l,r) {
        if (s~/\./) {
            k=s; sub(/^.*:/,"",k); if (!ipv4(k)) return 0
            s=substr(s,1,length(s)-length(k)) "0:0"
        }
        k=index(s,"::"); if (!k) return groups(s)==8
        l=substr(s,1,k-1); r=substr(s,k+2)
        return groups(l)+groups(r)<8
    }
    {
        if (substr($0,1,1)=="[") {
            end=index($0,"]"); if (!end || !ipv6(substr($0,2,end-2))) exit 1
            port=substr($0,end+1)
        } else {
            host=$0; sub(/:.*/,"",host); port=substr($0,length(host)+1)
            if (!length(host) || length(host)>253) exit 1
            if (host~/^[0-9.]+$/) { if (!ipv4(host)) exit 1 }
            else {
                n=split(host,a,".")
                for (i=1;i<=n;i++) if (length(a[i])>63 || a[i]!~/^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/) exit 1
            }
        }
        if (port!="" && (port!~/^:[0-9]+$/ || substr(port,2)+0<1 || substr(port,2)+0>65535)) exit 1
    }'
}
# Only HTTPS redirects are allowed, even when fetching from a local HTTP origin.
url_ok() {
    case "$1" in *[[:space:]]*|*[[:cntrl:]]*|*\\*|*'#'*) return 1 ;; esac
    url_tail=${1#*://}; url_host=${url_tail%%[/?]*}
    authority_ok "$url_host" || return 1
    case "$1" in
        https://*) return 0 ;;
        http://*) case "$url_host" in localhost|localhost:*|127.0.0.1|127.0.0.1:*|'[::1]'|'[::1]:'*) return 0 ;; esac ;;
    esac
    return 1
}
validate_listen() {
    case "$listen" in *[[:cntrl:]]*|*[[:space:]]*|*:) die "Invalid listen address" ;; *:*) ;; *) die "Expected host:port for --listen" ;; esac
    endpoint=$listen
    case "$listen" in :*) endpoint=0.0.0.0$listen ;; esac
    authority_ok "$endpoint" || die "Invalid listen address"
    port=${endpoint##*:}
    case "$port" in ''|*[!0-9]*) die "Invalid listen port" ;; esac
    case "${endpoint%:*}" in
        0.0.0.0) endpoint=127.0.0.1:$port ;;
        '[::]') endpoint=[::1]:$port ;;
    esac
}
validate_data() {
    case "$data/" in *[!A-Za-z0-9_./-]*|*//*|*/../*|*/./*) die "Use a dedicated absolute --data-dir without spaces or traversal" ;; esac
    top=${data#/}; top=${top%%/*}
    case "$top" in home|root|tmp) die "Data directory conflicts with service isolation" ;; esac
    case "$data" in /run/user|/run/user/*|/var/tmp|/var/tmp/*|/etc/singplane|/etc/singplane/*)
        die "Data directory conflicts with service isolation or configuration" ;; /*) ;; *) die "Expected an absolute --data-dir" ;; esac
}
if [ "$mode" != uninstall ]; then
    if [ -n "$binary" ]; then
        case "$binary" in /*) ;; *) binary=$(pwd -P)/$binary ;; esac
        [ -f "$binary" ] && [ -r "$binary" ] || die "Cannot read --binary"
    elif [ -n "$base" ]; then
        base=${base%/}
        case "$base" in *'?'*) die "--release-base must be a directory URL" ;; esac
        url_ok "$base" || die "Supply an HTTPS --release-base (HTTP requires loopback)"
    elif [ "$dry" = false ]; then
        die "Supply --release-base, SINGPLANE_RELEASE_BASE, or --binary"
    fi
    if [ "$mode" = install ]; then
        case "$rp_id" in *:*|*'['*) die "Expected a hostname for --rp-id" ;; esac
        authority_ok "$rp_id" || die "Invalid --rp-id hostname"
        if [ -z "$origins" ]; then
            if [ "$rp_id" = localhost ]; then origins=http://localhost:3002; else origins=https://$rp_id; fi
        fi
        remaining=$origins,
        while [ -n "$remaining" ]; do
            origin=${remaining%%,*}; remaining=${remaining#*,}
            url_ok "$origin" || die "Invalid --rp-origins (expected comma-separated browser origins)"
            case "${origin#*://}" in */*|*'?'*) die "Browser origins cannot contain a path or query" ;; esac
        done
        if [ -n "$script_url" ]; then
            case "$script_url" in https://*) ;; *) die "--install-script-url requires HTTPS" ;; esac
            url_ok "$script_url" || die "Invalid --install-script-url"
        fi
        validate_data
        validate_listen
    fi
fi
case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) die "Unsupported CPU architecture" ;; esac
name=singplane-server
asset=$name-linux-$arch
bin=/usr/local/bin/$name
conf=/etc/singplane
envfile=$conf/server.env
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then
    init=systemd; unit=/etc/systemd/system/$name.service
elif command -v rc-service >/dev/null && command -v rc-update >/dev/null; then
    init=openrc; unit=/etc/init.d/$name
elif [ "$dry" = true ]; then
    init='systemd or OpenRC (detected on target)'
else
    die "Requires a running systemd or OpenRC system"
fi
verify() {
    [ -f "$2" ] && [ -r "$2" ] || die "Cannot read SHA256SUMS for $asset"
    expected=$(awk -v asset="$asset" '{
        file=$2; sub(/^\*/, "", file); sub(/\r$/, "", file)
        if (file==asset) { n++; hash=tolower($1); if (NF!=2) exit 1 }
    } END {
        if (n!=1 || length(hash)!=64 || hash~/[^0-9a-f]/) exit 1
        print hash
    }' "$2") || die "Missing, ambiguous, or invalid SHA256SUMS entry for $asset"
    actual=$(sha256sum < "$1") || die "Cannot hash $asset"
    [ "${actual%% *}" = "$expected" ] || die "Checksum mismatch for $asset"
}
if [ "$dry" = true ]; then
    printf 'Dry run: %s on linux/%s using %s.\n' "$mode" "$arch" "$init"
    if [ "$mode" = uninstall ]; then
        echo "Stop and disable $name; remove its unit, $bin and $bin.bak."
        if [ "$purge" = true ]; then echo "Delete $conf and /var/lib/singplane."; else echo "Preserve configuration and data."; fi
    else
        if [ -n "$binary" ]; then
            if [ "$skip" = false ]; then verify "$binary" "${binary%/*}/SHA256SUMS"; echo "Verified local $asset."; else echo "Use unchecked local development binary."; fi
        else
            echo "Download $asset and verify SHA256SUMS from ${base:-the release base supplied at installation}."
        fi
        if [ "$mode" = upgrade ]; then
            echo "Preserve $envfile and data; back up $bin to $bin.bak, replace atomically, restart and roll back if /healthz fails."
        else
            echo "Install $bin, configure $envfile, prepare $data, enable $name and check /healthz at $listen."
            echo "Passkeys: $rp_name ($rp_id), origins $origins. Existing configuration takes precedence."
            [ "$rp_id" != localhost ] || echo "Set --rp-id to your private panel hostname for production." >&2
        fi
    fi
    exit 0
fi
[ "$(id -u)" = 0 ] || die "Run as root"

regular_or_absent() {
    [ ! -L "$1" ] && { [ ! -e "$1" ] || [ -f "$1" ]; } || die "Expected a regular file at $1"
}
# All installer writes and renames must be under root-controlled ancestors.
trusted_dir() (
    dir=$1
    while [ "$dir" != / ] && [ -n "$dir" ]; do
        [ ! -L "$dir" ] || die "Refusing symlink directory $dir"
        if [ -e "$dir" ]; then
            [ -d "$dir" ] && [ "$(stat -c %u "$dir")" = 0 ] || die "Expected root-owned directory $dir"
            perm=$(stat -c %a "$dir")
            [ "$((0$perm & 022))" = 0 ] || die "Directory writable by other accounts: $dir"
        fi
        dir=${dir%/*}
    done
)
trusted_dir /run
lock=/run/singplane-server.install-lock
stage= rollback=false
restart_service() {
    if [ "$init" = systemd ]; then systemctl restart "$name"
    else rc-service "$name" restart; fi
}
healthy() {
    deadline=$(( $(date +%s) + 15 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        # Force the local interface, even if an operator configured a hostname.
        if code=$(curl -q -gfsS --proto '=http' --noproxy '*' --interface lo --max-time 1 \
            --max-filesize 1024 -o "$stage/health" -w '%{http_code}' "http://$endpoint/healthz" 2>/dev/null) &&
            [ "$code" = 200 ] && { printf 'OK\n' | cmp -s - "$stage/health" || printf 'OK' | cmp -s - "$stage/health"; }; then
            if [ "$init" = systemd ]; then systemctl is-active --quiet "$name" && return 0
            else rc-service "$name" status >/dev/null 2>&1 && return 0; fi
        fi
        [ "$(date +%s)" -lt "$deadline" ] && sleep 1
    done
    return 1
}
cleanup() {
    result=$?
    trap - 0
    trap '' HUP INT TERM
    if [ "$rollback" = true ]; then
        if cp -p "$bin.bak" "$stage/restore" && mv -f "$stage/restore" "$bin" &&
            restart_service && healthy; then
            echo "Previous binary restored and healthy." >&2
        else
            echo "Rollback needs operator attention. Backup: $bin.bak" >&2
        fi
        result=1
    fi
    [ -z "$stage" ] || rm -rf "$stage"
    rmdir "$lock"
    exit "$result"
}
mkdir "$lock" || die "Installer lock exists at $lock; check for an active installer"
trap cleanup 0
trap 'exit 1' HUP INT TERM
trusted_dir "${bin%/*}"
trusted_dir "${unit%/*}"
trusted_dir "$conf"
for path in "$bin" "$bin.bak" "$envfile" "$unit"; do regular_or_absent "$path"; done
if [ "$mode" = uninstall ]; then
    if [ -f "$unit" ]; then
        if [ "$init" = systemd ]; then
            systemctl disable --now "$name"
        else
            if rc-service "$name" status >/dev/null 2>&1; then rc-service "$name" stop; fi
            if [ -e "/etc/runlevels/default/$name" ]; then rc-update del "$name" default; fi
        fi
        rm -f "$unit"
        if [ "$init" = systemd ]; then systemctl daemon-reload; fi
    fi
    rm -f "$bin" "$bin.bak"
    if [ "$purge" = true ]; then
        [ ! -L /var/lib/singplane ] || die "Refusing to purge a symlinked data directory"
        rm -rf "$conf" /var/lib/singplane
        echo "Removed server, default data, and configuration. Custom data directories are retained."
    else
        echo "Removed server. Configuration, data, and the service account are retained."
    fi
    exit 0
fi

if [ "$mode" = upgrade ]; then
    [ -x "$bin" ] && [ -f "$unit" ] && [ -f "$envfile" ] || die "Upgrade requires an installed server, service definition, and server.env"
elif [ -e "$bin" ]; then
    die "Server already installed; use --upgrade"
fi
# Read just the needed settings. Never execute a preserved environment file as root.
env_value() {
    awk -v wanted="$1" '
        /^[[:space:]]*[#;]/ { next }
        {
            i=index($0,"="); key=substr($0,1,i-1); gsub(/^[ \t]+|[ \t]+$/,"",key)
            if (i && key==wanted) {
                v=substr($0,i+1); gsub(/^[ \t]+|[ \t\r]+$/,"",v)
                q=substr(v,1,1)
                if ((q=="\"" || q=="\047") && substr(v,length(v))==q) v=substr(v,2,length(v)-2)
                result=v
            }
        } END { print result }' "$envfile"
}
if [ -f "$envfile" ]; then
    [ "$configure" = false ] || die "Existing $envfile takes precedence; edit it before reinstalling"
    listen=$(env_value SINGPLANE_LISTEN)
    [ -n "$listen" ] || listen=$(env_value SINGPLANE_LISTEN_ADDR)
    listen=${listen:-127.0.0.1:3002}
    validate_listen
    if [ "$mode" = install ]; then
        database=$(env_value SINGPLANE_DB_PATH)
        case "$database" in /*) data=${database%/*} ;; ''|singplane.db) ;; *) die "Set an absolute SINGPLANE_DB_PATH in $envfile" ;; esac
        validate_data
        rp_id=$(env_value SINGPLANE_RP_ID)
    fi
fi
if ! command -v curl >/dev/null; then
    if [ -n "$binary" ]; then die "Offline installs require curl for the local health check"
    elif command -v apk >/dev/null; then apk add --no-cache curl
    elif command -v apt-get >/dev/null; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl
    else die "Install curl before running this installer"; fi
fi
if [ "$skip" = false ]; then command -v sha256sum >/dev/null || die "Install sha256sum before running this installer"; fi
(umask 022; mkdir -p "${bin%/*}")
stage=$(mktemp -d "${bin%/*}/.singplane-server.XXXXXXXX")
download() {
    set -- "$1" "$2" "$3" --proto '=https'
    case "$1" in http://*) set -- "$1" "$2" "$3" --proto '=http,https' --noproxy '*' ;; esac
    # Limit streamed responses even when the remote omits Content-Length.
    ( url=$1 out=$2 limit=$3; shift 3
      ulimit -f "$((limit / 512))" || exit 1
      curl -q -gfsSL "$@" --proto-redir '=https' --retry 3 --max-time 300 \
          --max-filesize "$limit" -o "$out" -- "$url" )
}
if [ -n "$binary" ]; then
    cp "$binary" "$stage/new"
    if [ "$skip" = false ]; then verify "$stage/new" "${binary%/*}/SHA256SUMS"
    else echo "Using unchecked local development binary." >&2; fi
else
    download "$base/SHA256SUMS" "$stage/SHA256SUMS" 1048576
    download "$base/$asset" "$stage/new" 134217728
    verify "$stage/new" "$stage/SHA256SUMS"
fi
chown 0:0 "$stage/new"
chmod 0755 "$stage/new"
if [ "$mode" = upgrade ]; then
    cp -p "$bin" "$stage/backup"
    mv -f "$stage/backup" "$bin.bak"
    rollback=true
    mv -f "$stage/new" "$bin"
    restart_service && healthy || die "Upgrade failed; restoring previous binary"
    rollback=false
    echo "Upgraded $name; /healthz is OK. Previous binary: $bin.bak"
    exit 0
fi

trusted_dir "${data%/*}"
[ ! -L "$data" ] || die "Refusing a symlinked data directory"
if [ -e "$data" ]; then
    [ -d "$data" ] && [ "$(stat -c %U "$data")" = singplane ] ||
        die "Existing $data must be a dedicated directory owned by singplane"
fi
if ! getent group singplane >/dev/null; then
    if command -v groupadd >/dev/null; then groupadd --system singplane
    else addgroup -S singplane; fi
fi
if ! id -u singplane >/dev/null 2>&1; then
    if command -v useradd >/dev/null; then
        useradd --system --gid singplane --home-dir "$data" --no-create-home --shell /sbin/nologin singplane
    else
        adduser -S -D -H -G singplane -h "$data" -s /sbin/nologin singplane
    fi
fi
[ "$(id -u singplane)" != 0 ] && [ "$(id -g singplane)" != 0 ] && [ "$(id -gn singplane)" = singplane ] ||
    die "Expected a non-root singplane account with primary group singplane"
mkdir -p "$conf"
chown root:singplane "$conf"
chmod 0750 "$conf"
# Intermediate directories must be traversable by the unprivileged service.
(umask 022; mkdir -p "${data%/*}/")
if [ ! -d "$data" ]; then mkdir "$data"; fi
chmod 0700 "$data"
chown singplane:singplane "$data"

# Stage each configuration file on its destination filesystem before renaming it.
publish() (
    tmp=$(mktemp "$2.XXXXXXXX")
    trap 'rm -f "$tmp"' 0
    trap 'exit 1' HUP INT TERM
    cat "$1" > "$tmp"
    chown "0:$4" "$tmp"
    chmod "$3" "$tmp"
    mv -f "$tmp" "$2"
)
if [ ! -f "$envfile" ]; then
    {
        printf 'SINGPLANE_LISTEN=%s\nSINGPLANE_DB_PATH=%s/singplane.db\nSINGPLANE_RP_ID=%s\n' "$listen" "$data" "$rp_id"
        printf 'SINGPLANE_RP_ORIGINS=%s\n' "$origins"
        # Quote for both systemd EnvironmentFile and the OpenRC service shell.
        printf 'SINGPLANE_RP_NAME="%s"\n' "$(printf '%s' "$rp_name" | sed 's/["\\$`]/\\&/g')"
        if [ -n "$script_url" ]; then
            printf 'SINGPLANE_INSTALL_SCRIPT_URL="%s"\n' "$(printf '%s' "$script_url" | sed 's/["\\$`]/\\&/g')"
        fi
    } > "$stage/env"
    publish "$stage/env" "$envfile" 0640 singplane
else
    chown root:singplane "$envfile"
    chmod 0640 "$envfile"
fi
if [ "$init" = systemd ]; then
    {
        cat <<'UNIT'
[Unit]
Description=SingPlane server
After=network.target

[Service]
Type=simple
# Create the dedicated account and root:singplane (0640) environment file first.
User=singplane
Group=singplane
EnvironmentFile=/etc/singplane/server.env
ExecStart=/usr/local/bin/singplane-server
UNIT
        if [ "$data" = /var/lib/singplane ]; then printf 'StateDirectory=singplane\nStateDirectoryMode=0700\n'; fi
        printf 'WorkingDirectory=%s\n' "$data"
        cat <<'UNIT'
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
UNIT
        printf 'ReadWritePaths=%s\n' "$data"
        cat <<'UNIT'
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
    } > "$stage/unit"
    publish "$stage/unit" "$unit" 0644 0
    systemctl daemon-reload
    systemctl enable "$name"
else
    cat > "$stage/unit" <<'OPENRC'
#!/sbin/openrc-run
description="SingPlane server"
supervisor="supervise-daemon"
command_user="singplane:singplane"
# The service shell reads server.env after OpenRC drops privileges.
command="/bin/sh"
command_args="-c 'umask 077; set -a; . /etc/singplane/server.env && exec /usr/local/bin/singplane-server'"
respawn_delay=5
depend() { need net; }
OPENRC
    printf 'directory="%s"\n' "$data" >> "$stage/unit"
    publish "$stage/unit" "$unit" 0755 0
    rc-update add "$name" default
fi
mv -f "$stage/new" "$bin"
restart_service && healthy || die "Server activation failed; inspect the $name service and $envfile, then restart"
printf 'Installed %s (%s). Health check OK at http://%s/healthz.\n' "$name" "$init" "$endpoint"
[ "$rp_id" != localhost ] || echo "For production, configure the real private panel hostname and HTTPS origin before enrolling passkeys." >&2
printf 'View the initial recovery token in a private terminal: sudo cat %s/.initial_recovery_token\n' "$data"
echo "Configure the Nginx/Caddy stealth split: expose subscription and agent endpoints publicly and keep the panel on its private listener."
