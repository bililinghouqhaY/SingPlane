#!/bin/sh
# As root: sh install-agent.sh --panel https://sub.example.com --token-file /run/secrets/node-token
# SINGPLANE_NODE_TOKEN also accepts a token from the provisioning environment.
# Optional: --base-config /etc/singplane-agent/base-stealth.json --ota-public-key HEX (32 bytes).
# --release-base URL serves the agent, sing-box, optional realm and SHA256SUMS.
# For an offline agent-only installation, use --binary PATH --skip-singbox.
# Supply the release SHA256SUMS next to PATH, with its singplane-agent-linux-ARCH entry.
set +x
set +a
unset token
set -eu
umask 077
die() { echo "$*" >&2; exit 1; }
release_base_default=''
panel=${PANEL_URL:-}
token=${SINGPLANE_NODE_TOKEN:-${NODE_TOKEN:-}}
unset SINGPLANE_NODE_TOKEN NODE_TOKEN
base=${SINGPLANE_RELEASE_BASE:-$release_base_default}
binary=
node_code=
base_config=
ota_key=
version=
with_realm=false
skip_singbox=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            cat <<'HELP'
Usage: sh install-agent.sh --panel-url URL --token-file PATH [options]

  --panel-url URL       Panel endpoint (aliases: --panel, --server; env: PANEL_URL).
  --token-file PATH     Read the node token from a protected file. Alternatively
                        set SINGPLANE_NODE_TOKEN or use --node-token/--token VALUE.
  --release-base URL    Release assets and SHA256SUMS (env: SINGPLANE_RELEASE_BASE).
  --binary PATH         Local agent; place the release SHA256SUMS beside it.
  --node-code CODE      Node identifier supplied by the panel.
  --base-config PATH    Base sing-box configuration on this node.
  --ota-public-key HEX  OTA verification key (64 hexadecimal digits).
  --singbox-version V   Select a released sing-box version.
  --skip-singbox        Skip sing-box installation and configuration.
  --with-realm          Set up the optional realm service.
  -h, --help            Show this help.

Examples (run as root):
  sh install-agent.sh --panel https://sub.example.com --token-file /run/secrets/node-token
  sh install-agent.sh --panel https://sub.example.com --token-file /run/secrets/node-token \
      --binary ./singplane-agent-linux-amd64 --skip-singbox
HELP
            exit 0 ;;
        --with-realm) with_realm=true; shift; continue ;;
        --skip-singbox) skip_singbox=true; shift; continue ;;
    esac
    [ -n "${2:-}" ] || die "Expected a value for $1"
    case "$1" in
        --panel-url|--panel|--server) panel=$2 ;;
        --node-token|--token) token=$2 ;;
        --token-file)
            [ -f "$2" ] || die "Expected a regular --token-file"
            token=$(cat < "$2") || die "Cannot read --token-file"
            ;;
        --node-code) node_code=$2 ;;
        --base-config) base_config=$2 ;;
        --ota-public-key) ota_key=$2 ;;
        --release-base) base=$2 ;;
        --binary) binary=$2 ;;
        --singbox-version) version=${2#v} ;;
        *) die "Unknown installer option: $1" ;;
    esac
    shift 2
done
[ "$(id -u)" = 0 ] || die "Run as root"
panel=${panel%/}
# Only literal loopback authorities may carry a bearer over HTTP.
loopback_http() {
    case "$1" in *[[:space:]]*|*\\*|*'?'*|*'#'*) return 1 ;; http://*) ;; *) return 1 ;; esac
    authority=${1#http://}
    authority=${authority%%/*}
    printf '%s\n' "$authority" | grep -Eq '^(localhost|127\.0\.0\.1|\[::1\])(:[0-9]+)?$'
}
case "$panel" in
    https://?*) ;;
    *) loopback_http "$panel" || die "Supply an HTTPS --panel-url (HTTP requires loopback)" ;;
esac
base=${base:-$panel/downloads}
base=${base%/}
case "$base" in
    https://?*) ;;
    *)
        [ "$base" = "$panel/downloads" ] || die "Supply an HTTPS --release-base"
        loopback_http "$base" || die "Supply an HTTPS --release-base"
        ;;
esac
case "$version" in *[!0-9A-Za-z.+-]*) die "Invalid sing-box version" ;; esac
[ -n "$token" ] || die "Supply SINGPLANE_NODE_TOKEN, --token-file, or --token"
case "$base_config" in ''|/*) ;; *) base_config=$(pwd -P)/$base_config ;; esac
if [ -n "$ota_key" ]; then
    [ "${#ota_key}" -eq 64 ] || die "Expected a 64-digit hexadecimal --ota-public-key"
    case "$ota_key" in *[!0123456789abcdefABCDEF]*) die "Invalid hexadecimal --ota-public-key" ;; esac
fi
case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "Unsupported CPU architecture" ;;
esac
if command -v apk >/dev/null && ! command -v rc-service >/dev/null; then
    apk add --no-cache openrc
fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then
    init=systemd
elif command -v rc-service >/dev/null && command -v rc-update >/dev/null; then
    init=openrc
else
    die "Requires systemd or OpenRC"
fi
set --
for pkg in curl jq logrotate; do
    command -v "$pkg" >/dev/null || set -- "$@" "$pkg"
done
if [ "$#" -gt 0 ]; then
    if command -v apk >/dev/null; then
        apk add --no-cache "$@"
    elif command -v apt-get >/dev/null; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
    else
        die "Install missing dependencies: $*"
    fi
fi
if command -v apk >/dev/null; then
    if [ "$init" = openrc ] && [ ! -e /etc/init.d/crond ]; then
        apk add --no-cache busybox-openrc || echo "crond unavailable; schedule logrotate separately" >&2
    fi
    rm -f /var/cache/apk/* 2>/dev/null || echo "Some APK cache entries were retained" >&2
fi
mkdir -p /usr/local/bin /etc/singplane-agent /var/lib/singplane-agent /etc/logrotate.d
chmod 700 /etc/singplane-agent /var/lib/singplane-agent
TMPDIR=$(mktemp -d /etc/singplane-agent/.install.XXXXXXXX)
trap 'rm -rf "$TMPDIR"' EXIT
work=$TMPDIR
chmod 0700 "$TMPDIR"
stage=$(mktemp -d /usr/local/bin/.singplane-install.XXXXXXXX)
trap 'rm -rf "$TMPDIR" "$stage"' EXIT
chmod 0700 "$stage"
trap 'exit 1' HUP INT TERM
bin_tmp=$stage/singplane-agent
cfg=/etc/singplane-agent/config.json
bin=/usr/local/bin/singplane-agent
asset=singplane-agent-linux-$arch
download() {
    url=$1 output=$2 limit=$3
    set -- --proto '=https'
    case "$url" in http://*) set -- --proto '=http,https' --noproxy '*' ;; esac
    # Bound writes even on older curl versions that require Content-Length for
    # --max-filesize. POSIX sh measures the file-size resource limit in 512-byte blocks.
    if sh -c 'ulimit -f "$1" || exit 1; shift; exec "$@"' sh "$((limit / 512))" \
        curl -q -gfsSL "$@" --proto-redir '=https' --retry 3 --retry-max-time 300 \
        --max-time 300 --max-filesize "$limit" -o "$output" "$url"; then
        return 0
    fi
    rm -f "$output"
    return 1
}
install_file() {
    # Some minimal BusyBox builds omit the install applet.
    file_tmp=$(mktemp "$3.XXXXXXXX")
    if cp "$2" "$file_tmp" && { [ "$#" -lt 4 ] || chown "0:$4" "$file_tmp"; } &&
        chmod "$1" "$file_tmp" && mv -f "$file_tmp" "$3"; then
        return 0
    fi
    rm -f "$file_tmp"
    die "Could not install $3"
}
manifest() {
    [ -f "$work/sums" ] || {
        download "$base/SHA256SUMS" "$work/sums.part" 1048576 && mv "$work/sums.part" "$work/sums"
    }
}
checksum() {
    awk -v name="$1" 'NF == 2 {
        sub(/^\*/, "", $2); sub(/\r$/, "", $2)
        if ($2 == name) { n++; digest = tolower($1) }
    } END { if (n != 1 || length(digest) != 64 || digest ~ /[^0-9a-f]/) exit 1; print digest }' "${2:-$work/sums}"
}
verify_asset() {
    actual=$(sha256sum < "$2") || die "Could not hash $1"
    [ "$3" = "${actual%% *}" ] || die "Checksum mismatch for $1"
    chmod 755 "$2"
}
fetch_asset() {
    manifest || die "Could not download SHA256SUMS"
    expected=$(checksum "$1") || die "Missing or invalid checksum for $1"
    download "$base/$1" "$2" "$3" || { echo "Could not download $1" >&2; return 1; }
    verify_asset "$1" "$2" "$expected"
}
if [ -n "$binary" ]; then
    expected=$(checksum "$asset" "$(dirname -- "$binary")/SHA256SUMS") || die "Missing or invalid checksum for $asset"
    cp "$binary" "$bin_tmp"
    verify_asset "$asset" "$bin_tmp" "$expected"
else
    fetch_asset "$asset" "$bin_tmp" 20971520
fi
# Updating an existing installation preserves custom paths and service settings.
if [ -f "$cfg" ]; then
    cat "$cfg" > "$work/old-config"
    chown 0:0 "$work/old-config"
    chmod 0600 "$work/old-config"
    source_cfg=$cfg
else
    echo '{}' > "$work/empty"
    source_cfg=$work/empty
fi
core=/usr/local/bin/sing-box
if [ ! -x "$core" ] && [ -x /usr/bin/sing-box ]; then core=/usr/bin/sing-box; fi
saved_core=$(jq -r '.singbox_bin // empty' "$source_cfg")
if [ -n "$saved_core" ]; then core=$saved_core; fi
core_config=$(jq -r '.singbox_config_path // "/etc/sing-box/config.json"' "$source_cfg")
core_replaced=false
has_stats() {
    [ -x "$1" ] && "$1" version | grep -Eq '(^|[^[:alnum:]_])with_v2ray_api([^[:alnum:]_]|$)'
}
service_exists() {
    if [ "$init" = systemd ]; then
        [ -e "/etc/systemd/system/$1.service" ] ||
            [ -L "/etc/systemd/system/$1.service" ] ||
            systemctl cat "$1.service" >/dev/null 2>&1
    else
        [ -e "/etc/init.d/$1" ]
    fi
}
# Install a missing service definition. A generated definition can be enabled
# again on retry; operator- or distribution-provided definitions are preserved.
prepare_service() {
    name=$1 exe=$2 args=$3
    if [ "$init" = systemd ]; then
        dest=/etc/systemd/system/$name.service
        cat > "$work/unit" <<UNIT
[Unit]
Description=$name
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$exe $args
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT
        mode=644
    else
        dest=/etc/init.d/$name
        cat > "$work/unit" <<OPENRC
#!/sbin/openrc-run
description="$name"
supervisor="supervise-daemon"
command="$exe"
command_args="$args"
respawn_delay=3
output_log="/var/log/$name.log"
error_log="/var/log/$name.err"
depend() { need net; }
OPENRC
        mode=755
        if [ ! -e "/etc/logrotate.d/$name" ]; then
            cat > "$work/core-logrotate" <<ROTATE
/var/log/$name.log /var/log/$name.err {
    size 2M
    rotate 2
    missingok
    notifempty
    copytruncate
}
ROTATE
            install_file 644 "$work/core-logrotate" "/etc/logrotate.d/$name"
        fi
    fi
    restart=false
    if service_exists "$name"; then
        cmp -s "$work/unit" "$dest" || return 0
        if [ "$name" = sing-box ] && [ "$core_replaced" = true ]; then restart=true; fi
    else
        install_file "$mode" "$work/unit" "$dest"
    fi
    [ -x "$exe" ] || return 0
    if [ "$init" = systemd ]; then
        systemctl daemon-reload
        if [ "$restart" = true ]; then
            systemctl enable "$name"
            systemctl restart "$name"
        else
            systemctl enable --now "$name"
        fi
    else
        rc-update add "$name" default
        if rc-service "$name" status >/dev/null 2>&1; then
            if [ "$restart" = true ]; then rc-service "$name" restart; fi
        else
            rc-service "$name" start
        fi
    fi
}
if [ "$skip_singbox" = false ]; then
    mkdir -p "$(dirname "$core_config")" /var/lib/sing-box
    if [ "$init" = systemd ] && service_exists sing-box; then
        pid=$(systemctl show -p MainPID --value sing-box)
        if [ "${pid:-0}" != 0 ]; then
            running_core=$(readlink "/proc/$pid/exe") || die "Cannot resolve running sing-box"
            if [ "$running_core" != "$core" ]; then
                [ "${running_core##*/}" = sing-box ] || die "Check sing-box service executable"
                core=$running_core
            fi
            [ -x "$core" ] || die "Running sing-box executable needs restoration"
        fi
    elif [ -z "$saved_core" ] && ! has_stats "$core" && has_stats /usr/bin/sing-box; then
        core=/usr/bin/sing-box
    fi
    core=$(readlink -f "$core") || die "Cannot resolve sing-box executable"
    if ! has_stats "$core"; then
        case "$core" in
            /usr/local/bin/sing-box|/usr/bin/sing-box) ;;
            *) die "Provision a stats-enabled sing-box at the custom executable path" ;;
        esac
        manifest || die "Could not download SHA256SUMS"
        if [ -z "$version" ]; then
            version=$(awk -v suffix="-linux-$arch" '{
                file=$2; sub(/^\*/, "", file); sub(/\r$/, "", file)
                if (file ~ ("^sing-box-v[0-9]+[.][0-9]+[.][0-9]+([+-][A-Za-z0-9.+-]+)?" suffix "$")) {
                    sub(/^sing-box-v/, "", file); sub(suffix "$", "", file)
                    split(file, v, /[+-]/); print v[1], (file ~ /-/ ? 0 : 1), file
                }
            }' "$work/sums" | sort -V | tail -n 1 | awk '{print $3}')
        fi
        fetch_asset "sing-box-v${version:-1.14.3}-linux-$arch" "$stage/sing-box" 104857600
        has_stats "$stage/sing-box" || die "Downloaded sing-box lacks with_v2ray_api"
    fi
    if [ ! -e "$core_config" ]; then
        cat > "$work/bootstrap.json" <<'JSON'
{"log":{"level":"warn","timestamp":true},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"experimental":{"v2ray_api":{"listen":"127.0.0.1:10085","stats":{"enabled":true,"users":[]}}}}
JSON
        check_config=$work/bootstrap.json
    else
        check_config=$core_config
    fi
    check_core=$core
    if [ -f "$stage/sing-box" ]; then check_core=$stage/sing-box; fi
    "$check_core" check -c "$check_config" || die "sing-box configuration failed validation"
    if [ -f "$stage/sing-box" ]; then
        mv -f "$stage/sing-box" "$core"
        core_replaced=true
    fi
    if [ -f "$work/bootstrap.json" ]; then
        reader_gid=$(stat -c %g "$(dirname "$core_config")")
        bootstrap_mode=640
        if [ "$reader_gid" = 0 ]; then bootstrap_mode=600; fi
        install_file "$bootstrap_mode" "$work/bootstrap.json" "$core_config" "$reader_gid"
        "$core" check -c "$core_config"
    fi
    prepare_service sing-box "$core" "run -c $core_config"
fi
if [ "$with_realm" = true ]; then
    realm=/usr/local/bin/realm
    if [ ! -x "$realm" ]; then
        if command -v realm >/dev/null; then
            realm=$(command -v realm)
        elif manifest && checksum "realm-linux-$arch" >/dev/null; then
            if fetch_asset "realm-linux-$arch" "$stage/realm" 20971520; then
                mv -f "$stage/realm" "$realm"
            else
                echo "Realm download unavailable; preparing configuration and service only." >&2
            fi
        else
            echo "Realm binary unavailable: publish realm-linux-$arch with its SHA256SUMS entry. Preparing configuration and service only." >&2
        fi
    fi
    mkdir -p /etc/realm
    if [ ! -e /etc/realm/config.toml ]; then
        printf '%s\n' 'endpoints = []' > /etc/realm/config.toml
    fi
    prepare_service realm "$realm" "-c /etc/realm/config.toml"
fi
printf '%s' "$token" > "$work/node-token"
unset token
PANEL_URL=$panel NODE_CODE=$node_code CORE_BIN=$core \
    BASE_CONFIG=$base_config OTA_PUBLIC_KEY=$ota_key jq -e --rawfile node_token "$work/node-token" \
    '.panel_url = env.PANEL_URL | .node_token = $node_token |
     .singbox_bin = env.CORE_BIN |
     if env.BASE_CONFIG != "" then .base_config_path = env.BASE_CONFIG else . end |
     if env.OTA_PUBLIC_KEY != "" then .ota_public_key = env.OTA_PUBLIC_KEY else . end |
     if env.NODE_CODE != "" then .node_code = env.NODE_CODE else . end' \
    "$source_cfg" > "$work/config.json"
rm -f "$work/node-token"
chown 0:0 "$work/config.json"
chmod 0600 "$work/config.json"
if [ -f "$bin" ]; then cp -p "$bin" "$work/old-agent"; fi
touch /var/log/singplane-agent.log
chmod 600 /var/log/singplane-agent.log
cat > "$work/logrotate" <<'ROTATE'
/var/log/singplane-agent.log {
    size 1M
    rotate 3
    compress
    missingok
    notifempty
    copytruncate
}
ROTATE
install_file 644 "$work/logrotate" /etc/logrotate.d/singplane-agent
if [ "$init" = systemd ]; then
    cat > "$work/service" <<'UNIT'
[Unit]
Description=SingPlane node agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/singplane-agent --config /etc/singplane-agent/config.json
Restart=on-failure
RestartSec=5
UMask=0077
StandardOutput=append:/var/log/singplane-agent.log
StandardError=inherit

[Install]
WantedBy=multi-user.target
UNIT
    install_file 644 "$work/service" /etc/systemd/system/singplane-agent.service
    systemctl daemon-reload
    systemctl enable --now logrotate.timer
    systemctl enable singplane-agent
else
    cat > "$work/service" <<'OPENRC'
#!/sbin/openrc-run
description="SingPlane node agent"
command="/usr/local/bin/singplane-agent"
command_args="--config /etc/singplane-agent/config.json"
supervisor="supervise-daemon"
respawn_delay=5
output_log="/var/log/singplane-agent.log"
error_log="/var/log/singplane-agent.log"
depend() { need net; }
OPENRC
    install_file 755 "$work/service" /etc/init.d/singplane-agent
    if [ -x /etc/init.d/crond ]; then
        rc-update add crond default && { rc-service crond status >/dev/null 2>&1 || rc-service crond start; } ||
            echo "crond could not start; schedule logrotate separately" >&2
    fi
    rc-update add singplane-agent default
fi
restart_agent() {
    if [ "$init" = systemd ]; then
        systemctl restart singplane-agent && systemctl is-active --quiet singplane-agent
    elif rc-service singplane-agent status >/dev/null 2>&1; then
        rc-service singplane-agent restart
    else
        rc-service singplane-agent start
    fi
}
activate_agent() {
    mv -f "$work/config.json" "$cfg" && mv -f "$bin_tmp" "$bin" && restart_agent
}
if ! activate_agent; then
    if [ -f "$work/old-config" ]; then mv -f "$work/old-config" "$cfg"; else rm -f "$cfg"; fi
    if [ -f "$work/old-agent" ]; then
        cp -p "$work/old-agent" "$bin_tmp" && mv -f "$bin_tmp" "$bin"
        restart_agent || echo 'Previous agent needs operator attention' >&2
    else
        rm -f "$bin"
        if [ "$init" = systemd ]; then systemctl disable --now singplane-agent
        else rc-update del singplane-agent default; fi
    fi
    die "Agent activation failed"
fi
echo "Installed singplane-agent for linux/$arch ($init)"
