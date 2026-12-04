#!/bin/sh
# Build from the upstream tag in WSL. Write only finished binaries into dist/.
set -eu
. "$HOME/toolchains/env.sh"
case "$(go env GOVERSION)" in go1.26.*) ;; *) echo 'Go 1.26.x required' >&2; exit 1 ;; esac
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
src=/tmp/sing-box-src
version=1.14.3
commit=7054cac5124465ffdb145870d7c01885566711b1
if [ ! -d "$src" ]; then
    git clone --depth 1 --branch "v$version" https://github.com/SagerNet/sing-box.git "$src"
fi
cd "$src"
if [ "$(git rev-parse HEAD)" != "$commit" ] || [ -n "$(git status --porcelain --ignored)" ]; then
    echo "Expected a clean upstream v$version checkout at $src" >&2
    exit 1
fi
dest=$repo/dist/sing-box
mkdir -p "$dest"
stage=$(mktemp -d "$dest/.build.XXXXXXXX")
fixture=$(mktemp -d)
trap 'rm -rf "$stage" "$fixture"' EXIT
for arch in amd64 arm64; do
    bin=$stage/sing-box-v$version-linux-$arch-static
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch GOTOOLCHAIN=local go build -mod=readonly -trimpath \
        -tags "with_v2ray_api,with_utls,with_quic" \
        -ldflags "-s -w -X github.com/sagernet/sing-box/constant.Version=$version" \
        -o "$bin" ./cmd/sing-box
    file "$bin"
    file "$bin" | grep -q 'statically linked'
done

native=$stage/sing-box-v$version-linux-amd64-static
"$native" version
cd "$fixture"
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=localhost -keyout key.pem -out cert.pem 2>/dev/null
"$native" generate reality-keypair > reality
python3 - <<'PY'
from pathlib import Path
import json, uuid
key = next(line.split(":", 1)[1].strip() for line in Path("reality").read_text().splitlines() if line.lower().startswith("private"))
vless = dict(type="vless", tag="reality", listen="127.0.0.1", listen_port=18443,
    users=[dict(name="demo#direct", uuid=str(uuid.uuid4()), flow="xtls-rprx-vision")],
    tls=dict(enabled=True, server_name="example.org", reality=dict(enabled=True, private_key=key,
        short_id=["a1b2c3d4"], handshake=dict(server="example.org", server_port=443))))
hy2 = dict(type="hysteria2", tag="hy2", listen="127.0.0.1", listen_port=18444,
    users=[dict(name="demo#hy2", password="local-fixture")], tls=dict(enabled=True, alpn=["h3"],
        certificate=Path("cert.pem").read_text(), key=Path("key.pem").read_text()))
stats = dict(listen="127.0.0.1:10085", stats=dict(enabled=True, users=["demo#direct","demo#hy2"]))
Path("config.json").write_text(json.dumps(dict(inbounds=[vless,hy2], outbounds=[dict(type="direct",tag="direct")],
    experimental=dict(v2ray_api=stats))))
PY
"$native" check -c config.json
echo 'Passed sing-box check: VLESS Reality, Hysteria 2 inline PEM, v2ray_api'
for bin in "$stage"/*; do mv "$bin" "$dest/"; done
ls -lh "$dest"/sing-box-v"$version"-linux-*-static
