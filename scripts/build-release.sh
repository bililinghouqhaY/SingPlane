#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
repo=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
die() { printf '%s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'USAGE'
Usage: build-release.sh [--version VERSION] [--out-dir DIR] [--release-base URL]
                        [--arches amd64,arm64] [--skip-agent] [--skip-web] [--with-singbox]
       build-release.sh --print-notes TAG

The default output is dist/release-v<VERSION>. --skip-web embeds the tracked placeholder.
Set SOURCE_DATE_EPOCH to override the Git commit timestamp. Agent builds require the
selected Rust musl targets, protoc, and either native musl tools or cargo-zigbuild and Zig.
USAGE
}

release_notes() {
    [[ -f $repo/CHANGELOG.md ]] || return 0
    awk -v version="${1#v}" '
        /^##[[:space:]]+/ {
            heading = $2
            sub(/^\[/, "", heading)
            sub(/\]$/, "", heading)
            sub(/^v/, "", heading)
            if (found) exit
            found = (heading == version)
            next
        }
        found { print }
    ' "$repo/CHANGELOG.md"
}

if [[ ${1:-} == --print-notes ]]; then
    [[ $# == 2 ]] || die "Expected a tag for --print-notes"
    release_notes "$2"
    exit
fi
version=
out=
release_base=
arches=amd64,arm64
build_agent=true
build_web=true
build_core=false
while (($#)); do
    case $1 in
        --version|--out-dir|--release-base|--arches)
            [[ $# -ge 2 && -n $2 && $2 != --* ]] || die "Expected a value for $1"
            case $1 in
                --version) version=$2 ;;
                --out-dir) out=$2 ;;
                --release-base) release_base=$2 ;;
                --arches) arches=$2 ;;
            esac
            shift 2 ;;
        --skip-agent) build_agent=false; shift ;;
        --skip-web) build_web=false; shift ;;
        --with-singbox) build_core=true; shift ;;
        -h|--help) usage; exit ;;
        *) die "Unknown option: $1" ;;
    esac
done

version=${version:-$(cat "$repo/VERSION")}
version=${version#v}
number='(0|[1-9][0-9]*)'
pre="($number|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
semver="^$number\.$number\.$number(-$pre(\.$pre)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$"
[[ $version =~ $semver ]] || die "Invalid SemVer: $version"
case $arches in amd64|arm64|amd64,arm64|arm64,amd64) ;; *) die "Expected unique amd64,arm64 architectures" ;; esac
IFS=, read -ra targets <<< "$arches"
out=$(realpath -m -- "${out:-$repo/dist/release-v$version}")
embed=$repo/server/webdist/dist
[[ $out != "$embed" && $out != "$embed/"* && $embed != "$out/"* && $out != / ]] ||
    die "Choose an output directory separate from the embedded frontend"

commit=$(git -C "$repo" rev-parse HEAD)
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$repo" show -s --format=%ct "$commit")}
date_utc=$(date -u -d "@$epoch" '+%Y-%m-%dT%H:%M:%SZ')
export SOURCE_DATE_EPOCH=$epoch
# Lock the parent of dist, whose inode stays in place during the directory swap.
exec 9< "$repo/server/webdist"
flock -n 9 || die "Another release build is staging the embedded frontend"
mkdir -p -- "$(dirname -- "$out")"
work=$(mktemp -d -- "$(dirname -- "$out")/.singplane-build.XXXXXXXX")
saved=
cleanup() {
    local result=$?
    trap - EXIT
    if [[ -n $saved && -d $saved/original ]]; then
        rm -rf -- "$embed"
        mv -T -- "$saved/original" "$embed" || { echo "Recover the frontend from $saved/original" >&2; exit 1; }
    fi
    [[ -z $saved ]] || rmdir -- "$saved"
    if [[ -d $work/previous && ! -e $out ]]; then
        mv -T -- "$work/previous" "$out" || { echo "Recover the previous release from $work/previous" >&2; exit 1; }
    fi
    rm -rf -- "$work"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
assets=$work/assets
mkdir "$assets"

# Replace only an earlier release produced by this builder, or an empty directory.
# Leave arbitrary user output and edited assets intact.
if [[ -e $out ]]; then
    [[ -d $out ]] || die "Output path is not a directory: $out"
    if [[ -n $(find "$out" -mindepth 1 -maxdepth 1 -printf x -quit) ]]; then
        (
            cd "$out"
            for entry in ./* ./.[!.]* ./..?*; do
                [[ -e $entry || -L $entry ]] || continue
                [[ -f $entry && ! -L $entry ]] || die "Unexpected entry in release directory: $entry"
                case ${entry#./} in
                    SHA256SUMS) continue ;;
                    singplane-{agent,server}-linux-{amd64,arm64}|sing-box-v1.14.3-linux-{amd64,arm64}|install-{server,agent}.sh|RELEASE_NOTES.md) ;;
                    *) die "Unexpected file in release directory: $entry" ;;
                esac
                grep -Eq "^[a-f0-9]{64}  $(printf '%s' "${entry#./}" | sed 's/[.]/\\./g')$" SHA256SUMS ||
                    die "Unmanaged release file: $entry"
            done
            sha256sum --check --strict --status SHA256SUMS || die "Existing release checksums failed"
        )
    fi
fi

if $build_web; then
    (cd "$repo/web" && npm ci && npm run build)
    [[ -s $repo/web/dist/index.html ]] || die "Missing built frontend index.html"
fi
saved=$(mktemp -d -- "$repo/server/webdist/.release-embed.XXXXXXXX")
mv -T -- "$embed" "$saved/original"
mkdir "$embed"
if $build_web; then
    cp -a -- "$repo/web/dist/." "$embed/"
else
    git -C "$repo" show HEAD:server/webdist/dist/index.html > "$embed/index.html"
fi

for name in install-agent.sh install-server.sh; do
    [[ -f $repo/scripts/$name ]] || continue
    python3 - "$repo/scripts/$name" "$assets/$name" "$release_base" <<'PY'
from pathlib import Path
import shlex
import sys
from urllib.parse import urlsplit

source, dest, base = sys.argv[1:]
text = Path(source).read_text(encoding="utf-8")
if base:
    url = urlsplit(base)
    if url.scheme not in {"https", "http"} or not url.hostname or url.username or url.password or url.query or url.fragment or any(c.isspace() or ord(c) < 32 for c in base):
        sys.exit("Invalid release base URL")
    marker = "release_base_default=''"
    lines = text.splitlines(keepends=True)
    if sum(line.rstrip("\n") == marker for line in lines) != 1:
        sys.exit(f"{source}: expected one empty release_base_default assignment")
    text = "".join("release_base_default=" + shlex.quote(base.rstrip("/")) + "\n"
                   if line.rstrip("\n") == marker else line for line in lines)
Path(dest).write_text(text, encoding="utf-8")
PY
    chmod 755 "$assets/$name"
    cp -- "$assets/$name" "$embed/$name"
done

check_static() {
    if command -v readelf >/dev/null; then
        local headers
        headers=$(readelf -lWd -- "$1")
        if grep -Eq '(^[[:space:]]*INTERP[[:space:]]|\(NEEDED\))' <<< "$headers"; then
            die "Dynamic loader or shared library dependency: $1"
        fi
    fi
}

if $build_core; then
    git clone --quiet --depth 1 --branch v1.14.3 https://github.com/SagerNet/sing-box.git "$work/sing-box"
    [[ $(git -C "$work/sing-box" rev-parse HEAD) == 7054cac5124465ffdb145870d7c01885566711b1 ]] ||
        die "Unexpected sing-box v1.14.3 commit"
fi
ldpkg=singplane/server/internal/version
ldflags="-s -w -X $ldpkg.Version=$version -X $ldpkg.Commit=$commit -X $ldpkg.Date=$date_utc"
for arch in "${targets[@]}"; do
    bin=$assets/singplane-server-linux-$arch
    (cd "$repo/server" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -mod=readonly -trimpath \
        -buildvcs=false -ldflags "$ldflags" -o "$bin" ./cmd/singplane-server)
    check_static "$bin"
    if $build_agent; then
        case $arch in amd64) cpu=x86_64 ;; arm64) cpu=aarch64 ;; esac
        target=$cpu-unknown-linux-musl
        cargo_cmd=build
        if [[ $(uname -s)-$(uname -m) != Linux-"$cpu" ]] && command -v cargo-zigbuild >/dev/null; then
            cargo_cmd=zigbuild
        fi
        (
            cd "$repo/agent"
            target_dir=${CARGO_TARGET_DIR:-target}
            # Rust panic locations can retain absolute dependency source paths after stripping.
            # Cargo's unit separator preserves spaces in each remapping argument.
            if [[ ! -v CARGO_ENCODED_RUSTFLAGS ]]; then
                flags=${RUSTFLAGS:-}
                CARGO_ENCODED_RUSTFLAGS=${flags// /$'\x1f'}
            fi
            for mapping in "$HOME=/build/home" "${CARGO_HOME:-$HOME/.cargo}=/build/cargo" \
                    "$repo=/build/src" "$(realpath -m "$target_dir")=/build/target"; do
                CARGO_ENCODED_RUSTFLAGS+=${CARGO_ENCODED_RUSTFLAGS:+$'\x1f'}"--remap-path-prefix=$mapping"
            done
            export CARGO_ENCODED_RUSTFLAGS
            cargo "$cargo_cmd" --locked --release --target "$target" --target-dir "$target_dir"
            install -m755 "$target_dir/$target/release/singplane-agent" "$assets/singplane-agent-linux-$arch"
        )
        check_static "$assets/singplane-agent-linux-$arch"
    fi
    if $build_core; then
        bin=$assets/sing-box-v1.14.3-linux-$arch
        (cd "$work/sing-box" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -mod=readonly -trimpath \
            -tags 'with_v2ray_api,with_utls,with_quic' \
            -ldflags '-s -w -X github.com/sagernet/sing-box/constant.Version=1.14.3' -o "$bin" ./cmd/sing-box)
        check_static "$bin"
    fi
done
release_notes "$version" > "$assets/RELEASE_NOTES.md"
if ! grep -q '[^[:space:]]' "$assets/RELEASE_NOTES.md"; then rm -- "$assets/RELEASE_NOTES.md"; fi
(cd "$assets" && sha256sum -- * > SHA256SUMS && sha256sum --check --strict SHA256SUMS)
if [[ -d $out ]]; then mv -T -- "$out" "$work/previous"; fi
mv -T -- "$assets" "$out"
printf 'Built %s\n' "$out"
