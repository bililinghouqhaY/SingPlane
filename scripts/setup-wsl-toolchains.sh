#!/bin/sh
# Run as the WSL user. Versioned installs allow an interrupted update to be retried.
set -eu
[ "$(uname -sm)" = "Linux x86_64" ] || { echo "Requires Linux amd64" >&2; exit 1; }
root=$HOME/toolchains
mkdir -p "$root" "$HOME/.cargo/bin"
tmp=$(mktemp -d "$root/.install.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/env.sh" <<'ENV'
export PATH="$HOME/toolchains/go/bin:$HOME/toolchains/zig:$HOME/toolchains/protoc/bin:$HOME/.cargo/bin:$PATH"
export RUSTUP_HOME="$HOME/toolchains/rustup"
export CARGO_HOME="$HOME/.cargo"
export PROTOC="$HOME/toolchains/protoc/bin/protoc"
export PROTOC_INCLUDE="$HOME/toolchains/protoc/include"
ENV
mv "$tmp/env.sh" "$root/env.sh"
. "$root/env.sh"

fetch() {
    curl --proto '=https' --proto-redir '=https' -fLsS --retry 3 --connect-timeout 15 "$1" -o "$2"
}

install_package() (
    name=$1
    case "$name" in
        go) index='https://go.dev/dl/?mode=json&include=all' ;;
        zig) index=https://ziglang.org/download/index.json ;;
        protoc) index=https://api.github.com/repos/protocolbuffers/protobuf/releases/latest ;;
        cargo-zigbuild) index=https://api.github.com/repos/rust-cross/cargo-zigbuild/releases/latest ;;
    esac
    work=$tmp/$name
    mkdir "$work"
    cd "$work"
    fetch "$index" index.json
    python3 - "$name" > release <<'PY'
import json, re, sys
data = json.load(open("index.json"))
name = sys.argv[1]
if name == "go":
    release = next(r for r in data if r["stable"] and r["version"].startswith("go1.26."))
    asset = next(a for a in release["files"] if a["filename"].endswith(".linux-amd64.tar.gz"))
    print(release["version"], "https://go.dev/dl/" + asset["filename"], asset["sha256"])
elif name == "zig":
    version = max((k for k in data if re.fullmatch(r"\d+\.\d+\.\d+", k)), key=lambda k: tuple(map(int, k.split("."))))
    asset = data[version]["x86_64-linux"]
    print(version, asset["tarball"], asset["shasum"])
else:
    suffix = "-linux-x86_64.zip" if name == "protoc" else "-x86_64-unknown-linux-musl.tar.xz"
    asset = next(a for a in data["assets"] if a["name"].endswith(suffix))
    print(data["tag_name"], asset["browser_download_url"], asset["digest"].removeprefix("sha256:"))
PY
    read -r version url checksum < release
    target=$root/$name-$version
    if [ ! -d "$target" ]; then
        echo "Installing $name $version"
        fetch "$url" archive
        printf '%s  archive\n' "$checksum" | sha256sum -c -
        mkdir package
        if [ "$name" = protoc ]; then
            python3 -m zipfile -e archive package
            chmod 755 package/bin/protoc
        else
            tar xf archive -C package --strip-components=1
        fi
        mv -T package "$target"
    fi
    if [ "$name" = cargo-zigbuild ]; then
        ln -sfnT "$target/cargo-zigbuild" "$HOME/.cargo/bin/cargo-zigbuild"
    else
        ln -sfnT "$target" "$root/$name"
    fi
)

install_rust() (
    if [ ! -x "$HOME/.cargo/bin/rustup" ]; then
        fetch https://sh.rustup.rs "$tmp/rustup-init.sh"
        sh "$tmp/rustup-init.sh" -y --no-modify-path --profile minimal --default-toolchain none
    fi
    rustup toolchain install stable --profile minimal --target x86_64-unknown-linux-musl,aarch64-unknown-linux-musl
    rustup default stable
)

pids=
for package in go zig protoc cargo-zigbuild; do
    install_package "$package" &
    pids="$pids $!"
done
install_rust &
pids="$pids $!"
status=0
for pid in $pids; do wait "$pid" || status=1; done
[ "$status" -eq 0 ] || exit 1

go version
rustc --version
cargo --version
rustup target list --installed
zig version
cargo-zigbuild --version
protoc --version
