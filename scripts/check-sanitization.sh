#!/bin/sh
# Check the working tree, including tracked files that match ignore rules.
set -eu
script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
exec python3 - "$script_dir/.." "$@" <<'PY'
import argparse
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

root = Path(sys.argv.pop(1)).resolve()
parser = argparse.ArgumentParser(description="Scan tracked and non-ignored files for private data.")
parser.add_argument("--check-version", action="store_true", help="only check the three release versions")
parser.add_argument("--denylist", action="append", default=[], metavar="FILE",
                    help="read case-insensitive regexes, one per line (also SINGPLANE_SANITIZE_DENYLIST)")
parser.add_argument("--pattern", action="append", default=[], metavar="REGEX")
args = parser.parse_args()
errors = 0


def report(path, line, reason):
    global errors
    errors += 1
    print(f"{path}:{line}: {reason}", file=sys.stderr)


def check_version():
    paths = ["VERSION", "agent/Cargo.toml", "web/package.json"]
    versions = {}
    locations = {}
    for name in paths:
        try:
            data = (root / name).read_text(encoding="utf-8")
            if name.endswith(".toml"):
                version = tomllib.loads(data)["package"]["version"]
                package = re.search(r"(?ms)^\s*\[package\][^\n]*\n([^\[]*)", data)
                entry = re.search(r"(?m)^[ \t]*version[ \t]*=", package[1]) if package else None
                if entry:
                    locations[name] = 1 + data.count("\n", 0, package.start(1) + entry.start())
            elif name.endswith(".json"):
                version = json.loads(data)["version"]
                entry = re.search(r'(?m)^[ \t]*"version"[ \t]*:', data)
                if entry:
                    locations[name] = 1 + data.count("\n", 0, entry.start())
            else:
                version = data.removesuffix("\n")
            versions[name] = version
        except (OSError, ValueError, KeyError, TypeError) as exc:
            report(name, 1, f"cannot read release version ({exc})")
    number = r"(?:0|[1-9][0-9]*)"
    pre = rf"(?:{number}|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
    semver = rf"{number}\.{number}\.{number}(?:-{pre}(?:\.{pre})*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    expected = versions.get("VERSION")
    if expected is not None and not re.fullmatch(semver, expected):
        report("VERSION", 1, "expected a SemVer without a leading v")
    for name, value in versions.items():
        if value != expected:
            report(name, locations.get(name, 1), f"version {value!r} differs from VERSION {expected!r}")
    if not errors:
        print(f"Versions match: {expected}")


if args.check_version:
    check_version()
    sys.exit(bool(errors))

patterns = list(args.pattern)
lists = args.denylist.copy()
if os.environ.get("SINGPLANE_SANITIZE_DENYLIST"):
    lists.append(os.environ["SINGPLANE_SANITIZE_DENYLIST"])
for filename in lists:
    try:
        for line in Path(filename).read_text(encoding="utf-8-sig").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                patterns.append(line.strip())
    except OSError as exc:
        parser.error(str(exc))
try:
    private_terms = [re.compile(pattern, re.I) for pattern in patterns]
except re.error as exc:
    parser.error(f"invalid private pattern ({exc.msg} at offset {exc.pos})")

key = re.compile(r"-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----", re.I)
secret_dir = re.compile(r"\.secrets[/\\]", re.I)
developer_path = re.compile(r"(?<![\w.-])(?:[a-zA-Z]:[/\\]|/(?:Users|home)/|/mnt/[a-z]/)[^\s'\"<>]+")
ipv4 = re.compile(r"(?<![0-9])(?<![0-9]\.)([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?![0-9]|\.[0-9])")
dns = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "223.5.5.5", "223.6.6.6", "119.29.29.29"}


def scan(text, path, n):
    if key.search(text):
        report(path, n, "PEM private key header")
    if secret_dir.search(text):
        # Ignore rules themselves prevent accidental publication.
        if not (path.name in {".gitignore", ".dockerignore"} and
                re.fullmatch(r"/?\.secrets[/](?:\*\*?)?", text, re.I)):
            report(path, n, "private secrets directory")
    if developer_path.search(text):
        report(path, n, "absolute developer path")
    for match in ipv4.finditer(text):
        try:
            address = ipaddress.IPv4Address(match[1])
        except ValueError:
            continue
        if address.is_global and not address.is_multicast and match[1] not in dns:
            report(path, n, "public IPv4 address")
    if any(pattern.search(text) for pattern in private_terms):
        report(path, n, "external denylist match")


files = subprocess.check_output(["git", "-C", str(root), "ls-files", "-coz", "--exclude-standard"])
for raw in sorted(set(files.split(b"\0")) - {b""}):
    name = os.fsdecode(raw)
    path = Path(name)
    scan(name, path, 1)
    basename = path.name.lower()
    if (basename in {"servers.ini", ".env", ".secrets"} or basename.endswith(".initial_recovery_token")
            or (basename.startswith(".env.") and basename != ".env.example")):
        report(path, 1, "private configuration filename")
    target = root / path
    try:
        if target.is_symlink():
            scan(os.readlink(target), path, 1)
            continue
        if not target.exists() or target.is_dir():
            continue
        with target.open("rb") as raw_file:
            header = raw_file.read(8192)
            if header.startswith((b"\xff\xfe\0\0", b"\0\0\xfe\xff")):
                encoding = "utf-32"
            elif header.startswith((b"\xff\xfe", b"\xfe\xff")):
                encoding = "utf-16"
            elif b"\0" in header:
                continue
            else:
                encoding = "utf-8-sig"
            raw_file.seek(0)
            with io.TextIOWrapper(raw_file, encoding=encoding, errors="surrogateescape") as content:
                for n, line in enumerate(content, 1):
                    scan(line.rstrip("\n"), path, n)
    except (OSError, UnicodeError) as exc:
        report(path, 1, f"cannot scan file ({exc})")
if errors:
    sys.exit(1)
print("Sanitization check passed.")
PY
