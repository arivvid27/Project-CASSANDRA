#!/usr/bin/env bash
# Build the release tarball: a Nuitka *standalone* build (a directory, deliberately not --onefile, so
# Linux file capabilities on bin/cassandra-ebpf survive on disk) plus the eBPF probe and helper.
#
#   scripts/build_release.sh                       # -> dist/cassandra-<version>-linux-<arch>.tar.gz (+ .sha256)
#   VERSION=1.2.3 scripts/build_release.sh
#   WITH_LAYA=1 scripts/build_release.sh           # bundle the Laya model's runtime (large; see docs/deployment.md)
#   WITH_TUI=0  scripts/build_release.sh           # leave the dashboard (textual) out
#   REQUIRE_LICENSE_KEY=1 scripts/build_release.sh # fail if core/license_pubkey.py has no key (CI sets this)
#   SKIP_EBPF=1 scripts/build_release.sh           # use an existing ebpf/build (for example built elsewhere)
#
# Needs: python3 (>= 3.12) with venv, gcc, make, clang + libbpf-dev + libelf-dev + zlib1g-dev (eBPF),
# python3-dev, and ~2 GB of disk. Nuitka and patchelf are installed into build/venv.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ARCH="$(uname -m)"
VERSION="${VERSION:-$(python3 - <<'PY'
import re, pathlib
m = re.search(r'^version\s*=\s*"([^"]+)"', pathlib.Path("pyproject.toml").read_text(), re.M)
print(m.group(1) if m else "0.0.0")
PY
)}"
VERSION="${VERSION#v}"
NAME="cassandra-${VERSION}-linux-${ARCH}"
WITH_TUI="${WITH_TUI:-1}"
WITH_LAYA="${WITH_LAYA:-0}"
BUILD="$ROOT/build/release"
DIST="$ROOT/dist"

log() { printf '\033[1m==> %s\033[0m\n' "$*"; }
die() { printf 'build_release: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Linux ] || die "this builds a Linux release; run it on Linux (WSL2 is fine)"
for tool in python3 gcc make; do command -v "$tool" >/dev/null || die "missing $tool"; done

if ! grep -Eq 'PUBLIC_KEY_HEX\s*=\s*"[0-9a-fA-F]{64}"' core/license_pubkey.py; then
    msg="core/license_pubkey.py has no license key: no license can be verified (open mode still runs; with CASSANDRA_REQUIRE_LICENSE=1 nothing would). Install one with tools/license_gen.py keygen --install"
    if [ "${REQUIRE_LICENSE_KEY:-0}" = 1 ]; then die "$msg"; else echo "WARNING: $msg" >&2; fi
fi

rm -rf "$BUILD"
mkdir -p "$BUILD" "$DIST"

if [ "${SKIP_EBPF:-0}" != 1 ]; then
    log "Building the eBPF probe and helper"
    make -C ebpf clean all
fi
[ -x ebpf/build/cassandra-ebpf ] && [ -f ebpf/build/cassandra.bpf.o ] && [ -f ebpf/build/cassandra-hard.bpf.o ] || die "ebpf/build is missing cassandra-ebpf, cassandra.bpf.o or cassandra-hard.bpf.o"

log "Preparing the build environment (build/venv)"
python3 -m venv "$ROOT/build/venv"
# shellcheck disable=SC1091
source "$ROOT/build/venv/bin/activate"
python -m pip install --quiet --upgrade pip wheel
python -m pip install --quiet nuitka ordered-set zstandard patchelf
python -m pip install --quiet psutil cryptography
[ "$WITH_TUI" = 1 ] && python -m pip install --quiet textual
if [ "$WITH_LAYA" = 1 ]; then
    python -m pip install --quiet --index-url https://download.pytorch.org/whl/cpu torch
    python -m pip install --quiet laya
fi

# shellcheck disable=SC2054  # commas inside one Nuitka option value are not array separators
NUITKA_ARGS=(
    --standalone
    --assume-yes-for-downloads
    --output-dir="$BUILD/nuitka"
    --output-filename=cassandra
    --include-package=core
    --include-package=telemetry
    --nofollow-import-to=pytest,tests,tools
    --remove-output
    --company-name=Wolf
    --product-name=CASSANDRA
    --product-version="${VERSION%%[-+]*}"
)
if [ "$WITH_TUI" = 1 ]; then
    NUITKA_ARGS+=(--include-package=ui --include-package=textual --include-package-data=textual --include-package=rich)
else
    # shellcheck disable=SC2054
    NUITKA_ARGS+=(--nofollow-import-to=ui,textual)
fi
if [ "$WITH_LAYA" = 1 ]; then
    NUITKA_ARGS+=(--include-package=laya --include-package=torch)
else
    # shellcheck disable=SC2054
    NUITKA_ARGS+=(--nofollow-import-to=laya,torch,numpy)
fi

log "Compiling with Nuitka (standalone; this takes several minutes)"
python -m nuitka "${NUITKA_ARGS[@]}" main.py

STAGE="$BUILD/$NAME"
mkdir -p "$STAGE/bin" "$STAGE/share"
cp -a "$BUILD/nuitka/main.dist/." "$STAGE/"
[ -x "$STAGE/cassandra" ] || die "Nuitka did not produce $STAGE/cassandra"
install -m 0750 ebpf/build/cassandra-ebpf "$STAGE/bin/cassandra-ebpf"
install -m 0644 ebpf/build/cassandra.bpf.o "$STAGE/bin/cassandra.bpf.o"
install -m 0644 ebpf/build/cassandra-hard.bpf.o "$STAGE/bin/cassandra-hard.bpf.o"
cp -a deploy "$STAGE/share/deploy"
cp -a docs "$STAGE/share/docs"
cp LICENSE README.md "$STAGE/share/"
cp deploy/systemd/install.sh deploy/systemd/uninstall.sh "$STAGE/"
printf '%s\n' "$VERSION" > "$STAGE/VERSION"

log "Smoke-testing the compiled binary"
"$STAGE/cassandra" --help >/dev/null || die "the compiled binary does not start"
"$STAGE/cassandra" --machine-id >/dev/null 2>&1 || true
set +e
"$STAGE/cassandra" --license-info >/dev/null 2>&1
code=$?
set -e
[ "$code" = 0 ] || [ "$code" = 4 ] || die "unexpected exit code $code from --license-info"

log "Packaging"
TARBALL="$DIST/$NAME.tar.gz"
# Fixed ownership and a reproducible order; file capabilities are applied by install.sh on the target.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='UTC 2020-01-01' -C "$BUILD" -czf "$TARBALL" "$NAME"
( cd "$DIST" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )
log "Done: $TARBALL"
cat "$DIST/$NAME.tar.gz.sha256"
