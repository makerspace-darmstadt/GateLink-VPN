#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the Windows installer (x64) on any machine with Docker: strongSwan, the program, then the MSI.
# Run from the repository root:
#
#     sh packaging/windows/build.sh
#
# Result: dist/gatelinkvpn-<version>-x64.msi, next to the packages of the other systems; what is in it stays under
# target/windows/stage.
#
# WINTUN: path to wintun.dll for amd64 from the official wintun-0.14.1.zip (https://www.wintun.net/); by default
#   the archive is expected unpacked in third_party/wintun/ (git ignores that folder). The file is
#   checked against the checksum below and goes into the installer as it is (it carries WireGuard LLC's
#   signature). WINTUN_LICENSE: the LICENSE.txt from the same archive (default: next to the "bin" folder).
# MANUFACTURER: the publisher named in the installer (default below); use the name on the signing certificate.
# SIGN: a command that signs the files given as its arguments, for a release: SIGN="sh packaging/windows/sign.sh"
#   (Azure Artifact Signing; see that script for what it needs). It is run on our programs and libraries before
#   they are packed, and on the finished installer. Without it nothing is signed: Windows then warns when the
#   installer is opened, and SmartScreen may block it.
set -eu
ROOT=$(pwd)
[ -f "$ROOT/packaging/windows/gatelinkvpn.wxs" ] || { echo "run from the repository root" >&2; exit 1; }
WINTUN=${WINTUN:-$ROOT/third_party/wintun/wintun/bin/amd64/wintun.dll}
WINTUN_SHA256=e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce
WINTUN_LICENSE=${WINTUN_LICENSE:-$(dirname "$WINTUN")/../../LICENSE.txt}
MANUFACTURER=${MANUFACTURER:-GateLink VPN maintainers}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
OUT=$ROOT/target/windows
STAGE=$OUT/stage
echo "$WINTUN_SHA256  $WINTUN" | shasum -a 256 -c - >/dev/null || {
    echo "wintun.dll is missing or not the expected file: $WINTUN (see WINTUN at the top of this script)" >&2; exit 1; }
[ -f "$WINTUN_LICENSE" ] || { echo "Wintun's LICENSE.txt is missing: $WINTUN_LICENSE" >&2; exit 1; }

echo "== strongSwan =="
docker build -q -f third_party/strongswan/windows/Dockerfile --target pkg -o "$ROOT/target/strongswan-windows" \
    third_party/strongswan >/dev/null
echo "== program =="
docker build -q -f packaging/windows/Dockerfile.build -t gatelinkvpn-win-build packaging/windows >/dev/null
run() { docker run --rm -v "$ROOT":/src -v gatelinkvpn-win-target:/target -v "$HOME/.cargo/registry":/opt/cargo/registry \
    -w /src gatelinkvpn-win-build "$@"; }
rm -rf "$OUT"; mkdir -p "$STAGE/strongswan" "$STAGE/licenses" "$ROOT/dist"
run sh -c 'cargo build --release --locked --target x86_64-pc-windows-gnullvm -p gatelinkvpn 2>&1 | tail -1 &&
    cp /target/x86_64-pc-windows-gnullvm/release/gatelinkvpn.exe /src/target/windows/stage/'
# what the container wrote belongs to root on Linux; the signing below runs as you
own() { run chown -R "$(id -u):$(id -g)" "$@"; }
own /src/target/windows

SW=$ROOT/target/strongswan-windows
cp "$SW"/*.exe "$SW"/*.dll "$WINTUN" "$STAGE/strongswan/"
cp "$SW"/licenses/* "$STAGE/licenses/"
cp LICENSE "$STAGE/licenses/LICENSE.txt"
cp NOTICE.md "$STAGE/licenses/NOTICE.md"
cp THIRD-PARTY-NOTICES.txt "$STAGE/licenses/THIRD-PARTY-NOTICES.txt"
cp LICENSES/Archway-MIT.txt "$STAGE/licenses/Archway-MIT.txt"
cp third_party/strongswan/README.md "$STAGE/licenses/strongswan-changes.md"
cp "$WINTUN_LICENSE" "$STAGE/licenses/wintun-LICENSE.txt"
cp crates/gui/assets/fonts/IBM-Plex-OFL.txt crates/gui/assets/fonts/Lucide-LICENSE.txt \
    crates/gui/assets/fonts/NotoEmoji-OFL.txt "$STAGE/licenses/"
cp packaging/windows/gatelinkvpn.wxs packaging/windows/gatelinkvpn.ico "$OUT/"

if [ -n "${SIGN:-}" ]; then
    echo "== signing the programs =="
    # ours; wintun.dll keeps its own signature
    # shellcheck disable=SC2086
    $SIGN "$STAGE/gatelinkvpn.exe" "$STAGE"/strongswan/charon-svc.exe "$STAGE"/strongswan/lib*.dll
fi

echo "== installer =="
MSI=gatelinkvpn-$VERSION-x64.msi
run sh -c "cd /src/target/windows && wixl -a x64 -D Version='$VERSION' -D Manufacturer='$MANUFACTURER' -o '/src/dist/$MSI' gatelinkvpn.wxs"
own "/src/dist/$MSI"
rm "$OUT/gatelinkvpn.wxs" "$OUT/gatelinkvpn.ico"
if [ -n "${SIGN:-}" ]; then
    echo "== signing the installer =="
    $SIGN "$ROOT/dist/$MSI"
else
    echo "not signed (SIGN is not set): for testing only"
fi
ls -l "$ROOT/dist/$MSI"
shasum -a 256 "$ROOT/dist/$MSI"
