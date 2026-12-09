#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the Linux packages into dist/: gatelinkvpn_<version>_<arch>.deb and gatelinkvpn-<version>.<arch>.rpm, each with the
# app and the strongSwan it ships (third_party/strongswan). Run from the repository root in the build container:
#
#     docker run --rm -v "$PWD:/src" -w /src rust:1.96.0-bookworm sh packaging/linux/build.sh
#
# Debian 12 on purpose: its glibc (2.36) and OpenSSL (3.0) are the oldest the packages then need, so they install on
# Debian 12/13, Ubuntu 24.04 and later, Fedora and RHEL 10. Needs cargo-deb and cargo-generate-rpm
# (`cargo install cargo-deb@3.8.0 cargo-generate-rpm@0.21.0`) and network access for the strongSwan source, unless
# STRONGSWAN_TARBALL names a copy.
set -eu
version=6.2.0
sha256=d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c
root=$(pwd)
[ -f "$root/third_party/strongswan/build-linux.sh" ] || { echo "run from the repository root" >&2; exit 1; }
target=${CARGO_TARGET_DIR:-$root/target}
work=$target/strongswan-build
# the package metadata (crates/gui/Cargo.toml) names the strongSwan files under target/strongswan in the repository
stage=$root/target/strongswan

# fresh directories: move what an earlier run left out of the way, inside the target directory
# (a new name each run: the target directory is a volume that outlives the container, and process ids repeat there)
mkdir -p "$target" "$root/target"
old=$(mktemp -d "$target/strongswan-old.XXXXXX")
[ ! -e "$work" ] || mv "$work" "$old/build"
[ ! -e "$stage" ] || mv "$stage" "$old/stage"
mkdir -p "$work" "$stage"

tarball=${STRONGSWAN_TARBALL:-$work/strongswan-$version.tar.bz2}
[ -f "$tarball" ] || curl -fsSL -o "$tarball" "https://download.strongswan.org/strongswan-$version.tar.bz2"
echo "$sha256  $tarball" | sha256sum -c -
tar xjf "$tarball" -C "$work"
(cd "$work/strongswan-$version" && sh "$root/third_party/strongswan/build-linux.sh" "$root/third_party/strongswan" "$stage")
# strongSwan's licence texts go into the packages
cp "$work/strongswan-$version/COPYING" "$stage/strongswan-COPYING"
cp "$work/strongswan-$version/LICENSE" "$stage/strongswan-LICENSE"

cargo build --release --locked -p gatelinkvpn
mkdir -p dist
cargo deb -p gatelinkvpn --no-build -o dist/
cargo generate-rpm -p crates/gui -o dist/
(cd dist && sha256sum -- *.deb *.rpm > SHA256SUMS && cat SHA256SUMS)
