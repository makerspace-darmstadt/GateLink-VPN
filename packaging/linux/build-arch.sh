#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the Arch package into dist/: gatelinkvpn-<version>-1-<arch>.pkg.tar.zst, from what build.sh has built (the
# app in cargo's target directory, strongSwan in target/strongswan). Nothing is compiled here, so the package has
# the binaries of the deb and the rpm. Run as root from the repository root in an Arch container, after build.sh,
# with the same CARGO_TARGET_DIR:
#
#     docker run --rm -v "$PWD:/src" -w /src archlinux:latest sh packaging/linux/build-arch.sh
#
# Where the container emulates the processor (x86_64 on an ARM Mac) pacman's download sandbox does not start: set
# PACMAN_DISABLE_SANDBOX=1 there.
set -eu
root=$(pwd)
[ -f "$root/packaging/linux/arch/PKGBUILD" ] || { echo "run from the repository root" >&2; exit 1; }
target=${CARGO_TARGET_DIR:-$root/target}
[ -x "$target/release/gatelinkvpn" ] && [ -x "$root/target/strongswan/usr/lib/gatelinkvpn/charon" ] \
    || { echo "nothing to package: run packaging/linux/build.sh first" >&2; exit 1; }
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)

pacman ${PACMAN_DISABLE_SANDBOX:+--disable-sandbox} -Syu --noconfirm --needed fakeroot >/dev/null

# makepkg does not run as root, and it writes next to the PKGBUILD: a copy in a directory of a user for this
work=$(mktemp -d)
cp packaging/linux/arch/PKGBUILD "$work/"
id -u pkgbuild >/dev/null 2>&1 || useradd --system --no-create-home pkgbuild
chown -R pkgbuild "$work"
# --nodeps: the package's dependencies are for where it runs, nothing is built here
su pkgbuild -s /bin/sh -c "cd '$work' && GATELINKVPN_VERSION='$version' GATELINKVPN_ROOT='$root' \
    GATELINKVPN_TARGET='$target' PKGDEST='$work/out' makepkg --nodeps --force"

mkdir -p dist
cp "$work"/out/*.pkg.tar.zst dist/
rm -rf "$work"
(cd dist && sha256sum -- gatelinkvpn-"$version"-*.pkg.tar.zst)
