#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Build the OpenSSL that strongSwan uses in the macOS app: the pinned release, as shared libcrypto plus the
# "legacy" module (MD4 for EAP-MSCHAPv2), for the oldest macOS the app supports. Homebrew's OpenSSL is built
# for the build machine's own macOS version and would not load on an older one.
# Run from the repository root, before third_party/strongswan/build-macos.sh (which picks the result up):
#
#     sh third_party/openssl/build-macos.sh
#
# Result: target/openssl-macos/<arch> (include, lib/libcrypto.3.dylib, lib/ossl-modules/legacy.dylib).
# ARCH (arm64 or x86_64, default: this machine's) picks the processor to build for; the other one is a cross
# build, which works without being able to run the result.
# OPENSSL_TARBALL names a copy of the source; without it the release is downloaded.
# Needs the Xcode command line tools (and perl, which macOS has).
set -eu
version=3.5.10
sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
root=$(pwd)
[ -f "$root/third_party/openssl/build-macos.sh" ] || { echo "run from the repository root" >&2; exit 1; }
ARCH=${ARCH:-$(uname -m)}
work=$root/target/openssl-macos
prefix=$work/$ARCH
export MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-14.0}
case "$ARCH" in
    arm64) target=darwin64-arm64-cc ;;
    x86_64) target=darwin64-x86_64-cc ;;
    *) echo "unknown processor $ARCH" >&2; exit 1 ;;
esac
mkdir -p "$work/dl"

tarball=${OPENSSL_TARBALL:-$work/dl/openssl-$version.tar.gz}
[ -f "$tarball" ] || curl -fsSL -o "$tarball" \
    "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz"
echo "$sha256  $tarball" | shasum -a 256 -c -

# a fresh source tree and a fresh result every time
src=$work/src-$ARCH/openssl-$version
rm -rf "$work/src-$ARCH" "$prefix"
mkdir -p "$work/src-$ARCH"
tar xzf "$tarball" -C "$work/src-$ARCH"
cd "$src"

# --openssldir: where OpenSSL looks for openssl.cnf. charon runs as root, so this must be a place no user can
# write; /var/empty is owned by root and stays empty, so OpenSSL runs with its built-in defaults.
# No command line tool, no engines (strongSwan's plugin works without), no tests, no manual pages.
./Configure "$target" shared no-apps no-engine no-tests no-docs \
    --prefix="$prefix" --libdir=lib --openssldir=/var/empty > "$work/configure-$ARCH.log" 2>&1
make -j"$(sysctl -n hw.ncpu)" > "$work/make-$ARCH.log" 2>&1
make install_sw > "$work/install-$ARCH.log" 2>&1

min=$(otool -l "$prefix/lib/libcrypto.3.dylib" | awk '/LC_BUILD_VERSION/{b=1} b && /minos/{print $2; exit}')
echo "built: $prefix/lib/libcrypto.3.dylib (OpenSSL $version, $ARCH, macOS $min or later)"
ls "$prefix/lib/ossl-modules"
