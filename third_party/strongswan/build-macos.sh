#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Build the strongSwan this client uses on macOS: the pinned release, our patches, the plugins it needs and ours.
# Run from the repository root:
#
#     sh third_party/strongswan/build-macos.sh [<prefix>]
#
# <prefix> (default: target/strongswan-macos/root in the repository) gets charon (libexec/ipsec/charon), its
# libraries and plugins. The paths are compiled in, so the result runs from that prefix only.
# With DESTDIR set, the files go to $DESTDIR<prefix> instead, for a prefix only root can write
# (packaging/macos/dev-install.sh copies them from there).
#
# ARCH (arm64 or x86_64, default: this machine's) picks the processor to build for; the other one is a cross
# build and needs the OpenSSL built here for that processor.
#
# Needs the Xcode command line tools and OpenSSL 3: the one third_party/openssl/build-macos.sh built
# (target/openssl-macos/<arch>) if it is there, else Homebrew's (`brew install openssl@3`). OPENSSL_DIR names
# another one. charon loads libcrypto from that directory; packaging/macos/bundle.sh moves it into the app.
# Homebrew's OpenSSL runs on the build machine's macOS version only: fine for development, not for a release.
# STRONGSWAN_TARBALL names a copy of the source; without it the release is downloaded.
set -eu
version=6.2.0
sha256=d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c
root=$(pwd)
ours=$root/third_party/strongswan
[ -f "$ours/build-macos.sh" ] || { echo "run from the repository root" >&2; exit 1; }
ARCH=${ARCH:-$(uname -m)}
work=$root/target/strongswan-macos
prefix=${1:-$work/root}
cross=
extra=
if [ "$ARCH" != "$(uname -m)" ]; then
    # a build directory of its own, so both processors can be built side by side
    work=$work/$ARCH
    cross="--host=$ARCH-apple-darwin"
    # configure finds the compiler's atomic operations by running a test program, which a cross build can't;
    # without them reference counts would go through a lock. Apple's compiler has them on both processors.
    extra="-DHAVE_GCC_SYNC_OPERATIONS"
fi
if [ -n "${OPENSSL_DIR:-}" ]; then
    ssl=$OPENSSL_DIR
elif [ -f "$root/target/openssl-macos/$ARCH/lib/libcrypto.3.dylib" ]; then
    ssl=$root/target/openssl-macos/$ARCH
elif [ -n "$cross" ]; then
    echo "build OpenSSL for $ARCH first: ARCH=$ARCH sh third_party/openssl/build-macos.sh" >&2
    exit 1
else
    ssl=$(brew --prefix openssl@3)
fi
[ -f "$ssl/lib/libcrypto.3.dylib" ] || { echo "no OpenSSL 3 in $ssl" >&2; exit 1; }
echo "OpenSSL: $ssl"
# the oldest macOS the result runs on
export MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-14.0}
mkdir -p "$work"

tarball=${STRONGSWAN_TARBALL:-$work/strongswan-$version.tar.bz2}
[ -f "$tarball" ] || curl -fsSL -o "$tarball" "https://download.strongswan.org/strongswan-$version.tar.bz2"
echo "$sha256  $tarball" | shasum -a 256 -c -

# a fresh source tree every time: patches apply once, and nothing of an earlier configuration stays
src=$work/strongswan-$version
if [ -e "$src" ]; then
    mv "$src" "$work/old.$$"
fi
tar xjf "$tarball" -C "$work"
cd "$src"
for p in "$ours"/patches/*.patch; do
    [ -e "$p" ] || continue
    echo "applying $(basename "$p")"
    patch -p1 --forward < "$p"
done

# configure insists on pkg-config but needs no module from it for this feature set: a stub avoids installing it
if ! command -v pkg-config >/dev/null; then
    printf '#!/bin/sh\ncase "$1" in --version|--atleast-pkgconfig-version) echo 0.29; exit 0;; esac\nexit 1\n' > "$work/pkg-config"
    chmod +x "$work/pkg-config"
    export PKG_CONFIG="$work/pkg-config"
fi

# /var/run/gatelinkvpn: the helper's run directory (unix socket paths are limited to 103 bytes on macOS)
# shellcheck disable=SC2086
./configure $cross CC="cc -arch $ARCH" --prefix="$prefix" --sysconfdir="$prefix/etc" --with-piddir=/var/run/gatelinkvpn \
    --disable-defaults --enable-charon --enable-ikev2 --enable-vici \
    --enable-random --enable-nonce --enable-openssl --enable-ml --enable-kdf \
    --enable-kernel-pfroute --enable-kernel-libipsec --enable-socket-default \
    --enable-eap-identity --enable-eap-mschapv2 --enable-eap-gtc --enable-eap-md5 \
    --enable-pem --enable-pkcs1 --enable-pkcs8 --enable-x509 --enable-pubkey \
    --enable-constraints --enable-revocation \
    CFLAGS="-O2 $extra -I$ssl/include" LDFLAGS="-L$ssl/lib" > "$work/configure.log" 2>&1
make -j"$(sysctl -n hw.ncpu)" > "$work/make.log" 2>&1
make install DESTDIR="${DESTDIR:-}" > "$work/install.log" 2>&1

plugins=${DESTDIR:-}$prefix/lib/ipsec/plugins
cflags="-arch $ARCH -bundle -undefined dynamic_lookup -O2 -Wall -Wextra -Wno-unused-parameter -Werror -include config.h -I. -Isrc/libstrongswan -Isrc/libcharon"
# shellcheck disable=SC2086
cc $cflags -o "$plugins/libstrongswan-fgattr.so" "$ours/plugins/fgattr/fgattr.c"
# shellcheck disable=SC2086
cc $cflags -o "$plugins/libstrongswan-socket-tcpencap.so" "$ours/plugins/socket-tcpencap/socket_tcpencap.c"

echo "built: ${DESTDIR:-}$prefix/libexec/ipsec/charon"
ls "$plugins"
