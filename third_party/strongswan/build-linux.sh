#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Build the strongSwan this client ships, on Linux: the pinned release, our patches, the plugins it needs and ours.
# Run with the unpacked strongSwan source as working directory:
#
#     sh /path/to/third_party/strongswan/build-linux.sh /path/to/third_party/strongswan <DESTDIR>
#
# Needs a C toolchain, make, pkg-config, patch and the OpenSSL headers. The result is under <DESTDIR>/usr/lib/gatelinkvpn
# (charon and its libraries and plugins); nothing is installed outside that prefix.
set -eu
ours=$1
dest=$2
prefix=/usr/lib/gatelinkvpn

for p in "$ours"/patches/*.patch; do
    [ -e "$p" ] || continue
    echo "applying $(basename "$p")"
    patch -p1 --forward < "$p"
done

./configure --prefix="$prefix" --sysconfdir="$prefix/etc" --libexecdir="$prefix" \
    --with-ipsecdir="$prefix" --with-ipseclibdir="$prefix/lib" --with-plugindir="$prefix/plugins" \
    --with-piddir=/run/gatelinkvpn --with-resolv-conf=/run/gatelinkvpn/resolv.conf \
    --disable-defaults --enable-charon --enable-ikev2 --enable-vici \
    --enable-random --enable-nonce --enable-openssl --enable-ml --enable-kdf \
    --enable-kernel-netlink --enable-kernel-libipsec --enable-socket-default --enable-resolve \
    --enable-eap-identity --enable-eap-mschapv2 --enable-eap-gtc --enable-eap-md5 \
    --enable-pem --enable-pkcs1 --enable-pkcs8 --enable-x509 --enable-pubkey \
    --enable-constraints --enable-revocation
make -j"$(nproc)"
make install DESTDIR="$dest"

plugins=$dest$prefix/plugins
cflags="-shared -fPIC -O2 -Wall -Wextra -Wno-unused-parameter -Werror -include config.h -I. -Isrc/libstrongswan -Isrc/libcharon"
# shellcheck disable=SC2086
cc $cflags -o "$plugins/libstrongswan-fgattr.so" "$ours/plugins/fgattr/fgattr.c"
# shellcheck disable=SC2086
cc $cflags -o "$plugins/libstrongswan-socket-tcpencap.so" "$ours/plugins/socket-tcpencap/socket_tcpencap.c"

# Only what charon needs at run time, and no symlinks (package tools copy what they point to): one file per library
# under its soname, the plugins, charon. The helper writes charon's configuration itself, so the samples are left
# out: the packages take charon, lib/ and plugins/ only.
root=$dest$prefix
find "${root:?}" -name '*.la' -delete
for real in "$root"/lib/lib*.so.*.*.*; do
    soname=${real%.*.*}
    # the two links (libX.so, libX.so.0) go, the library takes the soname
    find "${root:?}/lib" -maxdepth 1 -type l \( -path "$soname" -o -path "${soname%.*}" \) -delete
    mv "$real" "$soname"
done
find "$root/charon" "$root/lib" "$root/plugins" -type f -exec strip --strip-unneeded {} +
if find "$root/charon" "$root/lib" "$root/plugins" -type l | grep -q .; then
    echo "symlinks left in $root" >&2
    exit 1
fi
find "$root/charon" "$root/lib" "$root/plugins" | sort
