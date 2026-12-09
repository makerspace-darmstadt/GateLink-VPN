#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build what the app bundle carries besides the app: OpenSSL and strongSwan, once per processor, into the
# staging directories packaging/macos/bundle.sh reads (target/strongswan-macos/stage-<arch>).
# Run from the repository root:
#
#     sh packaging/macos/build-engine.sh
#
# ARCHS (default "arm64 x86_64") names the processors. STRONGSWAN_TARBALL and OPENSSL_TARBALL name copies of
# the sources; without them the pinned releases are downloaded.
set -eu
ROOT=$(pwd)
[ -f "$ROOT/packaging/macos/build-engine.sh" ] || { echo "run from the repository root" >&2; exit 1; }
# what the engine is built from; bundle.sh refuses an engine built from other sources (see engine-sources.sh)
SOURCES=$(sh packaging/macos/engine-sources.sh)
for arch in ${ARCHS:-arm64 x86_64}; do
    echo "== OpenSSL ($arch)"
    ARCH=$arch sh third_party/openssl/build-macos.sh
    echo "== strongSwan ($arch)"
    stage=$ROOT/target/strongswan-macos/stage-$arch
    rm -rf "$stage"
    ARCH=$arch DESTDIR=$stage sh third_party/strongswan/build-macos.sh /opt/gatelinkvpn | tail -1
    echo "$SOURCES" > "$stage/sources.sha256"
done
