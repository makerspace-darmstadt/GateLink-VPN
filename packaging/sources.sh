#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Put the sources of a release into dist/, to be published next to its packages (the GNU General Public License
# asks for the source to be offered where the binaries are):
#
#     gatelinkvpn-<version>-source.tar.gz   this repository at the commit being released: the app, our changes to
#                                       strongSwan and the scripts that build the packages
#     strongswan-<version>.tar.bz2      the strongSwan release the packages are built from
#     openssl-<version>.tar.gz          the OpenSSL release in the macOS and Windows packages
#
# The Rust libraries are not copied: Cargo.lock in the source archive names each with its version and checksum,
# and cargo fetches exactly those.
# Run from the repository root with everything committed:
#
#     sh packaging/sources.sh
set -eu
ROOT=$(pwd)
[ -f "$ROOT/packaging/sources.sh" ] || { echo "run from the repository root" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "commit your changes first: the archive is made from the last commit" >&2; exit 1; }
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
# the releases the build scripts pin
pinned() { sed -n "s/^$2=//p" "$1" | head -1; }
SW=$(pinned third_party/strongswan/build-macos.sh version)
SW_SHA=$(pinned third_party/strongswan/build-macos.sh sha256)
SSL=$(pinned third_party/openssl/build-macos.sh version)
SSL_SHA=$(pinned third_party/openssl/build-macos.sh sha256)
mkdir -p dist

git archive --format=tar.gz --prefix="gatelinkvpn-$VERSION/" -o "dist/gatelinkvpn-$VERSION-source.tar.gz" HEAD

fetch() { # <file> <url> <sha256>
    [ -f "dist/$1" ] || curl -fsSL -o "dist/$1" "$2"
    echo "$3  dist/$1" | shasum -a 256 -c - >/dev/null || { echo "dist/$1 is not the pinned release" >&2; exit 1; }
}
fetch "strongswan-$SW.tar.bz2" "https://download.strongswan.org/strongswan-$SW.tar.bz2" "$SW_SHA"
fetch "openssl-$SSL.tar.gz" "https://github.com/openssl/openssl/releases/download/openssl-$SSL/openssl-$SSL.tar.gz" "$SSL_SHA"
ls -l "dist/gatelinkvpn-$VERSION-source.tar.gz" "dist/strongswan-$SW.tar.bz2" "dist/openssl-$SSL.tar.gz"
