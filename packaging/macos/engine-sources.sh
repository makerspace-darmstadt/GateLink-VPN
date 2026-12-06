#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Print one checksum over everything the macOS engine is built from: our strongSwan patches and plugins and the
# two build scripts. build-engine.sh stores it with what it built; bundle.sh compares, so an app is never
# bundled with an engine older than its sources. Run from the repository root.
set -eu
{
    find third_party/strongswan/patches third_party/strongswan/plugins -type f | LC_ALL=C sort
    echo third_party/strongswan/build-macos.sh
    echo third_party/openssl/build-macos.sh
} | while read -r f; do shasum -a 256 "$f"; done | shasum -a 256 | cut -d' ' -f1
