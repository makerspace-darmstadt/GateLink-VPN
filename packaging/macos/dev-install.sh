#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Install the helper daemon from this source tree, for development. Not how the app will be installed: the
# release registers a signed helper from inside the app bundle.
#
#     sh third_party/openssl/build-macos.sh             (optional for development, needed for a release)
#     DESTDIR=$PWD/target/strongswan-macos/stage sh third_party/strongswan/build-macos.sh /opt/gatelinkvpn
#     cargo build -p gatelinkvpn
#     sudo sh packaging/macos/dev-install.sh            (sudo sh packaging/macos/dev-install.sh remove)
#
# Installs strongSwan to /opt/gatelinkvpn, the helper to /Library/PrivilegedHelperTools and its LaunchDaemon.
# A development build checks callers by user only (no code signature), and its strongSwan loads OpenSSL from
# the directory it was built against (target/openssl-macos/<arch> or Homebrew's), which the user can write: fine
# on a developer's Mac, not for anyone else's.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LABEL=de.makerspace-darmstadt.gatelinkvpn.helper
HELPER=/Library/PrivilegedHelperTools/$LABEL
PLIST=/Library/LaunchDaemons/$LABEL.plist
STAGE=$ROOT/target/strongswan-macos/stage/opt/gatelinkvpn
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

launchctl bootout "system/$LABEL" 2>/dev/null || true
if [ "${1:-}" = remove ]; then
    rm -rf /opt/gatelinkvpn "$HELPER" "$PLIST" /var/run/gatelinkvpn /var/run/gatelinkvpn.sock
    echo "removed"
    exit 0
fi
[ -x "$STAGE/libexec/ipsec/charon" ] || { echo "build strongSwan first (see the top of this file)"; exit 1; }
[ -x "$ROOT/target/debug/gatelinkvpn" ] || { echo "build the app first: cargo build -p gatelinkvpn"; exit 1; }

rm -rf /opt/gatelinkvpn
mkdir -p /opt/gatelinkvpn /Library/PrivilegedHelperTools
cp -R "$STAGE/" /opt/gatelinkvpn/
chown -R root:wheel /opt/gatelinkvpn
chmod -R go-w /opt/gatelinkvpn
install -o root -g wheel -m 755 "$ROOT/target/debug/gatelinkvpn" "$HELPER"
install -o root -g wheel -m 644 "$ROOT/packaging/macos/$LABEL.plist" "$PLIST"
launchctl bootstrap system "$PLIST"
echo "installed; the helper starts when the app connects. Its log: /var/log/gatelinkvpn-helper.log"
ls -l /var/run/gatelinkvpn.sock
