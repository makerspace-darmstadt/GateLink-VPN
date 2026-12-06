#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Install the helper daemon from this source tree, for development. Not how the app will be installed: the
# release registers a signed helper from inside the app bundle.
#
#     sh third_party/openssl/build-macos.sh             (optional for development, needed for a release)
#     DESTDIR=$PWD/target/strongswan-macos/stage sh third_party/strongswan/build-macos.sh /opt/fgipsec
#     cargo build -p fgipsec
#     sudo sh packaging/macos/dev-install.sh            (sudo sh packaging/macos/dev-install.sh remove)
#
# Installs strongSwan to /opt/fgipsec, the helper to /Library/PrivilegedHelperTools and its LaunchDaemon.
# A development build checks callers by user only (no code signature), and its strongSwan loads OpenSSL from
# the directory it was built against (target/openssl-macos/<arch> or Homebrew's), which the user can write: fine
# on a developer's Mac, not for anyone else's.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LABEL=org.fgipsec.helper
HELPER=/Library/PrivilegedHelperTools/$LABEL
PLIST=/Library/LaunchDaemons/$LABEL.plist
STAGE=$ROOT/target/strongswan-macos/stage/opt/fgipsec
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

launchctl bootout "system/$LABEL" 2>/dev/null || true
if [ "${1:-}" = remove ]; then
    rm -rf /opt/fgipsec "$HELPER" "$PLIST" /var/run/fgipsec /var/run/fgipsec.sock
    echo "removed"
    exit 0
fi
[ -x "$STAGE/libexec/ipsec/charon" ] || { echo "build strongSwan first (see the top of this file)"; exit 1; }
[ -x "$ROOT/target/debug/fgipsec" ] || { echo "build the app first: cargo build -p fgipsec"; exit 1; }

rm -rf /opt/fgipsec
mkdir -p /opt/fgipsec /Library/PrivilegedHelperTools
cp -R "$STAGE/" /opt/fgipsec/
chown -R root:wheel /opt/fgipsec
chmod -R go-w /opt/fgipsec
install -o root -g wheel -m 755 "$ROOT/target/debug/fgipsec" "$HELPER"
install -o root -g wheel -m 644 "$ROOT/packaging/macos/$LABEL.plist" "$PLIST"
launchctl bootstrap system "$PLIST"
echo "installed; the helper starts when the app connects. Its log: /var/log/fgipsec-helper.log"
ls -l /var/run/fgipsec.sock
