#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Make the disk image of the app: the app, a link to the Applications folder to drag it to, and the window
# with its background as packaging/macos/make-dmg-layout.sh arranged it.
#
#     sh packaging/macos/dmg.sh <app> <disk image>
#
# The app's name must be "FG IPsec Client.app" and the image's volume gets that name: the stored layout finds
# the icons and the background by these names. Signing and notarizing the image is the caller's part
# (packaging/macos/bundle.sh).
set -eu
ROOT=$(pwd)
D=$ROOT/packaging/macos/dmg
[ -f "$D/DS_Store" ] || { echo "run from the repository root" >&2; exit 1; }
[ $# -eq 2 ] || { echo "usage: dmg.sh <app> <disk image>" >&2; exit 1; }
APP=$1
DMG=$2
NAME=$(basename "$APP" .app)
STAGE=$ROOT/target/dmg-stage
rm -rf "$STAGE"; mkdir -p "$STAGE/.background"
# ditto keeps the signature and the notarization ticket as they are
ditto "$APP" "$STAGE/$NAME.app"
ln -s /Applications "$STAGE/Applications"
cp "$D/background.tiff" "$STAGE/.background/background.tiff"
cp "$D/DS_Store" "$STAGE/.DS_Store"
rm -f "$DMG"
# HFS+: the layout was made on it, and every macOS the app runs on opens it
hdiutil create -quiet -volname "$NAME" -srcfolder "$STAGE" -fs HFS+ -format UDZO "$DMG"
rm -rf "$STAGE"
