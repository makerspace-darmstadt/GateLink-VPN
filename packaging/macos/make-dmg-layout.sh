#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Make what the disk image's window looks like: packaging/macos/dmg/background.tiff (drawn by
# dmg/background.swift) and packaging/macos/dmg/DS_Store (window size, icon places, the background), which
# packaging/macos/dmg.sh copies into every disk image. Both results are in the repository; run this only after
# the drawing or the layout changed. Run from the repository root:
#
#     sh packaging/macos/make-dmg-layout.sh
#
# Needs the Xcode command line tools (swift) and Finder: it mounts a scratch disk image named like the real one
# and has Finder arrange its window, so macOS may ask once whether this terminal may control Finder. No disk
# named "FG IPsec Client" may be mounted while it runs.
set -eu
ROOT=$(pwd)
D=$ROOT/packaging/macos/dmg
[ -f "$D/background.swift" ] || { echo "run from the repository root" >&2; exit 1; }
NAME="FG IPsec Client"
[ ! -e "/Volumes/$NAME" ] || { echo "eject the disk \"$NAME\" first" >&2; exit 1; }
WORK=$ROOT/target/dmg-layout
rm -rf "$WORK"; mkdir -p "$WORK"

echo "== background"
swiftc -O -o "$WORK/background" "$D/background.swift"
"$WORK/background" 1 "$WORK/background.png"
"$WORK/background" 2 "$WORK/background@2x.png"
# one file with both sizes: Finder takes the sharp one on a Retina display
tiffutil -cathidpicheck "$WORK/background.png" "$WORK/background@2x.png" -out "$D/background.tiff" 2>/dev/null

echo "== layout"
hdiutil create -quiet -size 16m -fs HFS+ -volname "$NAME" "$WORK/scratch.dmg"
hdiutil attach -quiet -noautoopen "$WORK/scratch.dmg"
V="/Volumes/$NAME"
trap 'hdiutil detach -quiet "$V" 2>/dev/null || true' EXIT
# stand-ins with the names of what the real image holds
mkdir "$V/$NAME.app" "$V/.background"
ln -s /Applications "$V/Applications"
cp "$D/background.tiff" "$V/.background/background.tiff"
# the window: 640 x 400 for the picture, plus the title bar
osascript <<SCRIPT
tell application "Finder"
    tell disk "$NAME"
        open
        set current view of container window to icon view
        set toolbar visible of container window to false
        set statusbar visible of container window to false
        set pathbar visible of container window to false
        set bounds of container window to {200, 120, 840, 548}
        set opts to icon view options of container window
        set arrangement of opts to not arranged
        set icon size of opts to 128
        set text size of opts to 12
        set label position of opts to bottom
        set background picture of opts to file ".background:background.tiff"
        set position of item "$NAME.app" of container window to {170, 180}
        set position of item "Applications" of container window to {470, 180}
        update without registering applications
        delay 2
        close
    end tell
end tell
SCRIPT
sync
# Finder writes the file a moment after the window closed
n=0
until [ -s "$V/.DS_Store" ] || [ $n -ge 20 ]; do sleep 0.5; n=$((n + 1)); done
[ -s "$V/.DS_Store" ] || { echo "Finder wrote no .DS_Store" >&2; exit 1; }
cp "$V/.DS_Store" "$D/DS_Store"
ls -l "$D/background.tiff" "$D/DS_Store"
