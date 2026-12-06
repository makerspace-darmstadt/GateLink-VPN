#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Make packaging/macos/AppIcon.icns from packaging/macos/icon.svg. The result is in the repository; run this
# only after the drawing changed. Run from the repository root; needs the Xcode command line tools (swift).
set -eu
ROOT=$(pwd)
[ -f "$ROOT/packaging/macos/icon.svg" ] || { echo "run from the repository root" >&2; exit 1; }
WORK=$ROOT/target/icon
SET=$WORK/AppIcon.iconset
rm -rf "$WORK"
mkdir -p "$SET"
cat > "$WORK/render.swift" <<'SWIFT'
import AppKit
// render.swift <svg> <pixels> <png>: draw the SVG into a square bitmap with a transparent background
let a = CommandLine.arguments
guard a.count == 4, let px = Int(a[2]), let img = NSImage(contentsOfFile: a[1]),
      let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8,
                                 samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                 colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0),
      let ctx = NSGraphicsContext(bitmapImageRep: rep)
else { FileHandle.standardError.write("cannot render\n".data(using: .utf8)!); exit(1) }
rep.size = NSSize(width: px, height: px)
NSGraphicsContext.current = ctx
ctx.imageInterpolation = .high
img.draw(in: NSRect(x: 0, y: 0, width: px, height: px))
ctx.flushGraphics()
try rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: a[3]))
SWIFT
swiftc -O -o "$WORK/render" "$WORK/render.swift"
for size in 16 32 128 256 512; do
    "$WORK/render" packaging/macos/icon.svg "$size" "$SET/icon_${size}x${size}.png"
    "$WORK/render" packaging/macos/icon.svg "$((size * 2))" "$SET/icon_${size}x${size}@2x.png"
done
iconutil -c icns -o packaging/macos/AppIcon.icns "$SET"
ls -l packaging/macos/AppIcon.icns
