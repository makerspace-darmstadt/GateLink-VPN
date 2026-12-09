#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Make packaging/windows/gatelinkvpn.ico from the app's icon (crates/gui/assets/gatelinkvpn-256.png): the sizes Windows
# asks for, each stored as PNG. The result is in the repository; run this only after the drawing changed.
# Run from the repository root, on macOS (sips resizes).
set -eu
ROOT=$(pwd)
SRC=$ROOT/crates/gui/assets/gatelinkvpn-256.png
[ -f "$SRC" ] || { echo "run from the repository root" >&2; exit 1; }
WORK=$ROOT/target/icon-windows
rm -rf "$WORK"; mkdir -p "$WORK"
for size in 16 24 32 48 64 256; do
    sips -z $size $size "$SRC" --out "$WORK/$size.png" >/dev/null
done
python3 - "$WORK" "$ROOT/packaging/windows/gatelinkvpn.ico" <<'PY'
import struct, sys
work, out = sys.argv[1], sys.argv[2]
sizes = [16, 24, 32, 48, 64, 256]
images = [open(f"{work}/{s}.png", "rb").read() for s in sizes]
offset = 6 + 16 * len(sizes)
head, body = struct.pack("<HHH", 0, 1, len(sizes)), b""
for s, img in zip(sizes, images):
    # width and height 0 mean 256; 32 bits per pixel
    head += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(img), offset + len(body))
    body += img
open(out, "wb").write(head + body)
PY
ls -l "$ROOT/packaging/windows/gatelinkvpn.ico"
