// SPDX-License-Identifier: GPL-3.0-or-later
// Draws the background of the disk image's window: background.swift <scale> <png>
// The window is 640 x 400 points; the app's icon sits at (170, 180) and the Applications folder at (470, 180),
// measured from the top left, both 128 points large (make-dmg-layout.sh puts them there).
import AppKit

let W: CGFloat = 640, H: CGFloat = 400
let appX: CGFloat = 170, folderX: CGFloat = 470, iconY: CGFloat = 180, icon: CGFloat = 128

let a = CommandLine.arguments
guard a.count == 3, let scale = Int(a[1]),
      let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(W) * scale, pixelsHigh: Int(H) * scale,
                                 bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                 colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)
else { FileHandle.standardError.write("usage: background <scale> <png>\n".data(using: .utf8)!); exit(1) }
// in points, before the context is made: it then draws <scale> pixels for each
rep.size = NSSize(width: W, height: H)
let ctx = NSGraphicsContext(bitmapImageRep: rep)!
NSGraphicsContext.current = ctx

func rgb(_ hex: Int, _ alpha: CGFloat = 1) -> NSColor {
    NSColor(deviceRed: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255,
            blue: CGFloat(hex & 0xff) / 255, alpha: alpha)
}
/// A y coordinate given from the top, as Finder counts, in AppKit's from the bottom.
func top(_ y: CGFloat) -> CGFloat { H - y }

// the night-blue ground, a little lighter towards the top
NSGradient(starting: rgb(0x0e1a33), ending: rgb(0x1a3566))!.draw(in: NSRect(x: 0, y: 0, width: W, height: H), angle: 90)

// the app icon's arches, large and faint, rising from the bottom edge
for (i, r) in [150, 215, 280, 345].enumerated() {
    let arch = NSBezierPath()
    let r = CGFloat(r)
    arch.move(to: NSPoint(x: W / 2 - r, y: 0))
    arch.line(to: NSPoint(x: W / 2 - r, y: 40))
    arch.appendArc(withCenter: NSPoint(x: W / 2, y: 40), radius: r, startAngle: 180, endAngle: 0, clockwise: true)
    arch.line(to: NSPoint(x: W / 2 + r, y: 0))
    arch.lineWidth = 22
    rgb(0xffffff, 0.035 - CGFloat(i) * 0.006).setStroke()
    arch.stroke()
}

// where the two icons stand: a soft plate under each
for x in [appX, folderX] {
    // around the icon (116 to 244 from the top) and its name below
    let plate = NSBezierPath(roundedRect: NSRect(x: x - 96, y: top(284), width: 192, height: 190),
                             xRadius: 30, yRadius: 30)
    rgb(0xffffff, 0.055).setFill()
    plate.fill()
    plate.lineWidth = 1
    rgb(0xffffff, 0.16).setStroke()
    plate.stroke()
    // behind the name Finder writes under the icon, which is black or white depending on the system's
    // appearance: a tone both can be read on
    let label = NSBezierPath(roundedRect: NSRect(x: x - 80, y: top(272), width: 160, height: 26),
                             xRadius: 13, yRadius: 13)
    rgb(0x5f7fc4).setFill()
    label.fill()
}

// from the app to the folder
let from = appX + 112, to = folderX - 112, y = top(iconY)
let line = NSBezierPath()
line.move(to: NSPoint(x: from, y: y))
line.line(to: NSPoint(x: to - 10, y: y))
line.lineWidth = 2.5
line.lineCapStyle = .round
line.setLineDash([1, 9], count: 2, phase: 0)
rgb(0x8fb4ff).setStroke()
line.stroke()
let head = NSBezierPath()
head.move(to: NSPoint(x: to - 14, y: y + 9))
head.line(to: NSPoint(x: to, y: y))
head.line(to: NSPoint(x: to - 14, y: y - 9))
head.lineWidth = 2.5
head.lineCapStyle = .round
head.lineJoinStyle = .round
head.stroke()

func write(_ text: String, size: CGFloat, weight: NSFont.Weight, colour: NSColor, centre: CGFloat?, x: CGFloat = 0,
           fromTop: CGFloat, spacing: CGFloat = 0) {
    let s = NSAttributedString(string: text, attributes: [
        .font: NSFont.systemFont(ofSize: size, weight: weight), .foregroundColor: colour, .kern: spacing,
    ])
    let w = s.size().width
    s.draw(at: NSPoint(x: centre.map { $0 - w / 2 } ?? x, y: top(fromTop) - s.size().height))
}
write("FG IPsec Client", size: 22, weight: .semibold, colour: rgb(0xffffff), centre: nil, x: 32, fromTop: 26)
write("VPN FOR FORTIGATE IPSEC", size: 9.5, weight: .medium, colour: rgb(0x8fb4ff), centre: nil, x: 33, fromTop: 56,
      spacing: 1.6)
write("DRAG TO INSTALL", size: 9.5, weight: .semibold, colour: rgb(0xc9dbff), centre: (from + to) / 2,
      fromTop: iconY - 30, spacing: 1.6)
write("Then open it from your Applications folder. macOS asks once to allow its helper.", size: 11,
      weight: .regular, colour: rgb(0xffffff, 0.55), centre: W / 2, fromTop: 352)

ctx.flushGraphics()
try rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: a[2]))
