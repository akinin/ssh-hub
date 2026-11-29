import AppKit
import CoreText

enum HubWordmark {
    static let sidebarWidth: CGFloat = 74
    static let sidebarHeight: CGFloat = 27
    private static let green = CGColor(srgbRed: 53.0 / 255, green: 214.0 / 255, blue: 107.0 / 255, alpha: 1)
    private static let typeface = NSFont.systemFont(ofSize: 100, weight: .black)

    static func sidebarImage(isDark: Bool) -> NSImage {
        let foreground = CGColor(gray: isDark ? 1 : 0.03, alpha: 1)
        return NSImage(size: NSSize(width: sidebarWidth, height: sidebarHeight), flipped: false) { rect in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            draw(in: rect.insetBy(dx: 0, dy: 3), foreground: foreground, context: context)
            return true
        }
    }

    private static func draw(in rect: CGRect, foreground: CGColor, context: CGContext) {
        let scale = min(rect.width / 280, rect.height / 76)
        context.saveGState()
        defer { context.restoreGState() }
        context.translateBy(x: rect.midX - 140 * scale, y: rect.midY - 38 * scale)
        context.scaleBy(x: scale, y: scale)

        let badge = CGRect(x: 132, y: 0, width: 148, height: 76)
        context.setFillColor(green)
        context.addPath(CGPath(roundedRect: badge, cornerWidth: 11, cornerHeight: 11, transform: nil))
        context.fillPath()
        drawText("ssh", color: foreground,
                 in: CGRect(x: 0, y: 9, width: 128, height: 60), context: context)
        drawText("hub", color: CGColor(gray: 0.03, alpha: 1),
                 in: CGRect(x: 140, y: 9, width: 132, height: 58), context: context)
    }

    static func drawDockMark(in rect: CGRect, context: CGContext) {
        let scale = min(rect.width / 152, rect.height / 100)
        context.saveGState()
        defer { context.restoreGState() }
        context.translateBy(x: rect.midX - 76 * scale, y: rect.midY - 50 * scale)
        context.scaleBy(x: scale, y: scale)

        let badge = CGRect(x: 68, y: 0, width: 84, height: 100)
        context.setFillColor(green)
        context.addPath(CGPath(roundedRect: badge, cornerWidth: 16, cornerHeight: 16, transform: nil))
        context.fillPath()
        drawText("s", color: CGColor(gray: 1, alpha: 1),
                 in: CGRect(x: 0, y: 10, width: 64, height: 70), context: context)
        drawText("h", color: CGColor(gray: 0, alpha: 1),
                 in: CGRect(x: 80, y: 10, width: 61, height: 80), context: context)
    }

    private static func drawText(_ text: String, color: CGColor, in rect: CGRect, context: CGContext) {
        let line = CTLineCreateWithAttributedString(NSAttributedString(string: text, attributes: [
            NSAttributedString.Key(rawValue: kCTFontAttributeName as String): typeface,
            NSAttributedString.Key(rawValue: kCTForegroundColorAttributeName as String): color
        ]))
        let bounds = CTLineGetBoundsWithOptions(line, .useGlyphPathBounds)
        context.saveGState()
        defer { context.restoreGState() }
        context.translateBy(x: rect.minX, y: rect.minY)
        context.scaleBy(x: rect.width / bounds.width, y: rect.height / bounds.height)
        context.textMatrix = .identity
        context.textPosition = CGPoint(x: -bounds.minX, y: -bounds.minY)
        CTLineDraw(line, context)
    }
}
