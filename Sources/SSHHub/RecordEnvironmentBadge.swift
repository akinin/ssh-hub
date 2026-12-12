import AppKit
import SwiftUI

private extension RecordEnvironmentColor {
    var nativeColor: NSColor {
        switch self {
        case .red: return .systemRed
        case .orange: return .systemOrange
        case .yellow: return .systemYellow
        case .green: return .systemGreen
        case .teal: return .systemTeal
        case .blue: return .systemBlue
        case .purple: return .systemPurple
        case .pink: return .systemPink
        case .gray: return .systemGray
        }
    }
}

extension RecordEnvironment {
    var badgeColor: NSColor { color.nativeColor }
    var badgeDescription: String { "Окружение: " + (title == badge ? badge : badge + " · " + title) }
    // Keep an ordinary three-letter label tight, and cap wider scripts in compact tab bars.
    var badgeTextWidth: CGFloat {
        let font = NSFont.monospacedSystemFont(ofSize: 10, weight: .semibold)
        return min(86, ceil((badge as NSString).size(withAttributes: [.font: font]).width))
    }
}

struct RecordEnvironmentBadge: View {
    let environment: RecordEnvironment

    var body: some View {
        let tint = Color(nsColor: environment.badgeColor)
        Text(verbatim: environment.badge)
            .font(.system(size: 10, weight: .semibold, design: .monospaced))
            .lineLimit(1).truncationMode(.tail)
            .frame(width: environment.badgeTextWidth)
            .foregroundStyle(tint)
            .padding(.horizontal, 4).padding(.vertical, 1)
            .background(tint.opacity(0.13), in: RoundedRectangle(cornerRadius: 3))
            .fixedSize()
            .help(environment.badgeDescription)
            .accessibilityLabel(environment.badgeDescription)
    }
}
