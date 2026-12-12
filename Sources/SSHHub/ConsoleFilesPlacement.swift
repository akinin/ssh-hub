import Foundation

enum ConsoleFilesPlacement: String, CaseIterable {
    case automatic, right, bottom

    var title: String {
        switch self {
        case .automatic: return "Автоматически"
        case .right: return "Справа"
        case .bottom: return "Снизу"
        }
    }

    static func preferenceKey(profile: UUID) -> String { "workspaceConsoleFilesPlacement.v1." + profile.uuidString }

    func usesColumns(width: CGFloat) -> Bool {
        switch self {
        case .automatic: return width >= 860
        // A very narrow detached window or a split workspace pane cannot fit both views.
        // The preference remains unchanged when we temporarily stack them.
        case .right: return width >= 680
        case .bottom: return false
        }
    }

    static func terminalExtent(length: CGFloat, fraction: Double, columns: Bool) -> CGFloat {
        let usable = max(0, length.isFinite ? length - WorkspaceDividerGeometry.thickness : 0)
        let minimumTerminal: CGFloat = columns ? 340 : 100
        let minimumFiles: CGFloat = columns ? 330 : 210
        guard usable >= minimumTerminal + minimumFiles else { return usable * minimumTerminal / (minimumTerminal + minimumFiles) }
        return min(usable - minimumFiles, max(minimumTerminal, usable * WorkspaceDividerGeometry.clampedFraction(fraction)))
    }
}
