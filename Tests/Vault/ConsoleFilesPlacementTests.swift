import XCTest
@testable import SSHHub

final class ConsoleFilesPlacementTests: XCTestCase {
    func testResponsiveAndExplicitPositions() {
        XCTAssertTrue(ConsoleFilesPlacement.automatic.usesColumns(width: 1000))
        XCTAssertFalse(ConsoleFilesPlacement.automatic.usesColumns(width: 780))
        XCTAssertTrue(ConsoleFilesPlacement.right.usesColumns(width: 780))
        XCTAssertFalse(ConsoleFilesPlacement.right.usesColumns(width: 420))
        XCTAssertFalse(ConsoleFilesPlacement.bottom.usesColumns(width: 1600))
        XCTAssertNotEqual(ConsoleFilesPlacement.preferenceKey(profile: HubProfiles.homeID), ConsoleFilesPlacement.preferenceKey(profile: HubProfiles.workID))
    }

    func testBothPanesStayUsableAsDividerIsDragged() {
        for (columns, length, minimumTerminal, minimumFiles) in [(true, CGFloat(880), CGFloat(340), CGFloat(330)), (false, 540, 100, 210)] {
            for fraction in [-1, 0.15, 0.5, 0.85, 2, .nan] {
                let size = ConsoleFilesPlacement.terminalExtent(length: length, fraction: fraction, columns: columns)
                XCTAssertGreaterThanOrEqual(size, minimumTerminal)
                XCTAssertGreaterThanOrEqual(length - WorkspaceDividerGeometry.thickness - size, minimumFiles)
            }
        }
        XCTAssertEqual(ConsoleFilesPlacement.terminalExtent(length: 0, fraction: 0.5, columns: false), 0)
        let small = ConsoleFilesPlacement.terminalExtent(length: 200, fraction: 0.5, columns: false)
        XCTAssertGreaterThan(small, 0); XCTAssertLessThan(small, 194)
    }
}


extension MandatoryVaultTests {
    @MainActor func testConsoleFilesPlacementIsStoredPerProfileInUnlockedVault() async throws {
        try await fixture { root in
            let file = root.appendingPathComponent("owned.sqlite3"), config = root.appendingPathComponent("config")
            let vault = VaultWorkspace(config: config, file: file)
            let password = "owned-fixture-master-password"
            try vault.createEmpty(password: password)
            let home = ConsoleFilesPlacement.preferenceKey(profile: HubProfiles.homeID)
            let work = ConsoleFilesPlacement.preferenceKey(profile: HubProfiles.workID)
            HubPreferences.shared.set(ConsoleFilesPlacement.bottom.rawValue, forKey: home)
            XCTAssertNil(HubPreferences.shared.string(forKey: work))
            HubPreferences.shared.set(ConsoleFilesPlacement.right.rawValue, forKey: work)
            XCTAssertFalse(VaultBuiltinSnapshot.includes("preferences/" + home), "Pane placement stays local like the workspace layout")
            vault.lock(); XCTAssertNil(HubPreferences.shared.string(forKey: home))
            try vault.open(password)
            XCTAssertEqual(HubPreferences.shared.string(forKey: home), "bottom")
            XCTAssertEqual(HubPreferences.shared.string(forKey: work), "right")
            vault.lock()
        }
    }
}
