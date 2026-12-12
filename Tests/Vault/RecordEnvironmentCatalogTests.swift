import XCTest
@testable import SSHHub

extension MandatoryVaultTests {
    @MainActor func testCustomEnvironmentsSurviveLockAndStayInTheirDatabase() async throws {
        try await fixture { root in
            let config = root.appendingPathComponent("config")
            let vault = VaultWorkspace(config: config, file: root.appendingPathComponent("first.sqlite3"))
            let session = HubSession(vault: vault)
            let password = "owned-environment-test-password"
            try vault.createEmpty(password: password); session.start()
            let store = try XCTUnwrap(session.store)
            let label = try RecordEnvironment.makeCustom(badge: "ДЦ-2", title: "Второй дата-центр", color: .teal)
            XCTAssertEqual(store.availableRecordEnvironments, RecordEnvironment.presets)
            try store.createRecordEnvironment(label)
            XCTAssertTrue(store.availableRecordEnvironments.contains(label))
            let duplicate = try RecordEnvironment.makeCustom(badge: "дц-2", title: "", color: .pink)
            XCTAssertThrowsError(try store.createRecordEnvironment(duplicate))
            XCTAssertThrowsError(try store.createRecordEnvironment(.production))
            XCTAssertEqual(store.customRecordEnvironments, [label])
            XCTAssertTrue(store.ordered.isEmpty, "Creating a reusable label must not create or edit a record")
            vault.lock()
            XCTAssertTrue(store.availableRecordEnvironments.isEmpty)
            XCTAssertTrue(store.customRecordEnvironments.isEmpty)
            XCTAssertThrowsError(try store.createRecordEnvironment(duplicate))
            for _ in 0..<200 where session.closing { try await Task.sleep(for: .milliseconds(10)) }
            try vault.open(password); session.start()
            XCTAssertEqual(session.store?.customRecordEnvironments, [label])
            vault.lock()

            let other = VaultWorkspace(config: config, file: root.appendingPathComponent("second.sqlite3"))
            try other.createEmpty(password: password); AppAccess.shared.authorizeDatabase()
            let otherStore = AliasStore(configURL: config, openedVault: other)
            XCTAssertEqual(otherStore.availableRecordEnvironments, RecordEnvironment.presets)
            other.lock()
        }
    }

    @MainActor func testCatalogSyncIncludesUnusedLabelsAndImportedAssignments() async throws {
        try await fixture { root in
            let password = "owned-environment-test-password"
            let left = VaultWorkspace(config: root.appendingPathComponent("left/config"), file: root.appendingPathComponent("left.sqlite3"))
            try left.createEmpty(password: password); AppAccess.shared.authorizeDatabase()
            let store = AliasStore(configURL: left.config, openedVault: left)
            let unused = try RecordEnvironment.makeCustom(badge: "АРХИВ", title: "", color: .gray)
            let imported = try RecordEnvironment.makeCustom(badge: "ДЦ-1", title: "Своя площадка", color: .blue)
            try store.createRecordEnvironment(unused)
            XCTAssertTrue(store.addFolder("Площадки", appearance: .init(environment: .init(label: imported))))
            XCTAssertTrue(store.availableRecordEnvironments.contains(imported))
            XCTAssertThrowsError(try store.createRecordEnvironment(imported))
            let source = try left.collect(store)
            let right = VaultWorkspace(config: root.appendingPathComponent("right/config"), file: root.appendingPathComponent("right.sqlite3"))
            try right.createEmpty(password: password)
            let target = AliasStore(configURL: right.config, openedVault: right)
            try right.apply(source, previous: right.collect(target), store: target)
            XCTAssertEqual(target.customRecordEnvironments, [unused])
            XCTAssertTrue(target.availableRecordEnvironments.contains(imported))
            XCTAssertEqual(target.folderEnvironment("Площадки/Стойка"), imported)
            XCTAssertEqual(try right.collect(target), source)
            let bad = VaultBuiltinSnapshot(config: right.config.path, objects: [RecordEnvironmentCatalog.objectName: try PropertyListEncoder().encode([unused, unused])])
            XCTAssertThrowsError(try bad.validate())
            right.lock(); left.lock()
        }
    }
}
