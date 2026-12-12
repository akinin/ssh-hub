import XCTest
@testable import SSHHub

final class SFTPModelTests: XCTestCase {
    @MainActor func testFailedAttemptsKeepLocalFilesAndShowRetryState() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("sftp-model-" + UUID().uuidString)
        let nested = root.appendingPathComponent("каталог")
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = nested.appendingPathComponent("local.txt")
        try Data("fixture".utf8).write(to: file)
        let config = root.appendingPathComponent("config")
        let entry = SSHAlias(name: "fixture", source: config, line: 1)
        var attempts = 0
        let model = SFTPModel(entry: entry, config: config) {
            attempts += 1
            throw ConfigError.message("Синтетическая ошибка подготовки \(attempts)")
        }
        model.restore(path: nil, localPath: root.path)
        XCTAssertEqual(model.phase, .idle)
        model.startIfNeeded()
        XCTAssertEqual(attempts, 0, "Restoring a workspace must not start a connection")

        model.connect()
        XCTAssertEqual(model.phase, .failedToConnect)
        XCTAssertEqual(model.error, "Синтетическая ошибка подготовки 1")
        XCTAssertFalse(model.busy)
        XCTAssertFalse(model.connected)
        model.navigateLocal(nested)
        XCTAssertEqual(model.localEntries.map(\.url.lastPathComponent), ["local.txt"])

        model.connect()
        XCTAssertEqual(attempts, 2)
        XCTAssertEqual(model.phase, .failedToConnect)
        XCTAssertEqual(model.error, "Синтетическая ошибка подготовки 2")
        model.upload([file])
        XCTAssertTrue(model.pending.isEmpty)
        model.disconnect()
        XCTAssertEqual(model.phase.title, "SFTP отключён")
        XCTAssertNil(model.error)
        XCTAssertEqual(model.localPath, nested)
        XCTAssertEqual(model.localEntries.map(\.url.lastPathComponent), ["local.txt"])
    }
}
