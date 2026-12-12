import AppKit
import XCTest
@testable import SSHHub

final class VNCScreenshotTests: XCTestCase {
    private func frame() throws -> CGImage {
        // Two BGRX rows with different spare bytes, as received by DesktopSession.
        let pixels = Data([0, 0, 255, 0,  0, 255, 0, 255,  255, 0, 0, 0,
                           255, 0, 0, 23,  0, 0, 0, 0,  255, 255, 255, 0])
        let provider = try XCTUnwrap(CGDataProvider(data: pixels as CFData))
        return try XCTUnwrap(CGImage(width: 3, height: 2, bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: 12,
                                     space: CGColorSpaceCreateDeviceRGB(),
                                     bitmapInfo: .byteOrder32Little.union(CGBitmapInfo(rawValue: CGImageAlphaInfo.noneSkipFirst.rawValue)),
                                     provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent))
    }

    @MainActor func testPNGPreservesRemotePixelsAndPrivatePermissions() async throws {
        let data = try await VNCScreenshot.png(frame())
        XCTAssertEqual(Array(data.prefix(8)), [137, 80, 78, 71, 13, 10, 26, 10])
        let bitmap = try XCTUnwrap(NSBitmapImageRep(data: data))
        XCTAssertEqual(bitmap.pixelsWide, 3)
        XCTAssertEqual(bitmap.pixelsHigh, 2)
        let top = try XCTUnwrap(bitmap.colorAt(x: 0, y: 0)?.usingColorSpace(.deviceRGB))
        let bottom = try XCTUnwrap(bitmap.colorAt(x: 0, y: 1)?.usingColorSpace(.deviceRGB))
        XCTAssertGreaterThan(top.redComponent, 0.9)
        XCTAssertGreaterThan(bottom.blueComponent, 0.9)
        XCTAssertEqual(top.alphaComponent, 1)

        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("screen.png")
        try await VNCScreenshot.write(data, to: target)
        XCTAssertEqual(try Data(contentsOf: target), data)
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: target.path)[.posixPermissions] as? Int, 0o600)
        let link = directory.appendingPathComponent("link.png")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        do {
            try await VNCScreenshot.write(Data(), to: link)
            XCTFail("A symlink must not be accepted as a screenshot destination")
        } catch ConfigError.message { }
        XCTAssertEqual(try Data(contentsOf: target), data)
    }

    func testCancelledSaveLeavesExistingFileAlone() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("existing.png")
        let original = Data([1, 2, 3])
        try original.write(to: target)
        let save = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            try await VNCScreenshot.write(Data([4]), to: target)
        }
        do {
            try await save.value
            XCTFail("A cancelled save must not overwrite an existing screenshot")
        } catch is CancellationError { }
        XCTAssertEqual(try Data(contentsOf: target), original)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["existing.png"])
    }

    @MainActor func testScreenshotRequiresConnectedVNCFrameAndClearsOnStop() throws {
        let config = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let entry = SSHAlias(name: "fixture", source: config, line: 1, recordKind: .vnc)
        let session = DesktopSession(entry: entry, config: config)
        session.connected = true
        XCTAssertFalse(session.canSaveVNCScreenshot)
        session.image = try frame()
        XCTAssertTrue(session.canSaveVNCScreenshot)
        session.stop()
        XCTAssertNil(session.image)
        XCTAssertFalse(session.canSaveVNCScreenshot)
        session.image = try frame()
        XCTAssertFalse(session.canSaveVNCScreenshot)
    }
}
