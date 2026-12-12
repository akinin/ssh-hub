import XCTest
import Network
@testable import SSHHub

final class VNCSessionTests: XCTestCase {
    func testRetryAfterFrameOnlyForBrokenTransportAndBackOffUntilStable() {
        var policy = VNCReconnectPolicy()
        let closed = VNCTransportError.connectionClosed
        XCTAssertNil(policy.nextDelay(after: closed, now: 0))
        policy.didReceiveFrame(now: 1)
        XCTAssertNil(policy.nextDelay(after: ConfigError.message("Отклонён пароль"), now: 2))
        XCTAssertNil(policy.nextDelay(after: CancellationError(), now: 2))
        XCTAssertEqual(policy.nextDelay(after: closed, now: 3), 1)
        XCTAssertTrue(policy.pending)
        XCTAssertEqual(policy.nextDelay(after: NWError.posix(.ECONNREFUSED), now: 4), 2)
        policy.didReceiveFrame(now: 6)
        XCTAssertFalse(policy.pending)
        XCTAssertEqual(policy.nextDelay(after: closed, now: 8), 4)
        XCTAssertEqual(policy.nextDelay(after: closed, now: 12), 8)
        XCTAssertEqual(policy.nextDelay(after: VNCTransportError.connectionTimedOut, now: 35), 16)
        XCTAssertNil(policy.nextDelay(after: closed, now: 51))
        policy.didReceiveFrame(now: 52)
        XCTAssertEqual(policy.nextDelay(after: closed, now: 90), 1)
    }

    func testIdleDisplayRetainsEncodingAndTotalOnly() throws {
        let meter = VNCTelemetry()
        XCTAssertNil(meter.snapshot())
        meter.record(VNCStatistics(encoding: "ZRLE", framesPerSecond: 7, bytesPerSecond: 123, receivedBytes: 532), now: 4)
        XCTAssertEqual(meter.snapshot(now: 4.5)?.framesPerSecond, 7)
        let idle = try XCTUnwrap(meter.snapshot(now: 6))
        XCTAssertEqual(idle.framesPerSecond, 0)
        XCTAssertEqual(idle.bytesPerSecond, 0)
        XCTAssertEqual(idle.receivedBytes, 532)
        XCTAssertEqual(idle.encoding, "ZRLE")
    }

    @MainActor func testRouteCannotFallBackToDirectOnMissingForward() throws {
        var entry = SSHAlias(name: "fixture", source: URL(fileURLWithPath: "/tmp/vnc-test"), line: 1,
                             options: [SSHOption(key: "HostName", value: "desktop.example"),
                                       SSHOption(key: "Port", value: "5900")], recordKind: .vnc)
        entry.transport = ConnectionSettings()
        XCTAssertEqual(try DesktopSession.vncTarget(entry, tunnelPort: 0).host, "desktop.example")
        entry.transport?.tunnel = RecordTunnelSettings(sshID: "test")
        XCTAssertThrowsError(try DesktopSession.vncTarget(entry, tunnelPort: 0))
        XCTAssertThrowsError(try DesktopSession.vncTarget(entry, tunnelPort: 65536))
        XCTAssertEqual(try DesktopSession.vncTarget(entry, tunnelPort: 1234).host, "127.0.0.1")
        entry.transport?.tunnel = nil
        entry.transport?.wireGuardID = UUID()
        XCTAssertThrowsError(try DesktopSession.vncTarget(entry, tunnelPort: 1234))
        entry.networkForwardPort = 9999
        XCTAssertEqual(try DesktopSession.vncTarget(entry, tunnelPort: 0).port, 9999)
    }

    @MainActor func testDefaultsAndPerRecordOptions() throws {
        let file = URL(fileURLWithPath: "/tmp/vnc-fixture")
        var entry = SSHAlias(name: "fixture", source: file, line: 1, recordKind: .vnc)
        let old = DesktopSession(entry: entry, config: file)
        XCTAssertTrue(old.autoReconnect)
        XCTAssertFalse(old.viewOnly)
        var settings = ConnectionSettings()
        settings.vncViewOnly = true
        settings.vncAutoReconnect = false
        settings.vncClipboardUTF8 = true
        entry.transport = try JSONDecoder().decode(ConnectionSettings.self, from: JSONEncoder().encode(settings))
        let session = DesktopSession(entry: entry, config: file)
        XCTAssertTrue(session.viewOnly)
        XCTAssertFalse(session.autoReconnect)
        XCTAssertTrue(session.entry.transport?.vncClipboardUTF8 == true)
        session.setViewOnly(false)
        XCTAssertFalse(session.viewOnly)
        XCTAssertTrue(entry.transport?.vncViewOnly == true)
    }
}
