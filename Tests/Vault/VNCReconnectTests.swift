import Network
import XCTest
@testable import SSHHub

final class VNCReconnectTests: XCTestCase {
    @MainActor private func waitFor(_ stage: String, _ condition: () -> Bool) async throws {
        for _ in 0..<250 {
            if condition() { return }
            try await Task.sleep(for: .milliseconds(20))
        }
        throw ConfigError.message("Таймаут VNC · \(stage)")
    }

    @MainActor func testDroppedSessionRecoversOnceAndManualStopCancelsNextRetry() async throws {
        // A temporary RFB 3.3 server. Never resolve a real record or access Keychain.
        let parameters = NWParameters.tcp
        // NWListener.port can be zero when requiredLocalEndpoint supplies the binding.
        let port = try XCTUnwrap(NWEndpoint.Port(rawValue: UInt16(try ConnectionTunnelPort.available())))
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: port)
        let listener = try NWListener(using: parameters)
        var ready = false
        listener.stateUpdateHandler = { state in
            if case .ready = state { Task { @MainActor in ready = true } }
        }
        var clients = [NWConnection]()
        listener.newConnectionHandler = { connection in
            Task { @MainActor in
                clients.append(connection)
                connection.start(queue: .main)
                let width = clients.count
                var server = Data("RFB 003.003\n".utf8) + DesktopWire.be32(1)
                server += DesktopWire.be16(width) + DesktopWire.be16(1)
                server += Data([32,24,0,1, 0,255,0,255,0,255,16,8,0,0,0,0]) + DesktopWire.be32(0)
                server += Data([0,0,0,1, 0,0,0,0]) + DesktopWire.be16(width) + DesktopWire.be16(1)
                server += DesktopWire.be32(0) + Data(repeating: 0, count: 4 * width)
                connection.send(content: server, completion: .contentProcessed { _ in })
            }
        }
        listener.start(queue: .main)
        defer { listener.cancel(); clients.forEach { $0.cancel() } }
        try await waitFor("listener") { ready }
        let config = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let entry = SSHAlias(name: "VNC fixture", source: config, line: 1,
                             options: [SSHOption(key: "HostName", value: "127.0.0.1"),
                                       SSHOption(key: "Port", value: String(port.rawValue))], recordKind: .vnc)
        SSHPasswordStore.installSharedCredentials(hasPassword: { _, _ in true }, password: { _, _ in .value("") }, preparedEntry: nil)
        defer { SSHPasswordStore.installSharedCredentials(hasPassword: nil, password: nil, preparedEntry: nil) }
        let page = ConnectionPageSession(entry: entry, config: config, restored: true)
        let session = try XCTUnwrap(page.desktop)
        defer { print("Local RFB: \(clients.count) connections · \(session.status)"); page.stop() }
        session.setViewOnly(true)
        session.vncPrefetch = false
        session.vncScale = .percent150
        page.start()
        try await waitFor("first frame") { session.image?.width == 1 }
        clients[0].cancel()
        try await waitFor("disconnected") { !session.connected && session.starting && session.image == nil }
        try await waitFor("recovered frame") { session.connected && session.image?.width == 2 }
        XCTAssertTrue(session.viewOnly)
        XCTAssertFalse(session.vncPrefetch)
        XCTAssertEqual(session.vncScale, .percent150)
        clients[1].cancel()
        try await waitFor("waiting for second retry") { !session.connected && session.starting }
        page.stop()
        try await Task.sleep(for: .milliseconds(2300))
        XCTAssertEqual(clients.count, 2)
        XCTAssertFalse(session.starting)
        XCTAssertNil(session.image)
    }
}
