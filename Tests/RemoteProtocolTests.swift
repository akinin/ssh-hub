import Foundation

final class FrameCheck: @unchecked Sendable {
    private let lock = NSLock()
    private let zrle: Bool
    private let expected: [(width: Int, height: Int, pixels: Data)]
    private var received = 0
    private var samples: [VNCStatistics] = []
    private var clipboardMessages: [String] = []

    init(zrle: Bool) {
        self.zrle = zrle
        let a: [UInt8] = [3, 2, 1, 0], b: [UInt8] = [6, 5, 4, 0]
        let c: [UInt8] = [9, 8, 7, 0], d: [UInt8] = [12, 11, 10, 0]
        var frames = [(width: 2, height: 2, pixels: Data(a + b + c + d))]
        if zrle {
            frames.append((2, 2, Data(d + [255, 128, 64, 0] + c + a)))
            // A partial response to the outstanding request follows DesktopSize.
            var resized = Data(count: 65 * 4 * 4)
            resized.replaceSubrange(0..<8, with: a + [255, 128, 64, 0])
            resized.replaceSubrange(260..<268, with: c + a)
            resized.replaceSubrange((resized.count - 4)..<resized.count, with: a)
            frames.append((65, 4, resized))
            // The full response has two tiles, then overlapping moves.
            func row(_ color: [UInt8], _ edge: [UInt8]) -> [[UInt8]] {
                Array(repeating: color, count: 64) + [edge]
            }
            let rows = [row(a, b), row(c, d), row(b, a), row(d, c)]
            frames.append((65, 4, Data(rows.joined().joined())))
            let shiftedRight = [b, b] + Array(repeating: a, count: 63)
            let shiftedLeft = Array(repeating: c, count: 63) + [d, d]
            let horizontal = [shiftedRight, shiftedLeft, rows[2], rows[3]]
            frames.append((65, 4, Data(horizontal.joined().joined())))
            var vertical = [shiftedRight, shiftedRight, shiftedLeft, rows[2]]
            for (index, edge) in [d, a, c, c].enumerated() { vertical[index][64] = edge }
            frames.append((65, 4, Data(vertical.joined().joined())))
            var gradient = Data(capacity: 1920 * 480 * 4)
            for band in UInt8(0)..<60 {
                var row = Data(capacity: 1920 * 4)
                for x in 0..<1920 {
                    row.append(contentsOf: [UInt8(truncatingIfNeeded: x), UInt8(x >> 8), band, 0])
                }
                for _ in 0..<8 { gradient.append(row) }
            }
            frames.append((1920, 480, gradient))
        }
        expected = frames
    }

    func verify(_ width: Int, _ height: Int, _ pixels: Data) {
        lock.lock(); defer { lock.unlock() }
        guard received < expected.count else { fatalError("Unexpected extra VNC frame") }
        let frame = expected[received]
        guard width == frame.width, height == frame.height, pixels == frame.pixels else {
            fatalError("VNC frame \(received + 1) dimensions or BGRX pixels differ")
        }
        received += 1
    }

    func record(_ sample: VNCStatistics) {
        lock.lock(); defer { lock.unlock() }
        guard sample.receivedBytes > (samples.last?.receivedBytes ?? 0) else { fatalError("VNC byte counter stalled") }
        guard sample.lastFrame != nil else { fatalError("Missing VNC frame timing") }
        samples.append(sample)
    }

    func clipboardReply(to text: String) -> String {
        lock.lock(); defer { lock.unlock() }
        clipboardMessages.append(text)
        if !zrle { return "Résumé\r\nmañana" }
        return clipboardMessages.count == 1 ? "Ответ\rс Mac" : "Проверка"
    }

    func verifySession() {
        lock.lock(); defer { lock.unlock() }
        guard received == expected.count, let first = samples.first, first.framesPerSecond == 1 else {
            fatalError("Expected one frame for the first update and all VNC frames to arrive")
        }
        if zrle {
            guard samples.map(\.encoding) == ["ZRLE", "ZRLE + CopyRect + Raw", "ZRLE + CopyRect + Raw",
                                              "CopyRect", "ZRLE", "CopyRect", "CopyRect", "CopyRect", "CopyRect",
                                              "ZRLE", "ZRLE", "ZRLE"] else {
                fatalError("Unexpected VNC encoding history")
            }
            guard samples[0].lastFrame?.rectangles == 2, samples[1].lastFrame?.rectangles == 3,
                  samples[2].lastFrame?.rectangles == 3, samples[3].lastFrame?.rectangles == 1 else {
                fatalError("VNC rectangle counter must only change on completed pixel updates")
            }
            let total = samples[samples.count - 3].receivedBytes
            let report = "Принято байт\n\(total)"
            guard clipboardMessages == [report, "Café"],
                  samples.last?.receivedBytes == total + UInt64(report.utf8.count + 8 + 4 + 8) else {
                fatalError("VNC wire byte count, UTF-8 clipboard or Latin-1 fallback differs")
            }
        } else {
            // 65 handshake + 32 Raw + 16 ServerCutText + 4 empty update + 1 Bell.
            guard samples.map(\.encoding) == ["Raw", "Raw", "Raw", "Raw"],
                  samples.map(\.receivedBytes) == [97, 113, 117, 118],
                  clipboardMessages == ["Café\nété"] else {
                fatalError("VNC Raw byte count or Latin-1 clipboard differs")
            }
        }
    }
}

private final class VNCBenchmark: @unchecked Sendable {
    private let lock = NSLock()
    private var times: [TimeInterval] = []
    // Keep the last frame alive, like the displayed image in DesktopSession.
    private var previous = Data()

    func record(_ width: Int, _ height: Int, _ pixels: Data) {
        lock.lock(); defer { lock.unlock() }
        let count = times.count
        guard width == 1920, height == 480, pixels.count == width * height * 4,
              Int(pixels[0]) == count % 32, count == 0 || Int(previous[0]) == (count - 1) % 32 else {
            fatalError("Missing, mutated or out-of-order VNC benchmark frame")
        }
        previous = pixels
        times.append(ProcessInfo.processInfo.systemUptime)
    }

    func report(expected: Int, phases: [Int]) {
        lock.lock(); defer { lock.unlock() }
        guard expected > 1, times.count == expected * phases.count else { fatalError("Incomplete VNC benchmark") }
        for (index, rects) in phases.enumerated() {
            let first = index * expected
            let duration = times[first + expected - 1] - times[first]
            guard duration > 0 else { fatalError("Invalid benchmark duration") }
            print(String(format: "Decoded %d full 1920×480 ZRLE frames (%d rects/frame): %.2f FPS",
                         expected, rects, Double(expected - 1) / duration))
        }
    }
}

private final class PrefetchCheck: @unchecked Sendable {
    // Both callbacks and the final check run in sequence in the receive loop.
    var frames = 0
    var latest: VNCStatistics?
}

@main struct RemoteProtocolTests {
    static func check(_ value: Bool, _ label: String) { if !value { fatalError(label) } }
    static func main() async throws {
        let args = CommandLine.arguments
        if args.count > 1, args[1] == "--vnc-prefetch" {
            let client = VNCConnection(host: "127.0.0.1", port: UInt16(args[2])!)
            client.setViewOnly(true)
            let state = PrefetchCheck()
            do {
                try await client.run(password: "fixture-secret", statistics: { sample in
                    if let frame = sample.lastFrame {
                        check(frame.rectangles == 1, "Server identity counted as a pixel rectangle")
                        state.latest = sample
                        if state.frames == 6 { client.setPrefetch(false) }
                    }
                }) { w, h, pixels in
                    check(w == 64 && h == 64 && pixels[0] == state.frames, "Unexpected prefetched frame")
                    state.frames += 1
                }
            } catch VNCTransportError.connectionClosed {
                check(args[3] != "invalid" && state.frames == 6, "Missing VNC frames")
                check(state.latest?.prefetchedRequests == (args[3] == "lib" ? 1 : nil), "Unexpected prefetch count")
            } catch ConfigError.message(let message) {
                check(args[3] == "invalid" && message.contains("ServerIdentity"), "Unexpected VNC error")
            }
            print("PASS VNC prefetch", args[3])
            return
        }
        if args.count > 1, args[1] == "--vnc-benchmark" {
            let client = VNCConnection(host: "127.0.0.1", port: UInt16(args[2])!)
            let benchmark = VNCBenchmark()
            do {
                try await client.run(password: "fixture-secret") { benchmark.record($0, $1, $2) }
            } catch VNCTransportError.connectionClosed { }
            benchmark.report(expected: Int(args[3])!, phases: args.count > 4 ? args.dropFirst(4).map { Int($0)! } : [1])
            return
        }
        if args.count > 1, args[1] == "--vnc-oversized-clipboard" {
            let client = VNCConnection(host: "127.0.0.1", port: UInt16(args[2])!)
            do {
                try await client.run(password: "fixture-secret", clipboard: { _ in fatalError("Oversized VNC text accepted") }) {
                    _, _, _ in fatalError("Unexpected VNC frame")
                }
                fatalError("Expected oversized VNC clipboard rejection")
            } catch is ConfigError { }
            print("PASS VNC oversized clipboard rejected before payload read")
            return
        }
        if args.count > 1, ["--vnc", "--vnc-zrle"].contains(args[1]) {
            let zrle = args[1] == "--vnc-zrle", frames = FrameCheck(zrle: zrle)
            let client = VNCConnection(host: "127.0.0.1", port: UInt16(args[2])!)
            client.setViewOnly(zrle)
            do {
                try await client.run(password: "fixture-secret", statistics: { frames.record($0) }, clipboard: { text in
                    do { try client.sendClipboard(frames.clipboardReply(to: text), utf8: zrle) }
                    catch { fatalError("VNC clipboard reply failed") }
                }, clipboardUTF8: zrle) { w, h, data in
                    frames.verify(w, h, data)
                    client.pointer(x: 1, y: 1, buttons: 1)
                    client.key(0x01000416, down: true)
                    client.key(0x01000416, down: false)
                    if zrle {
                        do {
                            try client.sendClipboard("fixture")
                            fatalError("Clipboard sent in view-only mode")
                        } catch is ConfigError { } catch { fatalError("Unexpected view-only error") }
                        if w == 1920 { client.setViewOnly(false) }
                    }
                }
                fatalError("Expected VNC transport EOF")
            } catch VNCTransportError.connectionClosed { }
            frames.verifySession()
            print(zrle ? "PASS VNC early requests, continuous ZRLE, overlapping CopyRect, Raw, DesktopSize, timing, view-only and UTF-8"
                       : "PASS VNC Raw frame/authentication/input, statistics and Latin-1")
            return
        }
        if args.count > 1, args[1] == "--files" {
            let kind = RecordKind(rawValue: args[2])!, port = args[3]
            var record = LocalConnectionRecord(); record.kind = kind; record.title = "Fixture"; record.host = "127.0.0.1"; record.user = "fixture"; record.port = port; record.website = "http://127.0.0.1:" + port + "/dav/"; record.transport = ConnectionSettings()
            if args.count > 4 { record.transport?.certificateAuthority = args[4] }
            let entry = record.entry(config: URL(fileURLWithPath: "/tmp/fixture-config"), privateConfig: URL(fileURLWithPath: "/tmp/fixture-private")), client = RemoteFilesClient(entry: entry,password: "fixture-secret")
            let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString); try FileManager.default.createDirectory(at: root,withIntermediateDirectories: true); defer { try? FileManager.default.removeItem(at: root) }
            let source = root.appendingPathComponent("source.bin"), target = root.appendingPathComponent("target.bin")
            let payload = Data((0..<1_100_013).map { UInt8(truncatingIfNeeded: $0) }); try payload.write(to: source)
            let folder = "/Папка ' $()", first = folder + "/данные ' $.bin", second = folder + "/копия.bin"
            try await client.mkdir(folder)
            let listing = try await client.list("/"); check(listing.contains(where: { $0.name == String(folder.dropFirst()) && $0.directory }), "remote mkdir and Unicode listing")
            try await client.upload(source,path: first)
            do { try await client.upload(source,path: first); fatalError("overwrite accepted") } catch {}
            try await client.download(first,to: target); check(try Data(contentsOf: target) == payload, "exact binary transfer")
            try await client.rename(first,to: second)
            let renamed = try await client.list(folder); check(renamed.contains(where: { $0.name == "копия.bin" }), "rename listed")
            try await client.remove(second,directory: false); try await client.remove(folder,directory: true)
            do { _ = try await RemoteFilesClient(entry: entry,password: "wrong-fixture").list("/"); fatalError("wrong password accepted") } catch {}
            if kind == .ftps { var untrusted = entry; untrusted.transport?.certificateAuthority = ""; do { _ = try await RemoteFilesClient(entry: untrusted,password: "fixture-secret").list("/"); fatalError("untrusted TLS accepted") } catch {} }
            print("PASS \(kind.rawValue) list/create/upload/download/rename/delete/auth/TLS"); return
        }
        if args.count > 1, args[1] == "--telnet" {
            let entry = SSHAlias(name: "Fixture",source: URL(fileURLWithPath: "/tmp/fixture"),line: 0,options: [SSHOption(key: "HostName",value: "127.0.0.1"), SSHOption(key: "Port",value: args[2])],recordKind: .telnet)
            let launch = try ConnectionLaunch.console(entry,config: entry.source,resolve: { _ in args[3] })
            let result = try await CommandTask().run(launch.executable,launch.arguments,input: Data("fixture-input\r\n".utf8))
            check(String(decoding: result,as: UTF8.self).contains("fixture-output"), "Telnet I/O"); print("PASS Telnet"); return
        }
        let root = URL(fileURLWithPath: "/tmp/fixture")
        for kind in RecordKind.allCases {
            var record = LocalConnectionRecord(); record.kind = kind; record.title = "Fixture"; record.host = "host.example"; record.user = "fixture"; record.port = kind.defaultPort; record.website = "https://example.com/panel/"; record.transport = ConnectionSettings(); record.transport?.container = "fixture-pod"
            if kind == .serial { record.serial = SerialSettings(); record.serial?.device = "/dev/cu.fixture" }
            if kind.isStream { record.website = kind.rawValue + "://camera.example/stream" }
            check(record.validation == nil, "valid new record " + kind.rawValue)
            let bytes = try JSONEncoder().encode(record), decoded = try JSONDecoder().decode(LocalConnectionRecord.self,from: bytes)
            check(record == decoded, "record persistence " + kind.rawValue)
            if kind != .serial {
                let entry = record.entry(config: root,privateConfig: root), exported = TransferAlias(entry,group: "",favorite: false,appearance: ConnectionAppearance(name: "Fixture"))
                let transfer = try AliasTransfer.decode(AliasTransfer(aliases: [exported]).encode()); check(transfer.aliases[0].transport == record.transport, "transport export " + kind.rawValue)
                if kind.isStream {
                    check(transfer.aliases[0].website == record.website && transfer.aliases[0].recordKind == kind, "stream URL and protocol survive export")
                }
            }
        }
        var record = LocalConnectionRecord(); record.kind = .docker; record.title = "Fixture"; record.transport = ConnectionSettings(); record.transport?.container = "-bad"; check(record.validation != nil,"CLI option injection rejected")
        record.transport?.container = "fixture;$(touch nope)"; let entry = record.entry(config: root,privateConfig: root)
        let launch = try ConnectionLaunch.console(entry,config: root,resolve: { "/fixture/" + $0 }); check(launch.arguments == ["exec","-it","fixture;$(touch nope)","/bin/sh"],"container remains one argv value, no shell")
        let mlsd = try RemoteFileCodec.mlsd(Data("type=cdir; .\r\ntype=dir;size=0; Папка\r\ntype=file;size=42; файл $().txt\r\n".utf8)); check(mlsd.count == 2 && mlsd[0].directory && mlsd[1].size == 42,"MLSD facts and names")
        do { _ = try RemoteFileCodec.mlsd(Data("type=file; ../escape\r\n".utf8)); fatalError("MLSD traversal accepted") } catch {}
        let dav = Data("<d:multistatus xmlns:d='DAV:'><d:response><d:href>/dav/file%20one</d:href><d:propstat><d:prop><d:getcontentlength>12</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>https://other.example/dav/secret</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response></d:multistatus>".utf8)
        let parsed = try WebDAVListing(base: URL(string: "https://example.com/dav/")!).parse(dav); check(parsed.count == 1 && parsed[0].name == "file one" && parsed[0].size == 12,"WebDAV URI decode and origin isolation")
        let secret = try DesktopWire.challenge(Data(0..<16),password: "fixture-secret"); check(secret.count == 16,"DES challenge response length")
        let task = CommandTask(); let pending = Task { try await task.run("/bin/sleep",["30"]) }; try await Task.sleep(nanoseconds: 100_000_000); let cancelledAt = Date(); pending.cancel()
        do { _ = try await pending.value; fatalError("cancel accepted") } catch {}
        check(Date().timeIntervalSince(cancelledAt) < 3, "running process cancellation is bounded")
        print("PASS new record compatibility/export/validation, launch argument boundaries, MLSD/WebDAV isolation and cancellation")
    }
}
