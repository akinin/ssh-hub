import XCTest
@testable import SSHHub

final class VNCProtocolTests: XCTestCase {
    func testPrefetchOnlyAfterSustainedWaitBoundZrleFrames() {
        var window = VNCRequestWindow()
        func next(wait: UInt64 = 80, transfer: UInt64 = 5, bytes: UInt64 = 100_000, zrle: Bool = true) -> Bool {
            let start = wait * 1_000_000
            let cost = VNCFrameTiming(waitingSince: 0, started: start, requested: start,
                                      completed: start + transfer * 1_000_000, decoding: 0, rectangles: 3)
            return window.record(cost, bytes: bytes, zrle: zrle)
        }
        for _ in 1...4 { XCTAssertFalse(next()) }
        XCTAssertTrue(next())
        XCTAssertFalse(next(wait: 10))
        XCTAssertFalse(next(transfer: 40))
        for _ in 1...4 { XCTAssertFalse(next()) }
        XCTAssertFalse(next(bytes: 120))
        for _ in 1...4 { XCTAssertFalse(next()) }
        XCTAssertFalse(next(zrle: false))
        for _ in 1...4 { XCTAssertFalse(next()) }
        XCTAssertFalse(next(wait: 900))
        XCTAssertFalse(next())
    }

    func testFrameTimingsSeparateWaitingFromReceivingAndDecoding() {
        var meter = VNCStatisticsMeter()
        let timing = VNCFrameTiming(waitingSince: 45_000_000, started: 85_000_000,
                                    requested: 85_250_000, completed: 132_500_000,
                                    decoding: 2_500_000, rectangles: 30)
        let frame = meter.sample(encodings: [.zrle, .copyRect], timing: timing, at: 132_500_000)
        XCTAssertEqual(frame.lastFrame?.waitMS, 40)
        XCTAssertEqual(frame.lastFrame?.receiveMS, 45)
        XCTAssertEqual(frame.lastFrame?.decodeMS, 2.5)
        XCTAssertEqual(frame.lastFrame?.rectangles, 30)
        XCTAssertEqual(frame.lastFrame?.requestDelayMS, 0.25)
        let clipboard = meter.sample(encodings: [], at: 140_000_000)
        XCTAssertEqual(clipboard.lastFrame?.decodeMS, 2.5)
        XCTAssertEqual(clipboard.framesPerSecond, 1)
        let telemetry = VNCTelemetry()
        telemetry.record(clipboard, now: 1)
        XCTAssertNil(telemetry.snapshot(now: 3)?.lastFrame)
    }

    func testCountsWireBytesAndOnlyCompletedPixelUpdatesInTheLastSecond() {
        var meter = VNCStatisticsMeter()
        meter.record(bytes: 65, at: 0)
        let handshake = meter.sample(encodings: [], at: 0)
        XCTAssertEqual(handshake.framesPerSecond, 0)
        XCTAssertEqual(handshake.receivedBytes, 65)
        XCTAssertEqual(handshake.encoding, "—")

        meter.record(bytes: 17, at: 100_000_000)
        meter.record(bytes: 33, at: 150_000_000)
        let mixed = meter.sample(encodings: [.raw, .copyRect, .zrle], at: 150_000_000)
        XCTAssertEqual(mixed.encoding, "ZRLE + CopyRect + Raw")
        XCTAssertEqual(mixed.framesPerSecond, 1)
        XCTAssertEqual(mixed.bytesPerSecond, 115)

        meter.record(bytes: 16, at: 200_000_000)
        let resize = meter.sample(encodings: [], at: 200_000_000)
        XCTAssertEqual(resize.encoding, mixed.encoding)
        XCTAssertEqual(resize.framesPerSecond, 1)
        meter.record(bytes: 24, at: 300_000_000)
        let copy = meter.sample(encodings: [.copyRect], at: 300_000_000)
        XCTAssertEqual(copy.encoding, "CopyRect")
        XCTAssertEqual(copy.framesPerSecond, 2)

        let recent = meter.sample(encodings: [], at: 1_100_000_000)
        XCTAssertEqual(recent.framesPerSecond, 1)
        XCTAssertEqual(recent.bytesPerSecond, 40)
        XCTAssertEqual(recent.receivedBytes, 155)
        let idle = meter.sample(encodings: [], at: 5_000_000_000)
        XCTAssertEqual(idle.framesPerSecond, 0)
        XCTAssertEqual(idle.bytesPerSecond, 0)
        XCTAssertEqual(idle.receivedBytes, 155)
        XCTAssertEqual(idle.encoding, "CopyRect")
    }

    func testClassicClipboardIsStrictLatin1WithLF() throws {
        let message = try DesktopWire.clientCutText("é\r\nñ\rÿ\n")
        XCTAssertEqual(message, Data([6, 0, 0, 0, 0, 0, 0, 6, 233, 10, 241, 10, 255, 10]))
        XCTAssertEqual(try DesktopWire.clientCutText(""), Data([6, 0, 0, 0, 0, 0, 0, 0]))
        XCTAssertThrowsError(try DesktopWire.clientCutText("Иван"))
        XCTAssertThrowsError(try DesktopWire.clientCutText("€"))
        let allBytes = Data(UInt8.min...UInt8.max)
        XCTAssertEqual(DesktopWire.serverCutText(allBytes).unicodeScalars.map(\.value), (0...255).map { UInt32($0) })
    }

    func testUTF8IsExplicitAndInvalidInputFallsBackToLatin1() throws {
        let ambiguous = Data([0xc3, 0xa9])
        XCTAssertEqual(DesktopWire.serverCutText(ambiguous), "\u{c3}\u{a9}")
        XCTAssertEqual(DesktopWire.serverCutText(ambiguous, utf8: true), "é")
        XCTAssertEqual(DesktopWire.serverCutText(Data([0xe9]), utf8: true), "é")
        let text = "Текст\n🗂"
        let packet = try DesktopWire.clientCutText(text, utf8: true)
        XCTAssertEqual(DesktopWire.u32(packet, 4), UInt32(text.utf8.count))
        XCTAssertEqual(packet.dropFirst(8), Data(text.utf8))
        XCTAssertEqual(DesktopWire.serverCutText(packet.dropFirst(8), utf8: true), text)
    }

    func testClipboardLimitUsesEncodedBytesAndNeverTruncates() throws {
        let latin = String(repeating: "é", count: 1_000_000)
        XCTAssertEqual(try DesktopWire.clientCutText(latin).count, 1_000_008)
        XCTAssertThrowsError(try DesktopWire.clientCutText(latin + "a"))
        let utf8 = String(repeating: "Я", count: 500_000)
        XCTAssertEqual(try DesktopWire.clientCutText(utf8, utf8: true).count, 1_000_008)
        XCTAssertThrowsError(try DesktopWire.clientCutText(utf8 + "Я", utf8: true))
    }
}
