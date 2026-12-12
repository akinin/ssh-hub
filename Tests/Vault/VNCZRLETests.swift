import XCTest
@testable import SSHHub

final class VNCZRLETests: XCTestCase {
    func testSetEncodingsWithoutZlibKeepsRawCopyRectAndResize() {
        let expected = Data([2, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0, 255, 255, 255, 33])
        XCTAssertEqual(DesktopWire.setEncodings(zrle: false), expected)
    }

    // zlib header, one non-final stored DEFLATE block, then an empty Z_SYNC_FLUSH block.
    private func packet(_ bytes: [UInt8]) -> Data {
        let low = UInt8(truncatingIfNeeded: bytes.count), high = UInt8(bytes.count >> 8)
        var data = Data([0x78, 0x01, 0, low, high, ~low, ~high])
        data.append(contentsOf: bytes)
        data.append(contentsOf: [0, 0, 0, 255, 255])
        return data
    }

    private func decode(_ payload: Data, width: Int = 1, height: Int = 1) throws -> Data {
        let decoder = try XCTUnwrap(VNCZRLEDecoder())
        var pixels = Data(repeating: 0xff, count: width * height * 4)
        try decoder.decode(payload, x: 0, y: 0, width: width, height: height,
                           screenWidth: width, screenHeight: height, pixels: &pixels)
        return pixels
    }

    private func palette(_ size: UInt8) -> [UInt8] { (0..<size).flatMap { [$0, 22, 33] } }
    private func bgrx(_ indices: [UInt8]) -> Data { Data(indices.flatMap { [$0, 22, 33, 0] }) }

    func testRawExpandsThreeBytePixelsInRowOrder() throws {
        let raw = packet([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])
        XCTAssertEqual(try decode(raw, width: 2, height: 2),
                       Data([1, 2, 3, 0, 4, 5, 6, 0, 7, 8, 9, 0, 10, 11, 12, 0]))
    }

    func testRawPixelSpanningAnInflateBufferBoundary() throws {
        // The 32 KiB boundary falls in the middle of a CPIXEL in the third tile.
        let tile: [UInt8] = [0] + (0..<4096).flatMap { _ in [7, 22, 33] }
        let pixels = try decode(packet(tile + tile + tile), width: 192, height: 64)
        XCTAssertEqual(pixels, bgrx(Array(repeating: 7, count: 192 * 64)))
    }

    func testRawPixelAcrossDeflateBlocksWithNoPaddingAtEnd() throws {
        let bgr = (0..<18).map { UInt8($0) }
        let bytes: [UInt8] = [0] + bgr
        let expected = Data((0..<6).flatMap { Array(bgr[($0 * 3)..<($0 * 3 + 3)]) + [0] })
        for split in 1..<bytes.count {
            // End one stored block in the middle of any BGR triple. The
            // decoder must not load a fourth byte beyond this block.
            let first = packet(Array(bytes.prefix(split))).dropLast(5)
            let second = packet(Array(bytes.dropFirst(split))).dropFirst(2)
            let payload = Data(first) + Data(second)
            XCTAssertEqual(try decode(payload, width: 3, height: 2), expected)
        }
    }

    func testSolidTilesAtOffsetWithPartialRightAndBottomEdges() throws {
        let decoder = try XCTUnwrap(VNCZRLEDecoder())
        let tiles = packet([1, 1, 22, 33, 1, 2, 22, 33, 1, 3, 22, 33, 1, 4, 22, 33])
        var pixels = Data(repeating: 0xff, count: 67 * 68 * 4)
        var expected = pixels
        let row = bgrx(Array(repeating: 1, count: 64) + [2])
        for y in 2..<66 {
            let start = (y * 67 + 1) * 4
            expected.replaceSubrange(start..<(start + row.count), with: row)
        }
        let last = (66 * 67 + 1) * 4
        expected.replaceSubrange(last..<(last + row.count), with: bgrx(Array(repeating: 3, count: 64) + [4]))
        try decoder.decode(tiles, x: 1, y: 2, width: 65, height: 65,
                           screenWidth: 67, screenHeight: 68, pixels: &pixels)
        XCTAssertEqual(pixels, expected)
    }

    func testPackedPalettesReadHighBitsFirstAndSkipPaddingOnEachRow() throws {
        // Three pixels per row. Set unused bits to one so reading padding would change the next row.
        let cases: [(UInt8, [UInt8], [UInt8])] = [
            (2, [0b11011111, 0b10111111], [1, 1, 0, 1, 0, 1]),
            (3, [0b10010011, 0b01001011], [2, 1, 0, 1, 0, 2]),
            (4, [0b11010011, 0b01001111], [3, 1, 0, 1, 0, 3]),
            (5, [0x41, 0x0f, 0x10, 0x4f], [4, 1, 0, 1, 0, 4]),
            (16, [0xf1, 0x0f, 0x10, 0xff], [15, 1, 0, 1, 0, 15])
        ]
        for (size, rows, expected) in cases {
            let packed = packet([size] + palette(size) + rows)
            XCTAssertEqual(try decode(packed, width: 3, height: 2), bgrx(expected), "palette \(size)")
        }
    }

    func testPlainAndPaletteRunsCrossRowsAndAccumulateLengthBytes() throws {
        let plain = packet([128, 0, 22, 33, 0, 1, 22, 33, 255, 255, 0])
        XCTAssertEqual(try decode(plain, width: 32, height: 16), bgrx([0] + Array(repeating: 1, count: 511)))
        let indexed = packet([130] + palette(2) + [0x81, 255, 0, 0, 0x81, 254])
        let expected = Array<UInt8>(repeating: 1, count: 256) + [0] + Array(repeating: 1, count: 255)
        XCTAssertEqual(try decode(indexed, width: 32, height: 16), bgrx(expected))
    }

    func testHighestIndexForEachPaletteSizeInASinglePixelTile() throws {
        for size in UInt8(2)...127 {
            let last = size - 1
            let indexed = packet([128 + size] + palette(size) + [last])
            XCTAssertEqual(try decode(indexed), bgrx([last]), "RLE palette \(size)")
            if size <= 16 {
                let shift = size == 2 ? 7 : size <= 4 ? 6 : 4
                let packed = packet([size] + palette(size) + [last << shift])
                XCTAssertEqual(try decode(packed), bgrx([last]), "packed palette \(size)")
            }
        }
    }

    func testRejectsReservedModesAndPaletteReuseEvenAfterAPaletteTile() {
        for mode in UInt8(17)...126 {
            XCTAssertThrowsError(try decode(packet([mode] + palette(mode) + [0])), "mode \(mode)")
        }
        let first = [2] + palette(2) + Array(repeating: 0, count: 8)
        for mode: UInt8 in [127, 129] {
            XCTAssertThrowsError(try decode(packet(first + [mode, 0]), width: 65), "mode \(mode)")
        }
    }

    func testRejectsBadIndicesLengthsAndIncompleteOrExtraTileData() {
        let invalid: [[UInt8]] = [
            [], [0, 1, 2], [1, 1, 2], [1, 1, 2, 3, 4], [2] + palette(2),
            [3] + palette(3) + [0xc0], [5] + palette(5) + [0x50],
            [130] + palette(2) + [2], [130] + palette(2) + [0x80],
            [130] + palette(2) + [0x81, 1], [128, 1, 2, 3, 1], [128, 1, 2, 3, 255]
        ]
        for tile in invalid {
            XCTAssertThrowsError(try decode(packet(tile)), "tile \(tile)")
        }
        XCTAssertThrowsError(try decode(packet([130] + palette(2) + [0x82, 1]), width: 2))
        XCTAssertThrowsError(try decode(packet([1, 1, 2, 3]), width: 65))
    }

    func testRejectsCorruptOrExcessiveZlibData() {
        XCTAssertThrowsError(try decode(Data()))
        XCTAssertThrowsError(try decode(Data([1, 2, 3, 4])))
        XCTAssertThrowsError(try decode(packet([1, 2, 3, 4]).prefix(10)))
        XCTAssertThrowsError(try decode(packet([1, 2, 3, 4]).dropLast())) // Truncated flush, complete pixels.
        XCTAssertThrowsError(try decode(packet([1, 2, 3, 4]).dropLast()))
        XCTAssertThrowsError(try decode(packet([1, 2, 3, 4]) + Data([0x07]))) // Reserved DEFLATE block type.
        // 8 KiB of zeros compressed with Z_SYNC_FLUSH, for a single pixel.
        let oversized = Data([120, 156, 236, 193, 1, 13, 0, 0, 0, 194, 160, 247, 79, 109, 14, 55,
                              160, 0, 0, 0, 0, 0, 0, 0, 128, 119, 3, 0, 0, 255, 255])
        XCTAssertThrowsError(try decode(oversized))
    }

    func testRejectsInvalidGeometryAndFramebufferSizeWithoutIntegerOverflow() throws {
        let solid = packet([1, 1, 2, 3])
        func reject(x: Int = 0, y: Int = 0, width: Int = 1, height: Int = 1,
                    screenWidth: Int = 2, screenHeight: Int = 2, bytes: Int = 16, line: UInt = #line) throws {
            let decoder = try XCTUnwrap(VNCZRLEDecoder())
            var pixels = Data(count: bytes)
            XCTAssertThrowsError(try decoder.decode(solid, x: x, y: y, width: width, height: height,
                                                    screenWidth: screenWidth, screenHeight: screenHeight,
                                                    pixels: &pixels), line: line)
        }
        try reject(x: -1)
        try reject(y: -1)
        try reject(width: 0)
        try reject(height: 0)
        try reject(x: 1, width: 2)
        try reject(y: 1, height: 2)
        try reject(x: .max)
        try reject(y: .max)
        try reject(x: 1, width: .max)
        try reject(y: 1, height: .max)
        try reject(screenWidth: .max)
        try reject(screenHeight: .max)
        try reject(bytes: 15)
        try reject(bytes: 17)
    }
}
