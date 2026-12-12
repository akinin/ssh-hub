import Foundation
import zlib

/// RFC 6143 §§7.7.5–6, for the little-endian 24-bit true color requested by VNCConnection.
/// Owned by one receive loop. An error ends that connection, never restart inflate mid-session.
final class VNCZRLEDecoder {
    // zlib keeps a back-pointer to z_stream, so its address must stay fixed between calls.
    private let stream: UnsafeMutablePointer<z_stream>
    private var scratch = [UInt8](repeating: 0, count: 32 * 1024)
    private var tile = [UInt32](repeating: 0, count: 64 * 64)
    private var palette = [UInt32](repeating: 0, count: 127)

    init?() {
        let pointer = UnsafeMutablePointer<z_stream>.allocate(capacity: 1)
        pointer.initialize(to: z_stream())
        guard inflateInit_(pointer, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else {
            pointer.deinitialize(count: 1)
            pointer.deallocate()
            return nil
        }
        stream = pointer
    }

    deinit {
        inflateEnd(stream)
        stream.deinitialize(count: 1)
        stream.deallocate()
    }

    private static func expandedLimit(width: Int, height: Int) -> Int {
        // Worst case per pixel: a 3-byte color and one length byte (plain RLE).
        // Also allow a subencoding byte and the largest possible palette per tile.
        let tiles = ((width + 63) / 64) * ((height + 63) / 64)
        return width * height * 4 + tiles * (1 + 127 * 3)
    }

    static func compressedLimit(width: Int, height: Int) -> Int {
        guard DesktopWire.validSize(width: width, height: height) else { return 0 }
        // Allow DEFLATE block/flush overhead, even for a very small rectangle.
        return min(34_000_000, 2 * expandedLimit(width: width, height: height) + 1024)
    }

    func decode(_ compressed: Data, x: Int, y: Int, width: Int, height: Int,
                screenWidth: Int, screenHeight: Int, pixels: inout Data) throws {
        guard DesktopWire.validSize(width: screenWidth, height: screenHeight),
              width > 0, height > 0, x >= 0, y >= 0,
              x <= screenWidth - width, y <= screenHeight - height,
              pixels.count == screenWidth * screenHeight * 4,
              !compressed.isEmpty, compressed.count <= Self.compressedLimit(width: width, height: height) else {
            throw ConfigError.message("VNC: неверные размеры прямоугольника ZRLE.")
        }
        let stream = self.stream
        try compressed.withUnsafeBytes { (source: UnsafeRawBufferPointer) in
            stream.pointee.next_in = UnsafeMutablePointer(mutating: source.bindMemory(to: Bytef.self).baseAddress)
            stream.pointee.avail_in = uInt(source.count)
            defer {
                stream.pointee.next_in = nil
                stream.pointee.next_out = nil
            }
            try scratch.withUnsafeMutableBufferPointer { buffer in
                var reader = ZRLEReader(stream: stream, buffer: buffer,
                                        remaining: Self.expandedLimit(width: width, height: height))
                try pixels.withUnsafeMutableBytes { (output: UnsafeMutableRawBufferPointer) in
                    for top in stride(from: 0, to: height, by: 64) {
                        try Task.checkCancellation()
                        let rows = min(64, height - top)
                        for left in stride(from: 0, to: width, by: 64) {
                            let columns = min(64, width - left)
                            try reader.readTile(width: columns, height: rows, tile: &tile, palette: &palette)
                            tile.withUnsafeBytes { bytes in
                                let rowBytes = columns * 4
                                for row in 0..<rows {
                                    let start = ((y + top + row) * screenWidth + x + left) * 4
                                    output[start..<(start + rowBytes)].copyBytes(from: bytes[(row * rowBytes)..<((row + 1) * rowBytes)])
                                }
                            }
                        }
                    }
                }
                try reader.finish()
            }
        }
    }
}

/// Reads only as far as the tile parser needs. Neither the output allocation nor
/// the amount of work is determined by the compression ratio of the input.
private struct ZRLEReader {
    let stream: UnsafeMutablePointer<z_stream>
    let buffer: UnsafeMutableBufferPointer<UInt8>
    var remaining: Int
    var offset = 0
    var count = 0

    private mutating func refill() throws -> Bool {
        // Z_BLOCK reports a block boundary in bit 7 of data_type and the number
        // of unused bits in the low bits. Require a byte-aligned non-final block
        // at the rectangle boundary, including when the last output filled buffer.
        while stream.pointee.avail_in > 0 || stream.pointee.data_type != 128 {
            let capacity = min(buffer.count, remaining + 1)
            stream.pointee.next_out = buffer.baseAddress
            stream.pointee.avail_out = uInt(capacity)
            let status = inflate(stream, Z_BLOCK)
            guard status == Z_OK, stream.pointee.data_type & 64 == 0 else {
                throw ConfigError.message("VNC: повреждён или прерван поток zlib в ZRLE.")
            }
            count = capacity - Int(stream.pointee.avail_out)
            guard count <= remaining else { throw ConfigError.message("VNC: превышен размер распакованного ZRLE.") }
            remaining -= count
            offset = 0
            if count > 0 { return true }
        }
        return false
    }

    mutating func finish() throws {
        guard offset == count, try !refill() else {
            throw ConfigError.message("VNC: лишние данные в прямоугольнике ZRLE.")
        }
    }

    private mutating func byte() throws -> Int {
        if offset == count, try !refill() {
            throw ConfigError.message("VNC: неполная плитка ZRLE.")
        }
        let value = buffer[offset]
        offset += 1
        return Int(value)
    }

    private mutating func color() throws -> UInt32 {
        let blue = try byte(), green = try byte(), red = try byte()
        return UInt32(blue | (green << 8) | (red << 16)).littleEndian
    }

    private mutating func runLength(limit: Int) throws -> Int {
        var length = 1
        while true {
            let part = try byte()
            length += part
            guard length <= limit else { throw ConfigError.message("VNC: серия ZRLE выходит за границы плитки.") }
            if part < 255 { return length }
        }
    }

    mutating func readTile(width: Int, height: Int, tile: inout [UInt32], palette: inout [UInt32]) throws {
        let mode = try byte()
        let size = width * height
        // ZRLE explicitly forbids palette reuse (127 and 129).
        guard mode <= 16 || mode == 128 || mode >= 130 else {
            throw ConfigError.message("VNC: неизвестный формат плитки ZRLE \(mode).")
        }
        let colors = mode & 127
        for index in 0..<colors { palette[index] = try color() }
        switch mode {
        case 0:
            // A 32-bit load expands a BGR triple in one read. Keep its extra
            // byte inside the inflated span, even at the last pixel of a tile.
            let raw = UnsafeRawBufferPointer(buffer)
            var index = 0
            while index < size {
                let contiguous = min(size - index, max(0, count - offset - 1) / 3)
                for i in index..<(index + contiguous) {
                    let word = raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self)
                    tile[i] = word & UInt32(0x00ff_ffff).littleEndian
                    offset += 3
                }
                index += contiguous
                if index < size {
                    // This triple may span two or more inflate blocks.
                    tile[index] = try color()
                    index += 1
                }
            }
        case 1:
            for index in 0..<size { tile[index] = palette[0] }
        case 2...16:
            let bits = colors == 2 ? 1 : (colors <= 4 ? 2 : 4)
            let mask = (1 << bits) - 1
            for row in 0..<height {
                // Every packed row starts at the most significant bit of a new byte.
                var packed = 0
                for column in 0..<width {
                    let shift = (column * bits) % 8
                    if shift == 0 { packed = try byte() }
                    let index = (packed >> (8 - bits - shift)) & mask
                    guard index < colors else { throw ConfigError.message("VNC: неверный индекс палитры ZRLE.") }
                    tile[row * width + column] = palette[index]
                }
            }
        default:
            var position = 0
            while position < size {
                let pixel: UInt32
                let length: Int
                if mode == 128 {
                    pixel = try color()
                    length = try runLength(limit: size - position)
                } else {
                    let token = try byte(), index = token & 127
                    guard index < colors else { throw ConfigError.message("VNC: неверный индекс палитры ZRLE.") }
                    pixel = palette[index]
                    length = token < 128 ? 1 : try runLength(limit: size - position)
                }
                for index in position..<(position + length) { tile[index] = pixel }
                position += length
            }
        }
    }
}
