import Foundation
import ImageIO
import UniformTypeIdentifiers

enum CloudAvatar {
    static let maxBytes = 128 * 1024
    private static let size = 160

    static func prepare(_ file: URL) throws -> Data {
        guard let length = try file.resourceValues(forKeys: [.fileSizeKey]).fileSize,
              (1...12 * 1024 * 1024).contains(length),
              let image = CGImageSourceCreateWithURL(file as CFURL, [kCGImageSourceShouldCache: false] as CFDictionary),
              let properties = CGImageSourceCopyPropertiesAtIndex(image, 0, nil) as? [CFString: Any],
              let width = properties[kCGImagePropertyPixelWidth] as? Int,
              let height = properties[kCGImagePropertyPixelHeight] as? Int,
              (1...12_000).contains(width), (1...12_000).contains(height),
              let thumbnail = CGImageSourceCreateThumbnailAtIndex(image, 0, [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true,
                kCGImageSourceThumbnailMaxPixelSize: 640
              ] as CFDictionary),
              let space = CGColorSpace(name: CGColorSpace.sRGB),
              let canvas = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8,
                                     bytesPerRow: size * 4, space: space,
                                     bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
        else { throw VaultError.message("Выбери читаемое изображение до 12 МБ.") }

        let edge = CGFloat(size)
        let scale = edge / CGFloat(min(thumbnail.width, thumbnail.height))
        let drawWidth = CGFloat(thumbnail.width) * scale, drawHeight = CGFloat(thumbnail.height) * scale
        canvas.interpolationQuality = .high
        canvas.draw(thumbnail, in: CGRect(x: (edge - drawWidth) / 2, y: (edge - drawHeight) / 2,
                                          width: drawWidth, height: drawHeight))
        let data = NSMutableData()
        guard let cropped = canvas.makeImage(),
              let destination = CGImageDestinationCreateWithData(data, UTType.png.identifier as CFString, 1, nil)
        else { throw VaultError.message("Не удалось подготовить аватар.") }
        CGImageDestinationAddImage(destination, cropped, nil)
        guard CGImageDestinationFinalize(destination), data.length <= maxBytes else {
            throw VaultError.message("Не удалось подготовить аватар.")
        }
        return data as Data
    }

    static func decode(_ encoded: String) -> Data? {
        guard encoded.utf8.count <= (maxBytes + 2) / 3 * 4,
              let data = Data(base64Encoded: encoded), data.count <= maxBytes,
              let image = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary),
              CGImageSourceGetType(image) == UTType.png.identifier as CFString,
              let properties = CGImageSourceCopyPropertiesAtIndex(image, 0, nil) as? [CFString: Any],
              let width = properties[kCGImagePropertyPixelWidth] as? Int,
              let height = properties[kCGImagePropertyPixelHeight] as? Int,
              width == height, (1...size).contains(width) else { return nil }
        return data
    }
}
