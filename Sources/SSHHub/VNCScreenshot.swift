import Darwin
import Foundation
import ImageIO
import UniformTypeIdentifiers

enum VNCScreenshot {
    // ImageIO compresses the original framebuffer off the main actor.
    static func png(_ frame: CGImage) async throws -> Data {
        try Task.checkCancellation()
        let data = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(data, UTType.png.identifier as CFString, 1, nil) else {
            throw ConfigError.message("Не удалось создать изображение PNG.")
        }
        CGImageDestinationAddImage(destination, frame, nil)
        guard CGImageDestinationFinalize(destination) else {
            throw ConfigError.message("Не удалось закодировать снимок в PNG.")
        }
        return data as Data
    }

    // Keep write and fsync off the UI actor, including on network volumes.
    static func write(_ data: Data, to url: URL) async throws {
        try Task.checkCancellation()
        var info = stat()
        if lstat(url.path, &info) == 0, info.st_mode & S_IFMT != S_IFREG {
            throw ConfigError.message("Выбери обычный файл для снимка.")
        }
        // Create with mode 0600 before exposing the image at the chosen path.
        let stage = url.deletingLastPathComponent().appendingPathComponent(".vnc-" + UUID().uuidString)
        try PrivateMaterialFile.write(data, to: stage)
        do {
            try Task.checkCancellation()
            guard rename(stage.path, url.path) == 0 else {
                throw ConfigError.message("Не удалось сохранить снимок в выбранной папке.")
            }
        } catch {
            try? FileManager.default.removeItem(at: stage)
            throw error
        }
    }
}
