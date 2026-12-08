import AppKit
import CoreGraphics
import Darwin
import Foundation
import SwiftUI

@MainActor final class StreamSession: ObservableObject {
    let entry: SSHAlias
    @Published private(set) var image: CGImage?
    @Published private(set) var status = ""
    @Published private(set) var running = false
    private let config: URL
    private var playback: Task<Void, Never>?
    private var process: Process?
    private var trustDirectory: URL?
    private var generation = UUID()

    init(entry: SSHAlias, config: URL) {
        self.entry = entry
        self.config = config
    }

    var canOpenExternally: Bool {
        entry.transport?.streamAuthentication != true &&
            NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.colliderli.iina") != nil
    }

    func start() {
        guard !running, !AppAccess.shared.locked else { return }
        guard let kind = entry.recordKind, let address = entry.website, kind.streamURL(address) != nil,
              let target = entry.availabilityEndpoint, entry.transport?.tunnel == nil else {
            status = "Некорректный адрес видеопотока."
            return
        }
        let token = UUID(), access = AppAccess.shared.authorizationRevision
        generation = token
        running = true
        status = "Подключение к видеопотоку…"
        playback = Task { [weak self] in
            guard let self else { return }
            defer { if generation == token { finish() } }
            do {
                guard let helper = Bundle.main.url(forAuxiliaryExecutable: "SSHStream") else {
                    throw ConfigError.message("В сборке отсутствует встроенный видеоплеер.")
                }
                let trust = kind == .rtsps
                    ? try await certificate(host: target.host, port: target.port, access: access) : ("", "")
                try checkAccess(access)
                let login = entry.transport?.streamAuthentication == true ? entry.user : nil
                let password = login == nil ? "" : try await ConnectionPassword.read(entry, config: config)
                try checkAccess(access)
                guard let url = kind.streamPlaybackURL(address, username: login, password: password) else {
                    throw ConfigError.message("Проверь логин и пароль видеопотока.")
                }
                let frames = try launch(helper, request: [url.absoluteString, trust.0, trust.1])
                while true {
                    let update = frames.take()
                    if let frame = update.image { image = frame; status = "" }
                    if let result = update.result {
                        status = switch result {
                        case 4: "Камера отклонила вход. Проверь логин и пароль."
                        case 5: "Не удалось декодировать видео. Поддерживаются H.264, H.265 и MJPEG."
                        default: image == nil
                            ? "Не удалось открыть поток. Проверь адрес, доступность камеры и сертификат RTSPS."
                            : "Видеопоток прервался."
                        }
                        return
                    }
                    try await Task.sleep(for: .milliseconds(50))
                }
            } catch is CancellationError {
                if generation == token { status = "" }
            } catch {
                if generation == token { status = error.localizedDescription }
            }
        }
    }

    func stop() {
        generation = UUID()
        playback?.cancel()
        finish()
        status = ""
    }

    private func finish() {
        if let process, process.isRunning { process.terminate() }
        process = nil
        if let trustDirectory { try? FileManager.default.removeItem(at: trustDirectory) }
        trustDirectory = nil
        playback = nil
        running = false
        image = nil
    }

    private func checkAccess(_ revision: UUID) throws {
        try Task.checkCancellation()
        guard !AppAccess.shared.locked, AppAccess.shared.authorizationRevision == revision else { throw CancellationError() }
    }

    private func certificate(host: String, port: UInt16, access: UUID) async throws -> (String, String) {
        let inspector = TLSInspector()
        _ = try await inspector.inspect(host: host, port: Int(port))
        try checkAccess(access)
        guard let certificate = inspector.snapshot, let der = certificate.peerDER, !certificate.fingerprint.isEmpty else {
            throw ConfigError.message("Сервер RTSPS не предоставил сертификат.")
        }
        var name = ""
        if !certificate.trusted {
            guard certificate.expires.map({ $0 > Date() }) == true else {
                throw ConfigError.message("Сертификат RTSPS истёк или его срок не удалось проверить.")
            }
            let key = "rtsps.trust." + entry.favoriteID + "." + host.lowercased() + ":" + String(port)
            let expected = entry.isQuickConnection ? nil : HubPreferences.shared.string(forKey: key)
            if expected != certificate.fingerprint {
                let prompt = NSAlert()
                prompt.messageText = expected == nil ? "Проверь сертификат RTSPS" : "Сертификат RTSPS изменился"
                prompt.informativeText = "\(host):\(port) · \(certificate.subject)\n\nSHA-256\n\(certificate.fingerprint)\n\nСверь отпечаток с сертификатом видеосервера."
                prompt.addButton(withTitle: "Отмена")
                prompt.addButton(withTitle: entry.isQuickConnection ? "Доверять для этого запуска" : "Доверять для этой записи")
                guard prompt.runModal() == .alertSecondButtonReturn else { throw CancellationError() }
                try checkAccess(access)
                if !entry.isQuickConnection { HubPreferences.shared.set(certificate.fingerprint, forKey: key) }
            }
            if let commonName = certificate.commonName, SSHConfig.matches(commonName, "^[A-Za-z0-9][A-Za-z0-9.\\-]{0,252}$") {
                name = commonName
            }
        }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("ssh-hub-rtsps-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        trustDirectory = folder
        let file = folder.appendingPathComponent("certificate.pem")
        let pem = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        try ("-----BEGIN CERTIFICATE-----\n" + pem + "\n-----END CERTIFICATE-----\n").write(to: file, atomically: true, encoding: .utf8)
        return (file.path, name)
    }

    private func launch(_ helper: URL, request: [String]) throws -> StreamFrames {
        let child = Process(), input = Pipe(), output = Pipe()
        child.executableURL = helper
        child.environment = [:]
        child.standardInput = input
        child.standardOutput = output
        child.standardError = FileHandle.nullDevice
        let writer = input.fileHandleForWriting
        guard fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
            throw ConfigError.message("Не удалось открыть встроенный видеоплеер.")
        }
        try child.run()
        process = child
        let frames = StreamFrames()
        let reader = output.fileHandleForReading
        DispatchQueue.global(qos: .userInitiated).async {
            defer { try? reader.close() }
            while let image = StreamFrames.readImage(reader) { frames.publish(image) }
            if child.isRunning { child.waitUntilExit() }
            frames.complete(child.terminationStatus)
        }
        defer { try? writer.close() }
        try writer.write(contentsOf: Data((request.joined(separator: "\n") + "\n").utf8))
        return frames
    }
}

private final class StreamFrames: @unchecked Sendable {
    private let lock = NSLock()
    private var latest: CGImage?
    private var result: Int32?

    func publish(_ image: CGImage) {
        lock.lock(); defer { lock.unlock() }
        latest = image
    }

    func complete(_ code: Int32) {
        lock.lock(); defer { lock.unlock() }
        result = code
    }

    func take() -> (image: CGImage?, result: Int32?) {
        lock.lock(); defer { lock.unlock() }
        let update = (latest, result)
        latest = nil
        return update
    }

    static func readImage(_ pipe: FileHandle) -> CGImage? {
        guard let header = read(8, from: pipe) else { return nil }
        let width = header.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
        let height = header.suffix(4).reduce(0) { ($0 << 8) | Int($1) }
        guard (1...1920).contains(width), (1...1080).contains(height),
              let pixels = read(width * height * 4, from: pipe),
              let provider = CGDataProvider(data: pixels as CFData) else { return nil }
        let bitmap = CGBitmapInfo.byteOrder32Little.union(CGBitmapInfo(rawValue: CGImageAlphaInfo.noneSkipFirst.rawValue))
        return CGImage(width: width, height: height, bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: width * 4,
                       space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: bitmap, provider: provider,
                       decode: nil, shouldInterpolate: true, intent: .defaultIntent)
    }

    private static func read(_ length: Int, from pipe: FileHandle) -> Data? {
        var data = Data()
        data.reserveCapacity(length)
        while data.count < length {
            guard let bytes = try? pipe.read(upToCount: length - data.count), !bytes.isEmpty else { return nil }
            data.append(bytes)
        }
        return data
    }
}

struct StreamPageView: View {
    @ObservedObject var model: StreamSession
    let openExternally: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                if model.running {
                    Button("Остановить", systemImage: "stop.fill", action: model.stop)
                } else {
                    Button("Смотреть видео", systemImage: "play.fill", action: model.start)
                }
                Spacer()
                if model.canOpenExternally {
                    Button("Открыть в IINA", systemImage: "arrow.up.forward.square", action: openExternally)
                }
            }.controlSize(.small).padding(8)
            Divider()
            ZStack {
                Color.black
                if let frame = model.image {
                    Image(decorative: frame, scale: 1).resizable().aspectRatio(contentMode: .fit)
                        .accessibilityLabel("Видеопоток")
                } else {
                    VStack(spacing: 12) {
                        if model.running { ProgressView().controlSize(.small) }
                        else { Image(systemName: "video").font(.system(size: 28)) }
                        Text(model.status.isEmpty ? "Видеопоток" : model.status)
                            .multilineTextAlignment(.center)
                    }.foregroundStyle(.white.opacity(0.82)).padding(20)
                }
            }
        }
    }
}
