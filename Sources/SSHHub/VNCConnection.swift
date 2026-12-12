import Foundation
import Network
import CommonCrypto

enum VNCTransportError: LocalizedError {
    case connectionTimedOut
    case connectionClosed

    var errorDescription: String? {
        switch self {
        case .connectionTimedOut: return "Нет ответа VNC за 15 секунд."
        case .connectionClosed: return "VNC-сервер закрыл соединение."
        }
    }
}

// Local wall-clock costs for a completed update. Waiting includes time the
// desktop is unchanged. With pipelining this is not a measurement of TCP RTT.
struct VNCFrameTiming: Sendable {
    let waitMS: Double
    let receiveMS: Double
    let decodeMS: Double
    let rectangles: Int
    let requestDelayMS: Double

    init(waitingSince: UInt64, started: UInt64, requested: UInt64, completed: UInt64,
         decoding: UInt64, rectangles: Int) {
        waitMS = Double(started - waitingSince) / 1_000_000
        receiveMS = Double(completed - started - decoding) / 1_000_000
        decodeMS = Double(decoding) / 1_000_000
        self.rectangles = rectangles
        requestDelayMS = Double(requested - started) / 1_000_000
    }
}

struct VNCStatistics: Sendable {
    let encoding: String
    let framesPerSecond: Double
    let bytesPerSecond: Double
    let receivedBytes: UInt64
    var lastFrame: VNCFrameTiming?
    var prefetchedRequests: UInt64?
}

enum VNCFrameEncoding: String, CaseIterable {
    case zrle = "ZRLE", copyRect = "CopyRect", raw = "Raw"
}

// LibVNCServer merges pending requests for the same area. Other servers can
// queue them individually, so keep the one-request path unless identified.
struct VNCRequestWindow {
    private var movingFrames = 0
    mutating func record(_ timing: VNCFrameTiming, bytes: UInt64, zrle: Bool) -> Bool {
        let transfer = timing.receiveMS + timing.decodeMS
        guard zrle, bytes >= 8192, timing.waitMS < 300, transfer < 35 else {
            movingFrames = 0
            return false
        }
        movingFrames = min(movingFrames + 1, 5)
        return movingFrames >= 5 && timing.waitMS >= 35
    }
}

private final class VNCUpdateRequests: @unchecked Sendable {
    private let lock = NSLock()
    private let stream: TCPByteStream
    private var window = VNCRequestWindow()
    private var pending: Task<Void, Never>?
    private var generation: UInt64 = 0
    private var stopped = false
    private var enabled = true
    private var sentAhead: UInt64 = 0

    init(_ stream: TCPByteStream) { self.stream = stream }

    var count: UInt64 {
        lock.lock(); defer { lock.unlock() }
        return sentAhead
    }

    func setEnabled(_ value: Bool) {
        lock.lock(); defer { lock.unlock() }
        enabled = value
        if !value {
            cancelPending()
            window = VNCRequestWindow()
        }
    }

    func beganUpdate() {
        lock.lock(); defer { lock.unlock() }
        cancelPending()
    }

    func send(_ message: Data, incremental: Bool) {
        lock.lock(); defer { lock.unlock() }
        guard !stopped else { return }
        if !incremental { window = VNCRequestWindow() }
        stream.send(message)
    }

    func completed(_ timing: VNCFrameTiming, bytes: UInt64, zrle: Bool, message: Data) {
        lock.lock(); defer { lock.unlock() }
        guard !stopped, enabled, window.record(timing, bytes: bytes, zrle: zrle) else { return }
        // One additional incremental request at most, never a repeating timer.
        // Cancel as soon as the next update starts, including DesktopSize.
        let token = generation
        pending = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(40)) } catch { return }
            self?.advance(message, token: token)
        }
    }

    private func advance(_ message: Data, token: UInt64) {
        lock.lock(); defer { lock.unlock() }
        guard !stopped, enabled, token == generation else { return }
        sentAhead += 1
        stream.send(message)
    }

    private func cancelPending() {
        generation &+= 1
        pending?.cancel()
        pending = nil
    }

    func stop() {
        lock.lock(); defer { lock.unlock() }
        stopped = true
        cancelPending()
    }
}

// Keep only one second of counters in 100 ms buckets, independent of the number of reads.
struct VNCStatisticsMeter {
    private struct Bucket {
        let tick: UInt64
        var bytes: UInt64 = 0
        var frames = 0
    }
    private var buckets: [Bucket] = []
    private(set) var receivedBytes: UInt64 = 0
    private var encoding = "—"
    private var lastFrame: VNCFrameTiming?

    private mutating func advance(to nanoseconds: UInt64) {
        let tick = nanoseconds / 100_000_000
        if buckets.last?.tick == tick { return }
        buckets.removeAll { $0.tick + 10 <= tick }
        buckets.append(Bucket(tick: tick))
    }

    mutating func record(bytes: Int, at nanoseconds: UInt64 = DispatchTime.now().uptimeNanoseconds) {
        advance(to: nanoseconds)
        receivedBytes += UInt64(bytes)
        buckets[buckets.count - 1].bytes += UInt64(bytes)
    }

    mutating func sample(encodings: Set<VNCFrameEncoding>, timing: VNCFrameTiming? = nil,
                         at nanoseconds: UInt64 = DispatchTime.now().uptimeNanoseconds) -> VNCStatistics {
        advance(to: nanoseconds)
        if !encodings.isEmpty {
            buckets[buckets.count - 1].frames += 1
            encoding = VNCFrameEncoding.allCases.filter(encodings.contains).map(\.rawValue).joined(separator: " + ")
            lastFrame = timing
        }
        return VNCStatistics(encoding: encoding,
                             framesPerSecond: buckets.reduce(0.0) { $0 + Double($1.frames) },
                             bytesPerSecond: buckets.reduce(0.0) { $0 + Double($1.bytes) },
                             receivedBytes: receivedBytes, lastFrame: lastFrame)
    }
}

final class TCPByteStream: @unchecked Sendable {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "ssh-hub.vnc")
    private let lock = NSLock()
    private var startContinuation: CheckedContinuation<Void, Error>?
    // The receive loop is the only reader. Keep surplus bytes from the same
    // TCP delivery so small RFB fields don't each incur a queue hand-off.
    private var buffered = Data()
    private var reachedEOF = false
    private static let readAhead = 64 * 1024
    var meter = VNCStatisticsMeter()
    init(host: String, port: UInt16) {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        connection = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!,
                                  using: NWParameters(tls: nil, tcp: tcp))
    }
    func start() async throws {
        try await withTaskCancellationHandler(operation: {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                lock.lock(); startContinuation = continuation; lock.unlock()
                connection.stateUpdateHandler = { [weak self] state in
                    guard let self else { return }
                    switch state {
                    case .ready: _ = self.finishStart(.success(()))
                    case .failed(let error): _ = self.finishStart(.failure(error))
                    case .cancelled: _ = self.finishStart(.failure(CancellationError()))
                    default: break
                    }
                }
                connection.start(queue: queue)
                queue.asyncAfter(deadline: .now() + 15) { [weak self] in
                    if let self, self.finishStart(.failure(VNCTransportError.connectionTimedOut)) { self.connection.cancel() }
                }
            }
        }, onCancel: { self.close() })
    }
    private func finishStart(_ result: Result<Void, Error>) -> Bool { lock.lock(); let pending = startContinuation; startContinuation = nil; lock.unlock(); pending?.resume(with: result); return pending != nil }
    func read(_ count: Int) async throws -> Data {
        guard count >= 0, count <= 34_000_000 else { throw ConfigError.message("Недопустимый размер ответа VNC.") }
        try Task.checkCancellation()
        if count == 0 { return Data() }
        var bytes = Data()
        if !buffered.isEmpty {
            let take = min(count, buffered.count)
            // Rebase slices to zero for the protocol's absolute byte offsets.
            bytes = Data(buffered.prefix(take))
            buffered.removeFirst(take)
        }
        while bytes.count < count {
            try Task.checkCancellation()
            guard !reachedEOF else { throw VNCTransportError.connectionClosed }
            let remaining = count - bytes.count
            let (chunk, complete): (Data, Bool) = try await withTaskCancellationHandler(operation: {
                try await withCheckedThrowingContinuation { continuation in
                    connection.receive(minimumIncompleteLength: min(remaining, Self.readAhead),
                                       maximumLength: max(remaining, Self.readAhead)) { data, _, complete, error in
                        if let data, !data.isEmpty { continuation.resume(returning: (data, complete || error != nil)) }
                        else if error == .posix(.ENODATA) { continuation.resume(throwing: VNCTransportError.connectionClosed) }
                        else if let error { continuation.resume(throwing: error) }
                        else if complete { continuation.resume(throwing: VNCTransportError.connectionClosed) }
                        else { continuation.resume(throwing: ConfigError.message("Пустой ответ VNC.")) }
                    }
                }
            }, onCancel: { self.close() })
            // A FIN may accompany useful bytes, including another whole RFB
            // message. Drain those bytes before reporting the disconnect.
            reachedEOF = complete
            if chunk.count > remaining {
                buffered = chunk.dropFirst(remaining)
                bytes.append(chunk.prefix(remaining))
            } else if bytes.isEmpty {
                bytes = chunk
            } else {
                bytes.append(chunk)
            }
        }
        meter.record(bytes: count)
        return bytes
    }
    func send(_ data: Data) { connection.send(content: data, completion: .contentProcessed { _ in }) }
    func close() { connection.cancel() }
}
enum DesktopWire {
    static let clipboardLimit = 1_000_000

    // Classic RFB CutText uses one Latin-1 byte per scalar and LF line endings.
    static func clientCutText(_ text: String, utf8: Bool = false) throws -> Data {
        var bytes = [UInt8]()
        var previousCR = false
        func append(_ byte: UInt8) throws {
            if byte == 10 && previousCR { previousCR = false; return }
            guard bytes.count < clipboardLimit else {
                throw ConfigError.message("Размер текста для VNC превышает 1 МБ.")
            }
            previousCR = byte == 13
            bytes.append(previousCR ? 10 : byte)
        }
        if utf8 {
            for byte in text.utf8 { try append(byte) }
        } else {
            for scalar in text.unicodeScalars {
                guard let byte = UInt8(exactly: scalar.value) else {
                    throw ConfigError.message("Для этого текста включите UTF-8 в настройках буфера обмена VNC. Сейчас выбран Latin-1.")
                }
                try append(byte)
            }
        }
        var message = Data([6, 0, 0, 0]) + be32(UInt32(bytes.count))
        message.append(contentsOf: bytes)
        return message
    }

    static func serverCutText(_ bytes: Data, utf8: Bool = false) -> String {
        if utf8, let text = String(data: bytes, encoding: .utf8) { return text }
        // Every ISO-8859-1 value maps to the Unicode scalar with the same number.
        return String(decoding: bytes.lazy.map { UInt16($0) }, as: UTF16.self)
    }

    static func validSize(width: Int, height: Int) -> Bool {
        (1...3840).contains(width) && (1...2160).contains(height)
    }

    static let serverIdentity = Int32(bitPattern: 0xfffe0003)
    static func setEncodings(zrle: Bool) -> Data {
        let encodings: [Int32] = zrle ? [16, 1, 0, -223, serverIdentity] : [1, 0, -223]
        var message = Data([2, 0]) + be16(encodings.count)
        for encoding in encodings { message.append(be32(UInt32(bitPattern: encoding))) }
        return message
    }

    static func be16(_ value: Int) -> Data { var n = UInt16(truncatingIfNeeded: value).bigEndian; return Data(bytes: &n, count: 2) }
    static func be32(_ value: UInt32) -> Data { var n = value.bigEndian; return Data(bytes: &n, count: 4) }
    static func u16(_ bytes: Data, _ offset: Int = 0) -> Int { Int(bytes[offset]) << 8 | Int(bytes[offset + 1]) }
    static func u32(_ bytes: Data, _ offset: Int = 0) -> UInt32 { (0..<4).reduce(0) { $0 << 8 | UInt32(bytes[offset + $1]) } }
    static func challenge(_ data: Data, password: String) throws -> Data {
        guard data.count == 16 else { throw ConfigError.message("Некорректный VNC challenge.") }
        var key = Array(password.utf8.prefix(8)); key += Array(repeating: 0, count: 8 - key.count)
        key = key.map { byte in (0..<8).reduce(UInt8(0)) { $0 | ((byte >> $1) & 1) << (7 - $1) } }
        var result = Data(count: 16), moved = 0
        let status = result.withUnsafeMutableBytes { out in data.withUnsafeBytes { source in key.withUnsafeBytes { key in
            CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), CCOptions(kCCOptionECBMode), key.baseAddress!, 8, nil, source.baseAddress!, 16, out.baseAddress!, 16, &moved)
        } } }
        guard status == kCCSuccess, moved == 16 else { throw ConfigError.message("Ошибка VNC-аутентификации.") }; return result
    }
}
final class VNCConnection: @unchecked Sendable {
    private let stream: TCPByteStream
    private let requests: VNCUpdateRequests
    private var width = 0, height = 0
    private let inputLock = NSLock()
    private var viewOnly = false
    func setPrefetch(_ enabled: Bool) { requests.setEnabled(enabled) }
    init(host: String, port: UInt16) {
        stream = TCPByteStream(host: host, port: port)
        requests = VNCUpdateRequests(stream)
    }
    func run(password: String,
             statistics: @escaping @Sendable (VNCStatistics) -> Void = { _ in },
             clipboard: @escaping @Sendable (String) -> Void = { _ in },
             clipboardUTF8: Bool = false,
             frame: @escaping @Sendable (Int, Int, Data) -> Void) async throws {
        defer { stop() }
        try await stream.start()
        let banner = try await stream.read(12)
        guard let version = String(data: banner, encoding: .ascii), version.hasPrefix("RFB 003.") else { throw ConfigError.message("Сервер не поддерживает RFB 3.x.") }
        let minor = Int(version.dropFirst(8).prefix(3)) ?? 0
        guard minor >= 3 else { throw ConfigError.message("Нужен VNC RFB 3.3 или новее.") }
        stream.send(Data((minor >= 8 ? "RFB 003.008\n" : "RFB 003.003\n").utf8))
        let modern = minor >= 8
        let security: UInt32
        if modern {
            let count = Int(try await stream.read(1)[0]); guard count > 0 else { throw ConfigError.message("VNC-сервер отклонил согласование безопасности.") }
            let types = try await stream.read(count)
            if types.contains(2) { security = 2 } else if types.contains(1) { security = 1 } else { throw ConfigError.message("Поддерживаются VNC password и общий доступ без пароля. Apple Remote Desktop/VeNCrypt не поддерживаются.") }
            stream.send(Data([UInt8(security)]))
        } else { security = DesktopWire.u32(try await stream.read(4)) }
        if security == 2 { stream.send(try DesktopWire.challenge(await stream.read(16), password: password)) }
        else if security != 1 { throw ConfigError.message("Неподдерживаемая VNC-аутентификация.") }
        if security == 2 || modern { guard DesktopWire.u32(try await stream.read(4)) == 0 else { throw ConfigError.message("VNC-сервер отклонил пароль.") } }
        stream.send(Data([1]))
        let initial = try await stream.read(24); width = DesktopWire.u16(initial); height = DesktopWire.u16(initial, 2)
        let nameLength = DesktopWire.u32(initial, 20); guard nameLength <= 1_000_000 else { throw ConfigError.message("Недопустимое имя VNC-сервера.") }; _ = try await stream.read(Int(nameLength))
        try validateDimensions(width, height)
        // BGRX32. ZRLE uses 3-byte BGR pixels and one dictionary for the entire connection.
        let zrle = VNCZRLEDecoder()
        var libVNCServer: Bool?
        stream.send(Data([0,0,0,0, 32,24,0,1, 0,255,0,255,0,255,16,8,0,0,0,0]))
        stream.send(DesktopWire.setEncodings(zrle: zrle != nil))
        var pixels = Data(count: width * height * 4)
        var needsFullFrame = true
        request(incremental: false)
        var waitingSince = DispatchTime.now().uptimeNanoseconds
        while !Task.isCancelled {
            let initialBytes = stream.meter.receivedBytes
            let type = try await stream.read(1)[0]
            var encodings = Set<VNCFrameEncoding>()
            var timing: VNCFrameTiming?
            if type == 0 {
                let started = DispatchTime.now().uptimeNanoseconds
                requests.beganUpdate()
                var resized = false
                var pixelCount = 0
                var requested = started
                var decoding: UInt64 = 0
                let update = try await stream.read(3), count = DesktopWire.u16(update, 1)
                guard count <= 4096 else { throw ConfigError.message("Слишком много прямоугольников VNC.") }
                for index in 0..<count {
                    let rect = try await stream.read(12)
                    let x = DesktopWire.u16(rect), y = DesktopWire.u16(rect, 2), w = DesktopWire.u16(rect, 4), h = DesktopWire.u16(rect, 6), encoding = Int32(bitPattern: DesktopWire.u32(rect, 8))
                    if encoding == DesktopWire.serverIdentity {
                        guard zrle != nil, libVNCServer == nil, x == 0, y == 0, h == 0, (1...512).contains(w) else {
                            throw ConfigError.message("VNC: некорректный ответ ServerIdentity.")
                        }
                        let identity = try await stream.read(w)
                        // This hint is only for scheduling. Never display or store remote text.
                        libVNCServer = identity.last == 0 && identity.range(of: Data("(LibVNCServer ".utf8)) != nil
                        continue
                    }
                    if encoding == -223 {
                        guard index == count - 1 else { throw ConfigError.message("VNC: смена размера должна завершать обновление.") }
                        try resize(width: w, height: h, pixels: &pixels)
                        resized = true
                        needsFullFrame = true
                        encodings.removeAll()
                        // A resize at the end of a mixed update supersedes the
                        // in-flight incremental request. A single response can
                        // satisfy both requests (RFC 6143 §§3, 7.8.2).
                        request(incremental: false)
                        continue
                    }
                    guard w > 0, h > 0, x + w <= width, y + h <= height else { throw ConfigError.message("VNC: прямоугольник за границами экрана.") }
                    guard encoding == 0 || encoding == 1 || (encoding == 16 && zrle != nil) else {
                        throw ConfigError.message("VNC: сервер прислал несогласованное кодирование \(encoding).")
                    }
                    // Send once at the first pixel header. Waiting for the last
                    // header serializes the round trip with most of a fragmented
                    // update, especially when the first rectangle is large.
                    pixelCount += 1
                    if pixelCount == 1 {
                        request(incremental: true)
                        requested = DispatchTime.now().uptimeNanoseconds
                    }
                    if encoding == 16, let zrle {
                        let length = Int(DesktopWire.u32(try await stream.read(4)))
                        guard length > 0, length <= VNCZRLEDecoder.compressedLimit(width: w, height: h) else {
                            throw ConfigError.message("VNC: недопустимый размер блока ZRLE.")
                        }
                        let compressed = try await stream.read(length)
                        let decodeStart = DispatchTime.now().uptimeNanoseconds
                        try zrle.decode(compressed, x: x, y: y, width: w, height: h,
                                        screenWidth: width, screenHeight: height, pixels: &pixels)
                        decoding += DispatchTime.now().uptimeNanoseconds - decodeStart
                        encodings.insert(.zrle)
                        continue
                    }
                    if encoding == 0 {
                        let source = try await stream.read(w * h * 4)
                        let decodeStart = DispatchTime.now().uptimeNanoseconds
                        if w == width && h == height {
                            pixels = source
                        } else {
                            for row in 0..<h {
                                let start = ((y + row) * width + x) * 4
                                pixels.replaceSubrange(start..<(start + w * 4), with: source[row * w * 4..<(row + 1) * w * 4])
                            }
                        }
                        decoding += DispatchTime.now().uptimeNanoseconds - decodeStart
                        encodings.insert(.raw)
                    } else {
                        let point = try await stream.read(4), sx = DesktopWire.u16(point), sy = DesktopWire.u16(point, 2)
                        guard sx + w <= width, sy + h <= height else { throw ConfigError.message("VNC: неверный CopyRect.") }
                        let decodeStart = DispatchTime.now().uptimeNanoseconds
                        // Copy bottom-up when scrolling down. memmove also covers
                        // horizontal overlap without allocating a second rectangle.
                        pixels.withUnsafeMutableBytes { (bytes: UnsafeMutableRawBufferPointer) in
                            let base = bytes.baseAddress!
                            for i in 0..<h {
                                let row = sy < y ? h - i - 1 : i
                                let src = ((sy + row) * width + sx) * 4
                                let dst = ((y + row) * width + x) * 4
                                memmove(base + dst, base + src, w * 4)
                            }
                        }
                        decoding += DispatchTime.now().uptimeNanoseconds - decodeStart
                        encodings.insert(.copyRect)
                    }
                }
                if !encodings.isEmpty {
                    let cost = VNCFrameTiming(waitingSince: waitingSince, started: started, requested: requested,
                                              completed: DispatchTime.now().uptimeNanoseconds,
                                              decoding: decoding, rectangles: pixelCount)
                    timing = cost
                    if libVNCServer == true {
                        requests.completed(cost, bytes: stream.meter.receivedBytes - initialBytes,
                                           zrle: encodings.contains(.zrle), message: updateRequest(incremental: true))
                    }
                    frame(width, height, pixels)
                    needsFullFrame = false
                } else if !resized {
                    // Empty or metadata-only responses carry no pixels.
                    request(incremental: !needsFullFrame)
                }
                waitingSince = DispatchTime.now().uptimeNanoseconds
            } else if type == 3 {
                let header = try await stream.read(7), count = DesktopWire.u32(header, 3)
                guard count <= DesktopWire.clipboardLimit else { throw ConfigError.message("Слишком большой буфер обмена VNC.") }
                clipboard(DesktopWire.serverCutText(try await stream.read(Int(count)), utf8: clipboardUTF8))
            } else if type != 2 { throw ConfigError.message("VNC: неизвестное сообщение \(type).") }
            var sample = stream.meter.sample(encodings: encodings, timing: timing)
            if libVNCServer == true { sample.prefetchedRequests = requests.count }
            statistics(sample)
        }
    }
    private func validateDimensions(_ w: Int, _ h: Int) throws {
        guard DesktopWire.validSize(width: w, height: h) else {
            throw ConfigError.message("VNC: поддерживается экран до 3840 × 2160.")
        }
    }

    private func resize(width newWidth: Int, height newHeight: Int, pixels: inout Data) throws {
        try validateDimensions(newWidth, newHeight)
        guard width != newWidth || height != newHeight else { return }
        // Keep the overlapping part until the full refresh arrives. The server
        // may answer the earlier request with a partial update or CopyRect.
        var resized = Data(count: newWidth * newHeight * 4)
        let rowBytes = min(width, newWidth) * 4
        for row in 0..<min(height, newHeight) {
            let old = row * width * 4, new = row * newWidth * 4
            resized.replaceSubrange(new..<(new + rowBytes), with: pixels[old..<(old + rowBytes)])
        }
        width = newWidth
        height = newHeight
        pixels = resized
    }

    private func updateRequest(incremental: Bool) -> Data {
        Data([3, incremental ? 1 : 0, 0, 0, 0, 0]) + DesktopWire.be16(width) + DesktopWire.be16(height)
    }
    private func request(incremental: Bool) {
        requests.send(updateRequest(incremental: incremental), incremental: incremental)
    }
    func setViewOnly(_ value: Bool) {
        inputLock.lock(); defer { inputLock.unlock() }
        viewOnly = value
    }

    // Serialize the policy check with enqueueing input. Protocol requests remain unrestricted.
    @discardableResult private func sendInput(_ message: Data) -> Bool {
        inputLock.lock(); defer { inputLock.unlock() }
        guard !viewOnly else { return false }
        stream.send(message)
        return true
    }

    func pointer(x: Int, y: Int, buttons: UInt8) { sendInput(Data([5,buttons]) + DesktopWire.be16(x) + DesktopWire.be16(y)) }
    func key(_ value: UInt32, down: Bool) { sendInput(Data([4,down ? 1 : 0,0,0]) + DesktopWire.be32(value)) }
    func sendClipboard(_ text: String, utf8: Bool = false) throws {
        guard sendInput(try DesktopWire.clientCutText(text, utf8: utf8)) else {
            throw ConfigError.message("В режиме просмотра отправка текста по VNC отключена.")
        }
    }
    func stop() { requests.stop(); stream.close() }
}
