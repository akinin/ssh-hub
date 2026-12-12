import SwiftUI
import Network

// Keep the most recent sample off the main queue. A static desktop may not
// generate another message for hours, so expire the rates while retaining totals.
final class VNCTelemetry: @unchecked Sendable {
    private let lock = NSLock()
    private var latest: VNCStatistics?
    private var timestamp: TimeInterval = 0

    func record(_ sample: VNCStatistics, now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        lock.lock(); defer { lock.unlock() }
        latest = sample
        timestamp = now
    }

    func snapshot(now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> VNCStatistics? {
        lock.lock(); defer { lock.unlock() }
        guard let latest else { return nil }
        if now - timestamp < 1 { return latest }
        return VNCStatistics(encoding: latest.encoding, framesPerSecond: 0, bytesPerSecond: 0,
                             receivedBytes: latest.receivedBytes, prefetchedRequests: latest.prefetchedRequests)
    }
}

struct VNCReconnectPolicy {
    private static let waits = [1, 2, 4, 8, 16]
    private(set) var attempts = 0
    private var firstFrame: TimeInterval?
    var pending: Bool { attempts > 0 && firstFrame == nil }

    mutating func didReceiveFrame(now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        if firstFrame == nil { firstFrame = now }
    }

    mutating func nextDelay(after error: Error, now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Int? {
        guard firstFrame != nil || attempts > 0, error is VNCTransportError || error is NWError else { return nil }
        // A server repeatedly dropping us after one frame must not cause an endless loop.
        if let firstFrame, now - firstFrame >= 30 { attempts = 0 }
        firstFrame = nil
        guard attempts < Self.waits.count else { return nil }
        attempts += 1
        return Self.waits[attempts - 1]
    }
}

struct VNCControls: View {
    @ObservedObject var session: DesktopSession
    @State private var showDetails = false
    @State private var clipboardError: String?

    var body: some View {
        HStack(spacing: 10) {
            Picker("Масштаб", selection: $session.vncScale) {
                ForEach(VNCScale.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .labelsHidden().fixedSize()
            .help("Масштаб экрана. Для прокрутки увеличенного экрана используй два пальца или ⌥ и колесо мыши.")
            Toggle(isOn: Binding(get: { session.viewOnly }, set: session.setViewOnly)) {
                Label("Только просмотр", systemImage: session.viewOnly ? "eye.fill" : "eye")
            }.toggleStyle(.button).help("Отключить передачу мыши, клавиатуры и текста на сервер")
            Menu {
                Button("Отправить текст с Mac") {
                    do { try session.sendVNCClipboard() } catch { clipboardError = error.localizedDescription }
                }.disabled(session.viewOnly)
                Button("Скопировать текст с сервера") {
                    session.copyVNCClipboard()
                }.disabled(!session.hasVNCClipboard)
                if !session.hasVNCClipboard { Text("Сначала скопируй текст на удалённом экране") }
            } label: { Label("Буфер обмена", systemImage: "doc.on.clipboard") }
            .fixedSize().disabled(!session.connected).help("Буфер обмена VNC")
            .alert("Буфер обмена VNC", isPresented: Binding(get: { clipboardError != nil }, set: { if !$0 { clipboardError = nil } })) {
                Button("ОК") { clipboardError = nil }
            } message: { Text(clipboardError ?? "") }
            Toggle(isOn: Binding(get: { session.autoReconnect }, set: session.setAutoReconnect)) {
                Label("Автопереподключение", systemImage: "arrow.triangle.2.circlepath")
            }.toggleStyle(.button).labelStyle(.iconOnly)
                .help(session.autoReconnect ? "Отключить автопереподключение" : "Включить автопереподключение")
            Button { showDetails.toggle() } label: {
                TimelineView(.periodic(from: .now, by: 0.5)) { _ in
                    if let sample = session.telemetry.snapshot() {
                        Label("\(sample.encoding) · \(Int(sample.framesPerSecond)) FPS", systemImage: "chart.bar")
                            .monospacedDigit().labelStyle(.titleAndIcon)
                    } else { Label("Статистика", systemImage: "chart.bar") }
                }
            }
            .help("Статистика VNC").disabled(!session.connected)
            .popover(isPresented: $showDetails) {
                TimelineView(.periodic(from: .now, by: 0.5)) { _ in
                    if let sample = session.telemetry.snapshot(), let image = session.image {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Статистика VNC").font(.headline)
                            LabeledContent("Разрешение", value: "\(image.width) × \(image.height)")
                            LabeledContent("Кодирование", value: sample.encoding)
                            LabeledContent("Обновления от сервера", value: "\(Int(sample.framesPerSecond)) FPS")
                            LabeledContent("Входящий поток", value: bytes(sample.bytesPerSecond) + "/с")
                            LabeledContent("Получено за сеанс", value: bytes(Double(sample.receivedBytes)))
                            if let count = sample.prefetchedRequests {
                                Divider()
                                Toggle("Запрашивать кадры заранее", isOn: $session.vncPrefetch)
                                    .toggleStyle(.switch)
                                    .help("Для LibVNCServer при движении на экране. Может увеличить трафик и нагрузку на сервер.")
                                LabeledContent("Дополнительных запросов", value: String(count))
                            }
                            if let timing = sample.lastFrame {
                                Divider()
                                Text("Последнее обновление").font(.subheadline.bold())
                                LabeledContent("Участков экрана", value: String(timing.rectangles))
                                LabeledContent("До следующего запроса", value: milliseconds(timing.requestDelayMS))
                                    .help("Время от начала приёма обновления до отправки следующего запроса. Входит во время приёма.")
                                LabeledContent("Ожидание", value: milliseconds(timing.waitMS))
                                LabeledContent("Приём данных", value: milliseconds(timing.receiveMS))
                                LabeledContent("Декодирование", value: milliseconds(timing.decodeMS))
                            }
                        }.monospacedDigit().frame(minWidth: 270).padding()
                    } else { Text(session.status).padding() }
                }
            }
        }.fixedSize(horizontal: true, vertical: false).controlSize(.small)
    }

    private func bytes(_ value: Double) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(value), countStyle: .file)
    }

    private func milliseconds(_ value: Double) -> String {
        value.formatted(.number.precision(.fractionLength(1))) + " мс"
    }
}
