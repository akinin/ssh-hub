import AppKit
import SwiftUI

enum VNCScale: Int, CaseIterable {
    case fit = 0, percent100 = 100, percent150 = 150, percent200 = 200
    var title: String { self == .fit ? "Вписать" : "\(rawValue) %" }
}

// All geometry is in flipped document coordinates. NSView.convert accounts for scrolling.
struct VNCViewport: Equatable {
    let remoteSize: CGSize
    let documentSize: CGSize
    let imageRect: CGRect

    init(remoteSize: CGSize, visibleSize: CGSize, scale: VNCScale) {
        self.remoteSize = remoteSize
        let factor = scale == .fit
            ? min(visibleSize.width / remoteSize.width, visibleSize.height / remoteSize.height)
            : CGFloat(scale.rawValue) / 100
        let width = remoteSize.width * factor, height = remoteSize.height * factor
        documentSize = scale == .fit ? visibleSize : CGSize(width: max(visibleSize.width, width), height: max(visibleSize.height, height))
        imageRect = CGRect(x: (documentSize.width - width) / 2, y: (documentSize.height - height) / 2, width: width, height: height)
    }

    func pixel(at point: CGPoint, dragging: Bool = false) -> (x: Int, y: Int)? {
        guard !imageRect.isEmpty, dragging || imageRect.contains(point) else { return nil }
        let x = (point.x - imageRect.minX) * remoteSize.width / imageRect.width
        let y = (point.y - imageRect.minY) * remoteSize.height / imageRect.height
        return (Int(min(remoteSize.width - 1, max(0, x))), Int(min(remoteSize.height - 1, max(0, y))))
    }
}

struct VNCScrollSurface: NSViewRepresentable {
    @ObservedObject var session: DesktopSession
    func makeNSView(context: Context) -> VNCScrollView { VNCScrollView(session: session) }
    func updateNSView(_ view: VNCScrollView, context: Context) { view.refresh() }
}

final class VNCScrollView: NSScrollView {
    let canvas: DesktopCanvas

    init(session: DesktopSession) {
        canvas = DesktopCanvas(session: session)
        super.init(frame: .zero)
        automaticallyAdjustsContentInsets = false
        backgroundColor = .black
        hasVerticalScroller = true
        hasHorizontalScroller = true
        autohidesScrollers = true
        horizontalScrollElasticity = .none
        verticalScrollElasticity = .none
        documentView = canvas
    }
    required init?(coder: NSCoder) { nil }

    override func layout() {
        super.layout()
        updateGeometry()
    }

    func refresh() {
        updateGeometry()
        canvas.needsDisplay = true
    }

    private func updateGeometry() {
        guard let image = canvas.session.image, contentSize.width > 0, contentSize.height > 0 else { return }
        let viewport = VNCViewport(remoteSize: CGSize(width: image.width, height: image.height),
                                   visibleSize: contentSize, scale: canvas.session.vncScale)
        guard canvas.vncViewport != viewport else { return }
        canvas.vncViewport = viewport
        canvas.setFrameSize(viewport.documentSize)
        canvas.needsDisplay = true
    }
}

@MainActor final class VNCFullScreenController: NSObject, NSWindowDelegate {
    private var window: NSWindow?
    private weak var session: DesktopSession?

    func show(session: DesktopSession) {
        if let window { window.makeKeyAndOrderFront(nil); return }
        guard session.entry.recordKind == .vnc, session.connected, session.image != nil else { return }
        session.activeVNCCanvas?.releaseVNCInput()
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1000, height: 640),
                              styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false,
                              screen: NSApp.keyWindow?.screen)
        window.isReleasedWhenClosed = false
        window.isRestorable = false
        window.tabbingMode = .disallowed
        window.collectionBehavior = [.fullScreenPrimary]
        window.title = "SSH Hub · VNC"
        window.delegate = self
        self.session = session
        self.window = window
        session.isVNCFullScreen = true
        window.contentView = NSHostingView(rootView: VNCFullScreenView(session: session) { [weak self] in self?.close() })
        window.center()
        window.makeKeyAndOrderFront(nil)
        window.toggleFullScreen(nil)
    }

    func close() {
        guard let window else { return }
        detach(window)
        window.close()
    }

    private func detach(_ window: NSWindow) {
        window.delegate = nil
        self.window = nil
        session?.activeVNCCanvas?.releaseVNCInput()
        if let sheet = window.attachedSheet { window.endSheet(sheet, returnCode: .cancel) }
        window.contentView = nil
        session?.isVNCFullScreen = false
        session = nil
    }

    func windowWillClose(_ notification: Notification) {
        if let window, notification.object as? NSWindow === window { detach(window) }
    }

    func windowDidExitFullScreen(_ notification: Notification) {
        if notification.object as? NSWindow === window { close() }
    }
}

private struct VNCFullScreenView: View {
    @ObservedObject var session: DesktopSession
    let close: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button("Вернуться", systemImage: "arrow.down.right.and.arrow.up.left", action: close)
                    .fixedSize()
                    .keyboardShortcut("f", modifiers: [.control, .command])
                    .help("Вернуться во вкладку без отключения (⌃⌘F)")
                ScrollView(.horizontal) { VNCControls(session: session) }
                    .fixedSize(horizontal: false, vertical: true)
                Button("Сохранить снимок экрана VNC…", systemImage: "camera", action: session.saveVNCScreenshot)
                    .labelStyle(.iconOnly).fixedSize()
                    .help("Сохранить снимок экрана VNC в PNG в исходном разрешении")
                    .disabled(!session.canSaveVNCScreenshot)
            }.padding(8).controlSize(.small).background(.bar)
            Divider()
            if session.connected, session.image != nil {
                VNCScrollSurface(session: session)
            } else {
                Text(session.status).foregroundStyle(.white).padding()
                    .frame(maxWidth: .infinity, maxHeight: .infinity).background(.black)
            }
        }
        .alert("Не удалось сохранить снимок экрана", isPresented: Binding(get: { session.screenshotError != nil }, set: { if !$0 { session.screenshotError = nil } })) {
            Button("ОК") { session.screenshotError = nil }
        } message: { Text(session.screenshotError ?? "") }
    }
}
