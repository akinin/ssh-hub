import XCTest
import SwiftUI
import AppKit
@testable import SSHHub

private struct RenderingAccess: AppAccessStorage {
    func read() throws -> Data? { nil }
    func write(_ data: Data?) throws {}
}
@MainActor private final class SidebarDragFixture: NSObject, NSDraggingInfo {
    let draggingPasteboard = NSPasteboard.withUniqueName()
    var draggingSource: Any?
    var draggingDestinationWindow: NSWindow? { nil }
    var draggingSourceOperationMask: NSDragOperation { .move }
    var draggingLocation: NSPoint { .zero }
    var draggedImageLocation: NSPoint { .zero }
    nonisolated var draggedImage: NSImage? { nil }
    var draggingSequenceNumber: Int { 0 }
    var draggingFormation: NSDraggingFormation = .default
    var animatesToDestination = false
    var numberOfValidItemsForDrop = 0
    var springLoadingHighlight: NSSpringLoadingHighlight { .none }
    func slideDraggedImage(to screenPoint: NSPoint) {}
    nonisolated override func namesOfPromisedFilesDropped(atDestination dropDestination: URL) -> [String]? { nil }
    func resetSpringLoading() {}
    func enumerateDraggingItems(options enumOpts: NSDraggingItemEnumerationOptions, for view: NSView?,
                                classes classArray: [AnyClass], searchOptions: [NSPasteboard.ReadingOptionKey: Any],
                                using block: (NSDraggingItem, Int, UnsafeMutablePointer<ObjCBool>) -> Void) {}
}

final class VaultRenderingTests: XCTestCase {
    @MainActor func testConsoleReconnectKeepsRenderedOutputInItsReplacement() throws {
        _ = NSApplication.shared
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ssh-hub-console-reconnect-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer {
            PortableSecretBridge.install(read: nil, write: nil)
            HubPaths.testingRoot = nil
            SessionJournal.shared.clearForDatabaseLock()
            try? FileManager.default.removeItem(at: root)
        }
        HubPaths.testingRoot = root
        let config = root.appendingPathComponent("config")
        let vault = VaultWorkspace(config: config, file: root.appendingPathComponent("vault.sqlite3"))
        vault.installBridge()
        try vault.createEmpty(password: "fixture-console-reconnect-password")
        defer { vault.lock() }

        // A serial entry without settings creates a terminal view without spawning a process.
        let entry = SSHAlias(name: "fixture", source: config, line: 0, recordKind: .serial)
        let consoles = ConsoleStore()
        consoles.connect(entry, title: "Тестовая консоль", config: config)
        let original = try XCTUnwrap(consoles.active)
        original.zoom = 1.4
        let oldView = original.terminal()
        for line in 0..<90 { oldView.feed(text: "\u{1B}[32mСтарая строка \(line)\u{1B}[0m\r\n") }

        consoles.reconnect(original, entry: entry)
        let replacement = try XCTUnwrap(consoles.active)
        XCTAssertNotEqual(replacement.id, original.id)
        XCTAssertEqual(replacement.title, original.title)
        XCTAssertEqual(replacement.zoom, original.zoom)
        XCTAssertEqual(consoles.sessions.count, 1)
        let newView = replacement.terminal()
        XCTAssertFalse(newView === oldView)
        newView.feed(text: "Новый вывод")
        let output = String(decoding: newView.getTerminal().getBufferAsData(kind: .normal), as: UTF8.self)
        XCTAssertTrue(output.contains("Старая строка 0"))
        XCTAssertTrue(output.contains("Старая строка 89\n\n── Переподключение · новый сеанс ──\nНовый вывод"))
        XCTAssertFalse(output.contains("\u{1B}"))
        XCTAssertFalse(newView.process.running)
    }

    @MainActor func testPastePreviewLoadsIconFromItsBundle() throws {
        _ = NSApplication.shared
        let bundleURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".bundle")
        defer { try? FileManager.default.removeItem(at: bundleURL) }
        let resources = bundleURL.appendingPathComponent("Contents/Resources")
        try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)
        let info = ["CFBundleIdentifier": "com.olshaniki.sshhub.paste-icon-fixture", "CFBundlePackageType": "BNDL"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
            .write(to: bundleURL.appendingPathComponent("Contents/Info.plist"))
        let representation = try XCTUnwrap(NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 8, pixelsHigh: 8,
            bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0))
        representation.setColor(.systemOrange, atX: 3, y: 3)
        let iconURL = resources.appendingPathComponent("AppIcon.icns")
        // NSImage detects the encoded image format from the file contents.
        try XCTUnwrap(representation.representation(using: .png, properties: [:])).write(to: iconURL)
        let bundle = try XCTUnwrap(Bundle(url: bundleURL))
        let alert = HubTerminalView.pasteAlert("Предпросмотр вставки", message: "Тестовый сеанс", bundle: bundle)
        XCTAssertEqual(try XCTUnwrap(alert.icon?.tiffRepresentation), try XCTUnwrap(NSImage(contentsOf: iconURL)?.tiffRepresentation))
    }

    @MainActor func testToolbarMenuAnchorsBelowButton() {
        _ = NSApplication.shared
        let container = NSView(frame: NSRect(x: 0, y: 0, width: 300, height: 100))
        let frame = NSRect(x: 200, y: 50, width: 28, height: 28)
        for view in [NSButton(frame: frame), NSView(frame: frame)] {
            container.addSubview(view)
            let anchor = view.convert(ToolbarActionsMenu.popupLocation(in: view), to: container)
            XCTAssertEqual(anchor.x, frame.minX)
            XCTAssertLessThan(anchor.y, frame.minY)
            view.removeFromSuperview()
        }
    }

    @MainActor func testNativeSidebarDropKeepsSelectionTogether() throws {
        _ = NSApplication.shared
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ssh-hub-sidebar-drop-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer {
            PortableSecretBridge.install(read: nil, write: nil)
            HubPaths.testingRoot = nil
            AppAccess.testingInstance = nil
            try? FileManager.default.removeItem(at: root)
        }
        HubPaths.testingRoot = root
        AppAccess.testingInstance = AppAccess(storage: RenderingAccess(), databaseGate: true)
        let model = VaultWorkspace(config: root.appendingPathComponent("config"), file: root.appendingPathComponent("vault.sqlite3"))
        model.installBridge()
        let session = HubSession(vault: model)
        try model.createEmpty(password: "owned-sidebar-drag-password")
        session.start()
        let store = try XCTUnwrap(session.store)
        XCTAssertTrue(store.addFolder("Before"))
        XCTAssertTrue(store.addFolder("Target", appearance: .init(environment: .init(label: .production))))
        for name in ["First", "Second"] {
            var record = LocalConnectionRecord()
            record.host = "127.0.0.1"
            record.title = name
            try store.commitRecord(record, expected: store.localRepository.load(), appearance: .init(),
                                   group: "Before", ssh: nil, template: nil)
        }

        let outline = NSOutlineView()
        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("fixture"))
        outline.addTableColumn(column)
        outline.outlineTableColumn = column
        outline.allowsMultipleSelection = true
        let coordinator = ConnectionTreeView.Coordinator(store: store)
        coordinator.outline = outline
        outline.dataSource = coordinator
        outline.delegate = coordinator
        coordinator.refresh()
        let source = coordinator.outlineView(outline, child: 0, ofItem: nil)
        let destination = coordinator.outlineView(outline, child: 1, ofItem: nil)
        let first = coordinator.outlineView(outline, child: 0, ofItem: source)
        let second = coordinator.outlineView(outline, child: 1, ofItem: source)
        let keys = Set(store.profileEntries.map(\.favoriteID))
        outline.selectRowIndexes(IndexSet([outline.row(forItem: first), outline.row(forItem: second)]), byExtendingSelection: false)
        XCTAssertEqual(store.selectedRecordKeys, keys)

        let drag = SidebarDragFixture()
        defer { drag.draggingPasteboard.releaseGlobally() }
        drag.draggingSource = outline
        let writers = try [second, first].map { try XCTUnwrap(coordinator.outlineView(outline, pasteboardWriterForItem: $0)) }
        XCTAssertTrue(drag.draggingPasteboard.writeObjects(writers))
        XCTAssertEqual(coordinator.outlineView(outline, validateDrop: drag, proposedItem: destination, proposedChildIndex: NSOutlineViewDropOnItemIndex), .move)
        XCTAssertTrue(coordinator.outlineView(outline, acceptDrop: drag, item: destination, childIndex: NSOutlineViewDropOnItemIndex))
        XCTAssertEqual(store.selectedRecordKeys, keys)
        XCTAssertEqual(outline.numberOfSelectedRows, 2)
        XCTAssertEqual(store.sidebarOrder["Target"], store.profileEntries.map(\.favoriteID))
        XCTAssertEqual(Set(store.profileEntries.map(store.group)), ["Target"])
        // Moving the rows updates their visible environment without reopening the tree.
        let movedFolder = coordinator.outlineView(outline, child: 1, ofItem: nil)
        let movedChild = coordinator.outlineView(outline, child: 0, ofItem: movedFolder)
        for node in [movedFolder, movedChild] {
            let cell = try XCTUnwrap(coordinator.outlineView(outline, viewFor: column, item: node))
            let row = try XCTUnwrap(cell.subviews.compactMap { $0 as? NSStackView }.first)
            XCTAssertTrue(row.views.compactMap { $0 as? NSTextField }.contains { $0.stringValue == "PROD" })
        }
        model.lock()
    }

    @MainActor func testOwnedVaultSettingsRendering() async throws {
        guard ProcessInfo.processInfo.environment["SSH_HUB_RENDER_VAULT_QA"] == "1" else { throw XCTSkip("Explicit visual QA only") }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ssh-hub-owned-render-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { PortableSecretBridge.install(read: nil, write: nil); HubPaths.testingRoot = nil; try? FileManager.default.removeItem(at: root) }
        HubPaths.testingRoot = root; AppAccess.testingInstance = AppAccess(storage: RenderingAccess(), databaseGate: true)
        _ = NSApplication.shared
        func render<V: View>(_ name: String, _ content: V, width: CGFloat = 960, height: CGFloat = 880) throws {
            let view = NSHostingView(rootView: content.frame(width: width, height: height).preferredColorScheme(.dark)); view.frame = NSRect(x: 0, y: 0, width: width, height: height)
            let window = NSWindow(contentRect: view.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            window.appearance = NSAppearance(named: .darkAqua)
            window.contentView = view; view.layoutSubtreeIfNeeded()
            if name.hasPrefix("console-files") {
                func splitters(in view: NSView) -> [WorkspaceDividerView] {
                    if let divider = view as? WorkspaceDividerView { return [divider] }
                    return view.subviews.flatMap(splitters(in:))
                }
                XCTAssertEqual(splitters(in: view).map(\.columns), [name == "console-files"])
            }
            if name == "toolbar-editor" {
                func rows(in view: NSView) -> [Int] {
                    if let table = view as? NSTableView { return [table.numberOfRows] }
                    return view.subviews.flatMap(rows(in:))
                }
                let counts = rows(in: view)
                XCTAssertEqual(counts.count, 2)
                XCTAssertTrue(counts.contains(1), "The account starts on the second panel")
                XCTAssertTrue(counts.contains { $0 > 1 })
            }
            guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { throw VaultError.locked }
            view.cacheDisplay(in: view.bounds, to: bitmap)
            guard let data = bitmap.representation(using: .png, properties: [:]) else { throw VaultError.locked }
            try data.write(to: URL(fileURLWithPath: "/private/tmp/ssh-hub-vault-" + name + ".png")); window.contentView = nil
        }
        let model = VaultWorkspace(config: root.appendingPathComponent("config"), file: root.appendingPathComponent("SSH Hub.sqlite3"))
        model.installBridge()
        let session = HubSession(vault: model)
        try render("selection", VaultGateView(session: session, model: model))
        try model.createEmpty(password: "owned-render-master-password"); model.lock()
        for _ in 0..<200 where session.closing { try await Task.sleep(for: .milliseconds(10)) }
        try render("unlock", VaultGateView(session: session, model: model))
        try model.open("owned-render-master-password")
        for _ in 0..<200 where session.closing { try await Task.sleep(for: .milliseconds(10)) }
        session.start()
        let store = try XCTUnwrap(session.store)
        var record = LocalConnectionRecord()
        record.title = "Тестовый сервер"
        record.host = "127.0.0.1"
        record.user = "fixture"
        record.port = "2222"
        record.extraOptions = [SSHOption(key: "ProxyCommand", value: "/usr/bin/false")]
        let label = try RecordEnvironment.makeCustom(badge: "ДЦ-2", title: "Запасная площадка и оборудование второго дата-центра", color: .teal)
        try store.createRecordEnvironment(label)
        try render("environment-create", CreateEnvironmentView { _ in }.environmentObject(store)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(nsColor: .windowBackgroundColor)), width: 432, height: 360)
        XCTAssertTrue(store.addFolder("Серверы", appearance: .init(environment: .init(label: label))))
        try store.commitRecord(record, expected: [], appearance: .init(), group: "Серверы", ssh: nil, template: nil)
        store.selected = store.profileEntries.first?.id
        try render("compact-selection", ConnectionTreeView().environmentObject(store)
            .background(Color(nsColor: .windowBackgroundColor)), width: 360, height: 160)

        let consoleConfig = root.appendingPathComponent("console-config")
        try Data("Host *\n    ProxyCommand /usr/bin/false\n".utf8).write(to: consoleConfig)
        var consoleEntry = try XCTUnwrap(store.profileEntries.first)
        consoleEntry.connectionFile = consoleConfig
        XCTAssertEqual(store.recordEnvironment(consoleEntry), label)
        let console = ConsoleSession(entry: consoleEntry, title: "Тестовая консоль", config: consoleConfig)
        defer { console.disconnect() }
        let consoleView = console.terminal()
        consoleView.feed(text: "Тестовый вывод\r\n")
        console.toggleFiles(in: store)
        let files = try XCTUnwrap(console.files)
        files.restore(path: nil, localPath: root.path)
        let localNames = files.localEntries.map(\.id)
        files.disconnect()
        XCTAssertFalse(localNames.isEmpty)
        XCTAssertEqual(files.localEntries.map(\.id), localNames)
        XCTAssertEqual(files.phase, .disconnected)
        XCTAssertEqual(files.entry.user, "fixture")
        XCTAssertEqual(files.entry.port, "2222")
        try render("console-files", ConsolePane(session: console).environmentObject(store), width: 880, height: 660)
        try render("console-files-compact", ConsolePane(session: console).environmentObject(store), width: 420, height: 590)
        let desktop = DesktopSession(entry: SSHAlias(name: "VNC fixture", source: root, line: 1, recordKind: .vnc), config: root)
        let screen = try XCTUnwrap(CGContext(data: nil, width: 1920, height: 480, bitsPerComponent: 8, bytesPerRow: 0,
                                             space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipFirst.rawValue))
        screen.setFillColor(red: 0.1, green: 0.22, blue: 0.37, alpha: 1)
        screen.fill(CGRect(x: 0, y: 0, width: 1920, height: 480))
        desktop.image = screen.makeImage()
        desktop.status = "VNC · 1920 × 480"
        desktop.connected = true
        desktop.telemetry.record(VNCStatistics(encoding: "ZRLE", framesPerSecond: 15, bytesPerSecond: 20_000, receivedBytes: 120_000))
        try render("vnc", DesktopPageView(session: desktop).background(Color(nsColor: .windowBackgroundColor)), width: 920, height: 320)
        desktop.setViewOnly(true)
        try render("vnc-compact", DesktopPageView(session: desktop).background(Color(nsColor: .windowBackgroundColor)), width: 420, height: 240)
        desktop.stop()
        console.toggleFiles(in: store)
        XCTAssertFalse(console.showingFiles)
        XCTAssertTrue(console.files === files)
        XCTAssertTrue(console.view === consoleView)
        console.disconnect()
        XCTAssertNil(console.files)

        model.endpoint.enabled = true
        try model.renameDatabase("Рабочая база")
        try render("login", Form { VaultAccessSettingsView(model: model); VaultSettingsView(model: model) }.formStyle(.grouped).environmentObject(store))
        let endpoint = VaultSyncEndpoint(enabled: true, address: "https://fixture.invalid", username: "demo")
        let account = VaultCloudSession(server: endpoint.address, token: "synthetic-token", username: "demo", role: "admin", vault: endpoint.vault, expiresAt: Date().timeIntervalSince1970 + 3600)
        try model.database?.set("sync/endpoint", VaultCollection.encode(endpoint))
        try model.database?.set("cloud/session", VaultCollection.encode(account))
        try model.hydrate(store)
        try render("signed-in", Form { VaultSettingsView(model: model) }.formStyle(.grouped).environmentObject(store))
        try render("toolbar-editor", MenuCustomizationView(surface: .toolbar).background(Color(nsColor: .windowBackgroundColor)),
                   width: 780, height: 640)
        try model.database?.set("app/storage-version", VaultCollection.encode(1))
        model.lock()
        for _ in 0..<200 where session.closing { try await Task.sleep(for: .milliseconds(10)) }
        try model.open("owned-render-master-password")
        try render("upgrade", VaultGateView(session: session, model: model), width: 720, height: 640)
        model.lock()
    }

    @MainActor func testAHSPassBadgeShowsForTransferAndBinding() throws {
        _ = NSApplication.shared
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ssh-hub-ahspass-row-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer {
            PortableSecretBridge.install(read: nil, write: nil)
            HubPaths.testingRoot = nil
            AppAccess.testingInstance = nil
            try? FileManager.default.removeItem(at: root)
        }
        HubPaths.testingRoot = root
        AppAccess.testingInstance = AppAccess(storage: RenderingAccess(), databaseGate: true)
        let model = VaultWorkspace(config: root.appendingPathComponent("config"), file: root.appendingPathComponent("vault.sqlite3"))
        model.installBridge()
        let session = HubSession(vault: model)
        try model.createEmpty(password: "owned-ahs-pass-rendering-password")
        defer { model.lock() }
        let database = try XCTUnwrap(model.database)
        let profileData = try XCTUnwrap(database.get("app/profiles"))
        let profiles = try JSONDecoder().decode(HubProfiles.self, from: profileData)
        let repository = SharedCredentialRepository(config: model.config, profileID: profiles.active)
        try repository.write(SharedCredentialDocument(requiresAuthentication: false), expected: repository.load())
        session.start()
        let store = try XCTUnwrap(session.store)
        var record = LocalConnectionRecord()
        record.host = "127.0.0.1"
        record.title = "Fixture"
        try store.commitRecord(record, expected: [], appearance: .init(), group: "", ssh: nil, template: nil)
        let entry = try XCTUnwrap(store.profileEntries.first)
        let vault = store.credentialVault()
        try vault.setServices(.both)

        let outline = NSOutlineView()
        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("connection"))
        outline.addTableColumn(column)
        outline.outlineTableColumn = column
        let coordinator = ConnectionTreeView.Coordinator(store: store)
        coordinator.outline = outline
        outline.dataSource = coordinator
        outline.delegate = coordinator
        func badge() throws -> NSTextField? {
            coordinator.refresh()
            let item = coordinator.outlineView(outline, child: 0, ofItem: nil)
            let view = try XCTUnwrap(coordinator.outlineView(outline, viewFor: column, item: item))
            let stack = try XCTUnwrap(view.subviews.compactMap { $0 as? NSStackView }.first)
            return stack.views.compactMap { $0 as? NSTextField }.first { $0.stringValue == "AHS Pass" }
        }

        let reference = AHSPassReference(origin: "https://pass.example.test", databaseID: "owned",
                                         id: UUID(), title: "Fixture", username: "operator")
        XCTAssertNil(try badge())
        try store.rememberAHSPassTransfer(reference, key: entry.favoriteID)
        XCTAssertEqual(try badge()?.toolTip, "Передано в AHS Pass")
        XCTAssertEqual(vault.document.choice(for: entry.favoriteID), .record)
        var edit = RecordCredentialEdit(key: entry.favoriteID, document: vault.document, scope: vault.repository.scope)
        edit.choice = .ahsPass(reference)
        _ = try store.applyCredentialEdit(edit, target: entry.favoriteID)
        XCTAssertEqual(try badge()?.toolTip, "Вход через AHS Pass")

        if ProcessInfo.processInfo.environment["SSH_HUB_RENDER_VAULT_QA"] == "1" {
            func render<V: View>(_ name: String, _ content: V, width: CGFloat, height: CGFloat) throws {
                let view = NSHostingView(rootView: content.frame(width: width, height: height).preferredColorScheme(.dark))
                view.frame = NSRect(x: 0, y: 0, width: width, height: height)
                let window = NSWindow(contentRect: view.frame, styleMask: [.borderless], backing: .buffered, defer: false)
                window.appearance = NSAppearance(named: .darkAqua)
                window.contentView = view
                defer { window.contentView = nil }
                view.layoutSubtreeIfNeeded()
                let bitmap = try XCTUnwrap(view.bitmapImageRepForCachingDisplay(in: view.bounds))
                view.cacheDisplay(in: view.bounds, to: bitmap)
                try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
                    .write(to: URL(fileURLWithPath: "/private/tmp/ssh-hub-vault-" + name + ".png"))
            }
            try render("password-services", PasswordServicesSettings(vault: vault, workspace: try XCTUnwrap(store.kdbx)), width: 740, height: 300)
            try render("ahs-pass-settings", AHSPassSettingsSheet(vault: vault), width: 740, height: 430)
            try render("ahs-pass-badge", ConnectionTreeView().environmentObject(store), width: 360, height: 120)
        }
    }
}
