import AppKit
import XCTest
@testable import SSHHub

final class VNCViewportTests: XCTestCase {
    func testFitCentersImageAndExcludesLetterboxFromInput() throws {
        let viewport = VNCViewport(remoteSize: CGSize(width: 1280, height: 720),
                                   visibleSize: CGSize(width: 800, height: 600), scale: .fit)
        XCTAssertEqual(viewport.documentSize, CGSize(width: 800, height: 600))
        XCTAssertEqual(viewport.imageRect, CGRect(x: 0, y: 75, width: 800, height: 450))
        XCTAssertNil(viewport.pixel(at: CGPoint(x: 400, y: 74)))
        XCTAssertNil(viewport.pixel(at: CGPoint(x: 400, y: 525)))
        let top = try XCTUnwrap(viewport.pixel(at: CGPoint(x: 0, y: 75)))
        XCTAssertEqual(top.x, 0)
        XCTAssertEqual(top.y, 0)
        let bottom = try XCTUnwrap(viewport.pixel(at: CGPoint(x: 799.9, y: 524.9)))
        XCTAssertEqual(bottom.x, 1279)
        XCTAssertEqual(bottom.y, 719)
        let dragged = try XCTUnwrap(viewport.pixel(at: CGPoint(x: -50, y: 550), dragging: true))
        XCTAssertEqual(dragged.x, 0)
        XCTAssertEqual(dragged.y, 719)
    }

    func testFixedZoomCentersOnlyTheAxisThatFits() throws {
        for (scale, factor) in [(VNCScale.percent100, CGFloat(1)), (.percent150, 1.5), (.percent200, 2)] {
            let viewport = VNCViewport(remoteSize: CGSize(width: 600, height: 480),
                                       visibleSize: CGSize(width: 1024, height: 400), scale: scale)
            XCTAssertEqual(viewport.documentSize, CGSize(width: max(1024, 600 * factor), height: 480 * factor))
            XCTAssertEqual(viewport.imageRect.width, 600 * factor)
            XCTAssertEqual(viewport.imageRect.midX, viewport.documentSize.width / 2)
            XCTAssertEqual(viewport.imageRect.minY, 0)
            let pixel = try XCTUnwrap(viewport.pixel(at: CGPoint(x: viewport.imageRect.midX, y: 120 * factor)))
            XCTAssertEqual(pixel.x, 300)
            XCTAssertEqual(pixel.y, 120)
        }
    }

    @MainActor private func fixture() throws -> (DesktopSession, VNCScrollView, NSWindow, CGContext) {
        _ = NSApplication.shared
        let config = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let entry = SSHAlias(name: "fixture", source: config, line: 1, recordKind: .vnc)
        let session = DesktopSession(entry: entry, config: config)
        let context = try XCTUnwrap(CGContext(data: nil, width: 640, height: 480, bitsPerComponent: 8, bytesPerRow: 0,
                                             space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipFirst.rawValue))
        session.image = try XCTUnwrap(context.makeImage())
        session.connected = true
        session.vncScale = .percent150
        let scroll = VNCScrollView(session: session)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 360, height: 240), styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = scroll
        scroll.layoutSubtreeIfNeeded()
        scroll.refresh()
        return (session, scroll, window, context)
    }

    @MainActor func testNativeScrollConvertsWindowCoordinatesAndKeepsPositionAcrossFrames() throws {
        let (session, scroll, window, context) = try fixture()
        defer { window.contentView = nil; window.close() }
        XCTAssertEqual(scroll.canvas.bounds.size, CGSize(width: 960, height: 720))
        scroll.contentView.scroll(to: NSPoint(x: 150, y: 90))
        session.image = try XCTUnwrap(context.makeImage())
        scroll.refresh()
        let content = scroll.contentView
        XCTAssertEqual(content.bounds.origin, CGPoint(x: 150, y: 90))
        let point = content.convert(CGPoint(x: content.bounds.minX + 30, y: content.bounds.minY + 45), to: nil)
        let pixel = try XCTUnwrap(scroll.canvas.vncViewport?.pixel(at: scroll.canvas.convert(point, from: nil)))
        XCTAssertEqual(pixel.x, 120)
        XCTAssertEqual(pixel.y, 90)
        session.vncScale = .fit
        scroll.refresh()
        scroll.layoutSubtreeIfNeeded()
        XCTAssertEqual(scroll.canvas.bounds.size, scroll.contentSize)
        XCTAssertEqual(content.bounds.origin, .zero)
    }

    @MainActor func testViewOnlyClearsHeldInputAndBlocksNewPresses() throws {
        let (session, scroll, window, _) = try fixture()
        defer { window.contentView = nil; window.close() }
        let canvas = scroll.canvas
        let mouse = try XCTUnwrap(NSEvent.mouseEvent(with: .leftMouseDown, location: CGPoint(x: 60, y: 120),
                                                   modifierFlags: [], timestamp: 0, windowNumber: window.windowNumber,
                                                   context: nil, eventNumber: 1, clickCount: 1, pressure: 1))
        let shift = try XCTUnwrap(NSEvent.keyEvent(with: .flagsChanged, location: .zero, modifierFlags: [.shift],
                                                  timestamp: 0, windowNumber: window.windowNumber, context: nil,
                                                  characters: "", charactersIgnoringModifiers: "", isARepeat: false, keyCode: 56))
        let key = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [.shift],
                                                timestamp: 0, windowNumber: window.windowNumber, context: nil,
                                                characters: "A", charactersIgnoringModifiers: "A", isARepeat: false, keyCode: 0))
        canvas.mouseDown(with: mouse)
        XCTAssertTrue(session.activeVNCCanvas === canvas)
        XCTAssertTrue(canvas.hasPressedInput)
        canvas.flagsChanged(with: shift)
        canvas.keyDown(with: key)
        session.setViewOnly(true)
        XCTAssertFalse(canvas.hasPressedInput)
        canvas.mouseDown(with: mouse)
        canvas.flagsChanged(with: shift)
        canvas.keyDown(with: key)
        XCTAssertFalse(canvas.hasPressedInput)
        session.setViewOnly(false)
        canvas.keyDown(with: key)
        XCTAssertTrue(canvas.hasPressedInput)
        NotificationCenter.default.post(name: NSWindow.didResignKeyNotification, object: window)
        XCTAssertFalse(canvas.hasPressedInput)
    }
}
