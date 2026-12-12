import Foundation
import Darwin

@main struct SFTPTests {
    static func check(_ condition: Bool, _ message: String) {
        if !condition { fatalError(message) }
    }
    static func rejects(_ message: String, _ action: () throws -> Void) {
        do { try action(); fatalError("Expected failure: " + message) } catch {}
    }
    static func exercise(_ connection: SFTPConnection, remote: String, local: URL) throws {
        let name = "тест ' кавычки; $()\nданные.bin"
        let payload = Data((0..<1_200_123).map { UInt8(truncatingIfNeeded: $0 * 37) })
        let source = local.appendingPathComponent(name); try payload.write(to: source)
        let remoteFile = try SFTPConnection.child(remote, name)
        var reports: [SFTPProgress] = []
        connection.prepareTransfer(); try connection.upload(source, to: remoteFile) { reports.append($0) }
        check(reports.last?.completed == UInt64(payload.count), "upload progress")
        let listing = try connection.list(remote)
        check(listing.contains { $0.name == name && $0.attributes.size == UInt64(payload.count) }, "binary listing with special name")
        let destination = local.appendingPathComponent("download.bin")
        connection.prepareTransfer(); try connection.download(remoteFile, to: destination) { reports.append($0) }
        check(try! Data(contentsOf: destination) == payload, "byte-exact pipelined download")
        rejects("remote overwrite") { try connection.upload(source, to: remoteFile) { _ in } }
        rejects("local overwrite") { try connection.download(remoteFile, to: destination) { _ in } }
        check(try! Data(contentsOf: destination) == payload, "local collision preserves data")
        let symlink = local.appendingPathComponent("link.bin")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: source)
        rejects("symlink upload") { try connection.upload(symlink, to: remote + "/bad-link") { _ in } }
        rejects("symlink destination") { try connection.download(remoteFile, to: symlink) { _ in } }
        rejects("remote symlink") { try connection.download(symlink.path, to: local.appendingPathComponent("bad-download")) { _ in } }
        let folder = remote + "/Новая папка ' ; $(x)"; try connection.mkdir(folder)
        check(try! connection.list(folder).isEmpty, "empty directory")
        check(try! connection.attributes(folder).isDirectory, "directory attributes")
        rejects("mkdir conflict") { try connection.mkdir(folder) }
        let empty = local.appendingPathComponent("empty"); try Data().write(to: empty)
        connection.prepareTransfer(); try connection.upload(empty, to: remote + "/empty") { _ in }
        try connection.download(remote + "/empty", to: local.appendingPathComponent("empty-download")) { _ in }
        check(try! Data(contentsOf: local.appendingPathComponent("empty-download")).isEmpty, "zero-byte transfer")
        connection.prepareTransfer()
        rejects("upload cancellation") {
            try connection.upload(source, to: remote + "/cancelled-upload") { state in if state.completed > 0 { connection.cancelTransfer() } }
        }
        check(!(try! connection.list(remote)).contains { $0.name == "cancelled-upload" || $0.name.hasPrefix(".ssh-aliases-") }, "cancelled upload cleanup")
        connection.prepareTransfer()
        rejects("download cancellation") {
            try connection.download(remoteFile, to: local.appendingPathComponent("cancelled-download")) { state in if state.completed > 0 { connection.cancelTransfer() } }
        }
        check(!FileManager.default.fileExists(atPath: local.appendingPathComponent("cancelled-download").path), "cancelled download never published")
        check(!(try! FileManager.default.contentsOfDirectory(atPath: local.path)).contains { $0.hasPrefix(".ssh-aliases-") }, "local temporary files cleaned")
        connection.prepareTransfer()
        let tree = local.appendingPathComponent("Folder ' ; $(safe)")
        try FileManager.default.createDirectory(at: tree.appendingPathComponent("nested/empty"), withIntermediateDirectories: true)
        try payload.write(to: tree.appendingPathComponent("nested/данные.bin"))
        try Data().write(to: tree.appendingPathComponent(".hidden"))
        let remoteTree = remote + "/tree"
        try connection.uploadTree(tree, to: remoteTree) { _ in }
        let downloadedTree = local.appendingPathComponent("tree-copy")
        try connection.downloadTree(remoteTree, to: downloadedTree) { _ in }
        check(try! Data(contentsOf: downloadedTree.appendingPathComponent("nested/данные.bin")) == payload, "recursive bytes exact")
        check(FileManager.default.fileExists(atPath: downloadedTree.appendingPathComponent("nested/empty").path), "empty nested directory")
        check(FileManager.default.fileExists(atPath: downloadedTree.appendingPathComponent(".hidden").path), "hidden file included")
        rejects("folder collision upload") { try connection.uploadTree(tree, to: remoteTree) { _ in } }
        rejects("folder collision download") { try connection.downloadTree(remoteTree, to: downloadedTree) { _ in } }
        try FileManager.default.createSymbolicLink(at: tree.appendingPathComponent("link"), withDestinationURL: source)
        rejects("folder containing symlink") { try connection.uploadTree(tree, to: remote + "/bad-tree") { _ in } }
        check(!(try! connection.list(remote)).contains { $0.name == "bad-tree" }, "upload preflight prevents partial folder on unsupported links")
        let cancelledTree = local.appendingPathComponent("cancelled-tree")
        rejects("recursive cancellation") { try connection.downloadTree(remoteTree, to: cancelledTree) { state in if state.completed > 0 { connection.cancelTransfer() } } }
        check(!FileManager.default.fileExists(atPath: cancelledTree.path), "cancelled directory download never published")
        check(!(try! FileManager.default.contentsOfDirectory(atPath: local.path)).contains { $0.hasPrefix(".ssh-hub-") }, "directory staging cleaned")
        connection.prepareTransfer()
        check(try! connection.realpath(folder) == folder, "connection remains usable after cancellation")
        let renamed = remote + "/renamed.bin"
        try connection.renameEntry(in: remote, name: name, to: "renamed.bin")
        check(try! connection.attributes(renamed).size == UInt64(payload.count), "remote rename preserves bytes")
        rejects("rename collision") { try connection.renameEntry(in: remote, name: "renamed.bin", to: "empty") }
        check(try! connection.attributes(renamed).size == UInt64(payload.count), "failed rename preserves original")
        rejects("rename traversal") { try connection.renameEntry(in: remote, name: "renamed.bin", to: "../outside") }
        let retryTree = local.appendingPathComponent("retry-source")
        try FileManager.default.createDirectory(at: retryTree.appendingPathComponent("nested"), withIntermediateDirectories: true)
        try payload.write(to: retryTree.appendingPathComponent("nested/large.bin"))
        let recovery = SFTPUploadRecovery(), retryRemote = remote + "/retry-tree"
        connection.prepareTransfer()
        rejects("recoverable upload interruption") {
            try connection.uploadRecovering(retryTree, to: retryRemote, recovery: recovery) { state in if state.completed > 0 { connection.cancelTransfer() } }
        }
        connection.prepareTransfer()
        try connection.uploadRecovering(retryTree, to: retryRemote, recovery: recovery) { _ in }
        let retryDownload = local.appendingPathComponent("retry-download")
        try connection.downloadTree(retryRemote, to: retryDownload) { _ in }
        check(try! Data(contentsOf: retryDownload.appendingPathComponent("nested/large.bin")) == payload, "retry resumes own partial directories with exact file bytes")
        try connection.uploadRecovering(retryTree, to: retryRemote, recovery: recovery) { _ in }
        try Data("changed".utf8).write(to: retryTree.appendingPathComponent("nested/large.bin"))
        rejects("retry cannot silently skip changed source") { try connection.uploadRecovering(retryTree, to: retryRemote, recovery: recovery) { _ in } }
        let remoteLink = URL(fileURLWithPath: remote).appendingPathComponent("delete-link")
        try FileManager.default.createSymbolicLink(at: remoteLink, withDestinationURL: retryDownload)
        try connection.deleteTree(remoteLink.path)
        check(FileManager.default.fileExists(atPath: retryDownload.appendingPathComponent("nested/large.bin").path), "deleting link never traverses destination")
        try connection.deleteTree(retryRemote)
        rejects("recursive delete removes directory") { _ = try connection.attributes(retryRemote) }
        try connection.deleteTree(renamed)
        rejects("file delete") { _ = try connection.attributes(renamed) }

    }
    static func main() throws {
        if CommandLine.arguments.count > 1, CommandLine.arguments[1] == "--ssh" {
            let args = CommandLine.arguments, client = SFTPConnection(timeout: 5)
            defer { client.dispose() }
            _ = try client.connect(config: URL(fileURLWithPath: args[2]), alias: args[3])
            try exercise(client, remote: args[4], local: URL(fileURLWithPath: args[5]))
            print("PASS: SFTP over SSH and ProxyJump"); return
        }
        if CommandLine.arguments.count > 1, CommandLine.arguments[1] == "--reject-ssh" {
            let args = CommandLine.arguments, client = SFTPConnection(timeout: 3); defer { client.dispose() }
            do { _ = try client.connect(config: URL(fileURLWithPath: args[2]), alias: args[3]); fatalError("Unsafe connection accepted") }
            catch { print("PASS: SSH rejected: " + error.localizedDescription) }; return
        }
        let testConfig = URL(fileURLWithPath: "/private/tmp/fixture/config")
        let direct = "ssh://fixture@[::1]:2201"
        check(SFTPConnection.validTarget(direct), "IPv6 quick connection target")
        check(SFTPConnection.validTarget("ssh://fixture@127.0.0.1:22"), "IPv4 quick connection target")
        check(Array(SFTPConnection.arguments(config: testConfig, alias: direct).suffix(8)) ==
            ["-l", "fixture", "-p", "2201", "-s", "--", "::1", "sftp"], "quick connection preserves host, user and port")
        for target in ["-flag", "alias\n", "ssh://fixture:password@host:22", "ssh://fixture@host:0", "ssh://fixture@host:65536",
                       "ssh://fixture@-host:22", "ssh://fixture@host:22/path", "ssh://fixture@host:22\n"] {
            check(!SFTPConnection.validTarget(target), "reject malformed SFTP target")
        }
        var packet = SFTPPacket(); packet.byte(104); packet.u32(0xabcdef01); packet.u64(UInt64.max); packet.string("имя\n' ; $()")
        check(try packet.readByte() == 104, "byte codec")
        check(try packet.read32() == 0xabcdef01, "uint32 codec")
        check(try packet.read64() == UInt64.max, "uint64 codec")
        check(try packet.readString() == "имя\n' ; $()", "UTF8 codec")
        rejects("truncated packet") { _ = try packet.read32() }
        for name in ["", ".", "..", "../x", "a/b", "a\0b", String(repeating: "a", count: 256)] {
            check(!SFTPConnection.validName(name), "path traversal guard")
        }
        check(try SFTPConnection.child("/", "safe") == "/safe", "root join")
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("sftp-tests-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let remote = root.appendingPathComponent("remote"), local = root.appendingPathComponent("local")
        try FileManager.default.createDirectory(at: remote, withIntermediateDirectories: false)
        try FileManager.default.createDirectory(at: local, withIntermediateDirectories: false)
        let executable = root.appendingPathComponent("server"), config = root.appendingPathComponent("config")
        try Data("#!/bin/sh\nexec /usr/libexec/sftp-server -d \(SSHConfig.shellQuote(remote.path))\n".utf8).write(to: executable)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        try Data("Host test\n HostName localhost\n".utf8).write(to: config)
        let client = SFTPConnection(timeout: 2)
        defer { client.dispose() }
        check(try client.connect(config: config, alias: "test", executable: executable) == remote.path, "subsystem handshake and realpath")
        try exercise(client, remote: remote.path, local: local)
        client.close()
        rejects("disconnect") { _ = try client.list(remote.path) }
        // Simulate an idle peer going away, without a list/transfer to discover the closed pipe.
        let idleServer = root.appendingPathComponent("idle-server"), pidFile = root.appendingPathComponent("peer.pid")
        try Data("#!/bin/sh\necho $$ > \(SSHConfig.shellQuote(pidFile.path))\nexec /usr/libexec/sftp-server -d \(SSHConfig.shellQuote(remote.path))\n".utf8).write(to: idleServer)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: idleServer.path)
        let idle = SFTPConnection(timeout: 2), exited = DispatchSemaphore(value: 0)
        defer { idle.dispose() }
        _ = try idle.connect(config: config, alias: "test", executable: idleServer, onTermination: { exited.signal() })
        let pid = Int32(try String(contentsOf: pidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines))!
        check(pid > 1 && Darwin.kill(pid, SIGTERM) == 0, "terminate only the idle fixture")
        check(exited.wait(timeout: .now() + 3) == .success && !idle.isConnected, "idle SFTP exit reported without a file operation")
        // A silent subsystem must time out and dispose its process.
        let silent = root.appendingPathComponent("silent")
        try Data("#!/bin/sh\nexec /bin/sleep 10\n".utf8).write(to: silent)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: silent.path)
        let stalled = SFTPConnection(timeout: 0.3), start = Date()
        rejects("stalled subsystem") { _ = try stalled.connect(config: config, alias: "test", executable: silent) }
        stalled.dispose(); check(Date().timeIntervalSince(start) < 3, "bounded timeout")
        print("PASS: SFTP codec, real subsystem, listings, pipelined transfers, names, collisions, links, recursive folders, cancellation, cleanup and timeout")
    }
}
