import Foundation

@main struct WorkspaceTests {
    static func require(_ value: @autoclosure () -> Bool, _ message: String) throws {
        if !value() { throw ConfigError.message("FAIL: " + message) }
    }
    static func legacySSHCompatibility(in root: URL) throws {
        let file = root.appendingPathComponent("legacy-config")
        let original = "Host switch peer\n HostName 192.0.2.1\n KexAlgorithms curve25519-sha256 # existing\n HostKeyAlgorithms ssh-ed25519 # existing signature\n Ciphers aes256-ctr # existing cipher\n"
        try original.write(to: file, atomically: true, encoding: .utf8)
        let config = SSHConfig(url: file)
        let before = try config.load().aliases[0]
        var draft = AliasDraft(entry: before)
        draft.legacySSHCompatibility = true
        _ = try config.update(config.editSnapshot(before), draft: draft)
        let enabled = try config.load().aliases
        try require(enabled.first?.value("KexAlgorithms") == "+diffie-hellman-group14-sha1", "legacy exchange applies to the selected host")
        try require(enabled.last?.value("KexAlgorithms") == "curve25519-sha256", "other aliases in the original block retain their algorithms")
        try require(enabled.first?.value("HostKeyAlgorithms") == "+ssh-rsa", "legacy signatures apply to the selected host")
        try require(enabled.last?.value("HostKeyAlgorithms") == "ssh-ed25519", "other aliases retain their host signatures")
        try require(enabled.first?.value("Ciphers") == "+aes128-cbc", "legacy cipher applies to the selected host")
        try require(enabled.last?.value("Ciphers") == "aes256-ctr", "other aliases retain their ciphers")
        draft = AliasDraft(entry: enabled[0]); draft.legacySSHCompatibility = false
        _ = try config.update(config.editSnapshot(enabled[0]), draft: draft)
        let disabled = try config.load()
        try require(disabled.aliases.first?.value("KexAlgorithms") == "curve25519-sha256", "disabling restores existing custom algorithms")
        try require(disabled.aliases.first?.value("HostKeyAlgorithms") == "ssh-ed25519", "disabling restores existing custom host signatures")
        try require(disabled.aliases.first?.value("Ciphers") == "aes256-ctr", "disabling restores existing custom ciphers")
        try require(String(decoding: disabled.data, as: UTF8.self).contains("# existing"), "legacy mode retains existing comments")
    }

    static func main() throws {
        try streamConnections()
        try folderRenaming()
        try environmentLabels()
        try tabReturnNavigation()
        try profileFolders()
        try namedMapSnapshots()
        if CommandLine.arguments.contains("--maps-only") {
            print("Workspace named-map tests passed: legacy compatibility, multiple maps, pane/window/style persistence, malformed keys and duplicate identity")
            return
        }
        let a = WorkspaceTab.page(UUID()), b = WorkspaceTab.console(UUID()), c = WorkspaceTab.console(UUID())
        var layout = WorkspaceLayout()
        layout.select(a); layout.select(b); layout.move(b, to: .secondary)
        try require(layout.split == .columns && layout.primary == [a] && layout.secondary == [b], "move creates one tab in each pane")
        layout.focus(.primary); layout.select(c)
        try require(layout.primarySelection == c && layout.secondarySelection == b, "independent selected tabs")
        layout.select(b)
        try require(layout.focused == .secondary && layout.primary == [a, c], "selecting other pane preserves both selections")
        layout.arrange(.rows)
        try require(layout.secondarySelection == b && layout.primarySelection == c, "orientation change preserves tabs")
        let replacement = WorkspaceTab.console(UUID()); layout.replace(b, with: replacement)
        try require(layout.secondarySelection == replacement && layout.secondary == [replacement], "reconnect retains pane")
        layout.remove(c)
        try require(layout.primarySelection == a && layout.secondarySelection == replacement, "closing one pane leaves the other intact")
        layout.arrange(.none)
        try require(layout.primary == [a, replacement] && layout.primarySelection == replacement && layout.secondary.isEmpty, "collapse retains all sessions and focus")
        layout.move(a, to: .secondary); layout.move(a, to: .primary)
        try require(Set(layout.primary).count == layout.primary.count && layout.secondary.isEmpty, "moving cannot duplicate a native view")
        layout.remove(a); layout.remove(replacement)
        try require(layout.primarySelection == nil && layout.secondarySelection == nil, "closing last tabs clears stale selections")
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ssh-hub-workspace-test-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try legacySSHCompatibility(in: root)
        let commandRepository = SavedCommandsRepository(root: root.appendingPathComponent("commands"))
        let command = SavedConsoleCommand(title: "Каталог", text: "pwd")
        var commandSet = SavedCommandSet(commands: [command])
        try require(commandSet.input(for: command) == Data("pwd".utf8), "no implicit Enter by default")
        commandSet.sendEnter = true
        try require(commandSet.input(for: command) == Data("pwd\r".utf8), "per-record Enter setting")
        try commandRepository.write(commandSet, key: "first")
        let loadedCommands = try commandRepository.load("first")
        try require(loadedCommands == commandSet, "commands and Enter survive restart")
        let otherCommands = try commandRepository.load("second")
        try require(otherCommands.commands.isEmpty, "per-record isolation")
        let commandPermissions = try FileManager.default.attributesOfItem(atPath: commandRepository.file("first").path)[.posixPermissions] as? Int
        try require(commandPermissions == 0o600, "commands stored privately")
        var invalid = commandSet; invalid.commands[0].text = "pwd\nwhoami"
        try require(invalid.validation != nil, "newlines cannot bypass Enter preference")
        invalid.commands[0].text = "\u{1b}[2J"
        try require(invalid.validation != nil, "terminal control sequences rejected")
        let file = root.appendingPathComponent("config")
        let original = "Host server\n HostName 127.0.0.1\n User tester\n IdentityFile ~/.ssh/test-key\n IdentitiesOnly yes\n # keep comment\nHost backup\n HostName 127.0.0.2\n"
        try original.write(to: file, atomically: true, encoding: .utf8)
        let config = SSHConfig(url: file), entry = try config.load().aliases[0]
        var draft = AliasDraft(entry: entry); draft.authentication = .password
        let preview = try SSHConfig.editedPreview(config.editSnapshot(entry), draft: draft)
        try require(preview.contains("PubkeyAuthentication \"no\""), "password disables public-key attempts")
        try require(preview.contains("IdentityFile ~/.ssh/test-key"), "key path survives mode changes")
        let change = try config.update(config.editSnapshot(entry), draft: draft)
        let passwordEntry = try config.load().aliases.first { $0.name == "server" }!
        try require(passwordEntry.authentication == .password, "password mode reloads")
        let ssh = Process(); ssh.executableURL = URL(fileURLWithPath: "/usr/bin/ssh"); ssh.arguments = ["-G", "-F", file.path, "server"]
        let output = Pipe(); ssh.standardOutput = output; ssh.standardError = FileHandle.nullDevice
        try ssh.run(); let resolved = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self); ssh.waitUntilExit()
        try require(ssh.terminationStatus == 0 && (resolved.contains("pubkeyauthentication no") || resolved.contains("pubkeyauthentication false")) && resolved.contains("passwordauthentication yes"), "OpenSSH recognizes password mode")
        draft.authentication = .key; _ = try config.update(config.editSnapshot(passwordEntry), draft: draft)
        let keyEntry = try config.load().aliases.first { $0.name == "server" }!
        try require(keyEntry.authentication == .key && keyEntry.value("PasswordAuthentication") == nil, "key switch clears previous password overrides")
        draft.authentication = .automatic; _ = try config.update(config.editSnapshot(keyEntry), draft: draft)
        let automaticEntry = try config.load().aliases.first { $0.name == "server" }!
        try require(automaticEntry.value("PreferredAuthentications") == nil, "automatic restores config defaults")
        draft.authentication = .keyAndPassword
        _ = try config.update(config.editSnapshot(automaticEntry), draft: draft)
        let jointEntry = try config.load().aliases.first { $0.name == "server" }!
        try require(jointEntry.authentication == .keyAndPassword && jointEntry.authentication.usesPassword, "joint mode survives config reload")
        let jointProcess = Process(), jointOutput = Pipe()
        jointProcess.executableURL = URL(fileURLWithPath: "/usr/bin/ssh"); jointProcess.arguments = ["-G", "-F", file.path, "server"]
        jointProcess.standardOutput = jointOutput; jointProcess.standardError = FileHandle.nullDevice
        try jointProcess.run(); let jointResolved = String(decoding: jointOutput.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self); jointProcess.waitUntilExit()
        try require(jointProcess.terminationStatus == 0 && jointResolved.contains("preferredauthentications publickey,password,keyboard-interactive") && jointResolved.contains("passwordauthentication yes") && (jointResolved.contains("pubkeyauthentication true") || jointResolved.contains("pubkeyauthentication yes")), "OpenSSH enables key first and password fallback")
        try require(jointEntry.value("IdentityFile") == entry.value("IdentityFile"), "joint mode retains key path")
        let jointTransfer = try AliasTransfer.decode(AliasTransfer(aliases: [TransferAlias(jointEntry, group: "", favorite: false)]).encode())
        try require(jointTransfer.aliases[0].authentication == .keyAndPassword, "joint mode export compatibility")
        let transferred = TransferAlias(passwordEntry, group: "Дом/Серверы", favorite: false)
        let restored = try AliasTransfer.decode(AliasTransfer(aliases: [transferred]).encode())
        try require(restored.aliases[0].draft.authentication == .password, "auth survives export/import")
        let tree = ConnectionTree.build(entries: [entry, keyEntry], groups: [entry.favoriteID: "Дом/Серверы"], folders: ["Работа/Пустая"], title: { $0.name })
        try require(tree.count == 2 && tree[0].title == "Дом" && tree[0].children[0].title == "Серверы", "nested folders are deterministic")
        try require(ConnectionTree.normalized("Дом\\Серверы/") == "Дом/Серверы", "path normalization")
        try require(!ConnectionTree.validPath("Дом/../сервер") && !ConnectionTree.validPath("\n"), "invalid folders rejected")
        let first = SSHAlias(name: "alpha", source: file, line: 100), second = SSHAlias(name: "beta", source: file, line: 101), third = SSHAlias(name: "gamma", source: file, line: 102)
        let ids = [first.favoriteID, second.favoriteID, third.favoriteID]
        let reordered = ConnectionTree.movedOrder(ids, moving: third.favoriteID, before: first.favoriteID)
        try require(reordered == [third.favoriteID, first.favoriteID, second.favoriteID], "record reorder before first")
        try require(ConnectionTree.movedOrder(reordered, moving: third.favoriteID, before: nil) == ids, "record reorder to end")
        var assignments = [first.favoriteID: "Дом", second.favoriteID: "Дом"]
        assignments[third.favoriteID] = "Дом"
        let orderedTree = ConnectionTree.build(entries: [first, second, third], groups: assignments, folders: ["Пустая"], order: ["Дом": reordered], title: { $0.name })
        try require(ConnectionTree.siblings(in: orderedTree, parent: "Дом").map(\.orderID) == reordered, "manual sibling order independent of alphabetical titles")
        let orderRoundTrip = try JSONDecoder().decode([String: [String]].self, from: JSONEncoder().encode(["Дом": reordered]))
        try require(orderRoundTrip["Дом"] == reordered && ConnectionTree.siblings(in: orderedTree, parent: "Пустая").isEmpty, "manual order persistence and empty folder")
        let mixed = [first.favoriteID: "Дом", second.favoriteID: "Работа", third.favoriteID: "Дом"]
        let moveTree = ConnectionTree.build(entries: [first, second, third], groups: mixed, folders: ["Дом", "Работа"],
                                            order: ["Дом": [third.favoriteID, first.favoriteID]], title: { $0.name })
        let dragged: Set<String> = [second.favoriteID, third.favoriteID]
        let moved = ConnectionTree.recordMove(dragged, to: "Дом", before: first.favoriteID, in: moveTree, groups: mixed, order: [:])
        try require(moved?.order["Дом"] == [third.favoriteID, second.favoriteID, first.favoriteID], "multi-record move uses the visible source order")
        try require(moved?.order["Работа"] == [] && moved?.groups[second.favoriteID] == "Дом", "move updates both folders")
        try require(ConnectionTree.movedOrder(ids, moving: Array(ids.prefix(2)), before: ids[1]) == ids, "drop onto own selection preserves adjacent order")
        let rootMove = ConnectionTree.recordMove(dragged, to: "", before: "folder:Работа", in: moveTree, groups: mixed, order: [:])
        try require(rootMove?.groups[third.favoriteID] == nil && rootMove?.order[""] == ["folder:Дом", third.favoriteID, second.favoriteID, "folder:Работа"], "multi-record drop into root")
        try require(ConnectionTree.recordMove(dragged.union(["stale"]), to: "", before: nil, in: moveTree, groups: mixed, order: [:]) == nil, "stale selection cannot move partially")
        let launch = ConsoleLaunch.ssh(SSHAlias(name: "-danger", source: file, line: 1), config: file)
        try require(Array(launch.arguments.suffix(2)) == ["--", "-danger"], "alias cannot inject SSH options")
        try require(!launch.arguments.contains(where: { $0.contains("StrictHostKeyChecking=no") || $0.contains("UserKnownHostsFile=/dev/null") }), "host-key checking preserved")
        try require(launch.environment["TERM"] == "xterm-256color", "terminal environment")
        let account = SSHPasswordStore.account(for: entry, config: file)
        var converted = entry; converted.localID = UUID(); converted.originIdentity = SSHRecordIdentity(source: entry.source, name: entry.name)
        try require(account == SSHPasswordStore.account(for: converted, config: file), "detached alias retains password account")
        let renamedConverted = SSHAlias(name: "renamed", source: converted.source, line: 0, options: converted.options, localID: converted.localID, originIdentity: converted.originIdentity)
        try require(account == SSHPasswordStore.account(for: renamedConverted, config: file), "renamed detached alias retains password account")
        let different = SSHAlias(name: entry.name, source: file, line: 1, options: [SSHOption(key: "HostName", value: "other.example"), SSHOption(key: "User", value: entry.user)])
        try require(account != SSHPasswordStore.account(for: different, config: file), "password bound to destination")
        try require(!SSHLoginServer.canUseStoredPassword(SSHLoginRequest(prompt: "password:", hint: "confirm")), "host trust prompt never receives password")
        try require(!SSHLoginServer.canUseStoredPassword(SSHLoginRequest(prompt: "OTP:", hint: "")), "MFA never receives saved password")
        try require(!SSHLoginServer.canUseStoredPassword(SSHLoginRequest(prompt: "password:", hint: "none")), "notification never receives saved password")
        // The fixture is a local socket exchange, without any real Keychain data or server connection.
        let dummy = "fixture-secret-" + UUID().uuidString
        let server = try SSHLoginServer(password: dummy, destination: "fixture")
        let helper = Process(); helper.executableURL = URL(fileURLWithPath: CommandLine.arguments[1]); helper.arguments = ["tester@fixture's password: "]
        helper.environment = ["SSH_HUB_LOGIN_SOCKET": server.path]
        let pipe = Pipe(); helper.standardOutput = pipe
        try helper.run(); let received = pipe.fileHandleForReading.readDataToEndOfFile(); helper.waitUntilExit(); server.stop()
        try require(String(decoding: received, as: UTF8.self) == dummy + "\n", "saved password delivered by helper")
        try require(!FileManager.default.fileExists(atPath: server.path), "login channel cleaned up")
        _ = change
        print("Workspace tests passed: split panes, moves, focus, reconnect, collapse, closing; auth transitions, OpenSSH config, nested tree, export, destination binding, secure askpass channel")
    }

    static func streamConnections() throws {
        let address = "rtsps://camera.example.test/live?channel=1&quality=main"
        let config = URL(fileURLWithPath: "/tmp/owned-workspace-test-ssh-config")
        let quick = try QuickConnectionTarget(address, kind: .rtsps)
        let entry = try quick.entry(kind: .rtsps, user: "", config: config)
        let record = try QuickConnectionTarget.record(from: entry)
        let decoded = try JSONDecoder().decode(LocalConnectionRecord.self, from: JSONEncoder().encode(record))
        try require(decoded == record && entry.canConnect && !entry.isConsole, "stream survives a save round-trip and opens as a session")
        try require(record.transport?.streamAuthentication != true, "existing unauthenticated video remains anonymous")
        let authorized = RecordKind.rtsps.streamPlaybackURL(address, username: "Viewer @", password: "p:ss#%")
        let parts = authorized.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false) }
        try require(parts?.user == "Viewer @" && parts?.password == "p:ss#%" && parts?.query == "channel=1&quality=main", "credentials are encoded separately without changing the stream query")
        try require(RecordKind.rtsps.streamPlaybackURL(address, username: "bad:user", password: "p") == nil, "invalid Basic/Digest username")
        try require(RecordKind.rtsps.streamPlaybackURL(address, username: "user", password: String(repeating: "%", count: 100)) == nil, "encoded credentials cannot overflow the transport buffer")
        try require(entry.availabilityEndpoint?.port == 322 && RecordKind.rtsp.defaultPort == "554", "RTSP and RTSPS default ports")
        let playerOptions = ["--mpv-demuxer-lavf-format=rtsp", "--mpv-rtsp-transport=tcp", "--mpv-ytdl=no", "--mpv-tls-verify=yes"]
        try require(RecordKind.rtsps.streamPlayerArguments(address) == playerOptions + ["--mpv-demuxer-lavf-o=tls_verify=1,timeout=5000000", address], "RTSPS is sent to the player with TLS verification")
        let leaf = URL(fileURLWithPath: "/tmp/fixture.pem")
        let privateCertificate = RecordKind.rtsps.streamPlayerArguments(address, trustedLeaf: leaf, certificateName: "camera.example.test")
        try require(privateCertificate == playerOptions + ["--mpv-demuxer-lavf-o=tls_verify=1,timeout=5000000,ca_file=/tmp/fixture.pem,verifyhost=camera.example.test", address], "private leaf and expected certificate name are scoped to this launch")
        try require(RecordKind.rtsps.streamPlayerArguments(address, trustedLeaf: leaf, certificateName: "camera.example.test,tls_verify=0")?.contains(where: { $0.contains("tls_verify=0") }) == false, "certificate names cannot add demuxer options")
        try require(RecordKind.rtsp.streamURL(address) == nil && RecordKind.rtsps.streamURL("rtsps://name:password@camera.example.test/live") == nil, "scheme and credential validation")
        try require(RecordKind.rtsp.streamURL("rtsp://[2001:db8::1]:8554/cam")?.port == 8554, "custom port and IPv6")
    }

    static func profileFolders() throws {
        var state = HubProfiles(); state.discover(["home", "shared"])
        state.assign("shared", to: HubProfiles.workID, enabled: true)
        let legacy = ["VPN", "Shared", "Empty"]
        state.migrateFolders(legacy: legacy, appearances: ["VPN": ConnectionAppearance(name: "fixture"), "Shared": ConnectionAppearance(name: "shared")], groups: ["home": "VPN/Servers", "shared": "Shared"], keys: ["home", "shared"])
        let home = state.profiles.first { $0.id == HubProfiles.homeID }!, work = state.profiles.first { $0.id == HubProfiles.workID }!
        try require(Set(home.folderPaths ?? []) == Set(legacy), "Home receives own and empty legacy folders")
        try require(work.folderPaths == ["Shared"] && work.folderAppearances?["VPN"] == nil, "Work does not inherit Home folders or icons")
        let migrated = state
        state.active = HubProfiles.workID
        state.migrateFolders(legacy: ["Leak"], appearances: [:], groups: [:], keys: [])
        try require(state.profiles == migrated.profiles, "migration is idempotent across profile switching")
        let id = try state.add("Fresh")
        try require(state.profiles.first { $0.id == id }?.folderPaths == [], "new profiles start with no folders")
        let roundtrip = try JSONDecoder().decode(HubProfiles.self, from: JSONEncoder().encode(state))
        try require(roundtrip == state && state.valid, "profile folders survive persistence")
        let old = try JSONDecoder().decode(HubProfile.self, from: Data("{\"id\":\"659F5011-D630-4CB0-87A8-49E923858141\",\"name\":\"Home\"}".utf8))
        try require(old.folderPaths == nil && old.valid, "old profiles remain readable and migrate once")
        var invalid = old; invalid.folderPaths = ["../bad"]
        try require(!invalid.valid, "invalid folder paths rejected")
        print("Profile folder checks passed: legacy ownership, shared records, empty folders, independent profiles, idempotence and persistence")
    }
    static func namedMapSnapshots() throws {
        let profile = UUID(), homeMap = UUID(), workMap = UUID()
        let legacy = EntryPage(section: .topology)
        let first = EntryPage(key: EntryPage.topologyKey(mapID: homeMap, profileID: profile), section: .topology)
        let second = EntryPage(key: EntryPage.topologyKey(mapID: workMap, profileID: profile), section: .topology)
        try require(legacy.topologyMapID(profileID: profile) == profile, "legacy nil-key map retains profile identity")
        try require(first.topologyMapID(profileID: profile) == homeMap && second.topologyMapID(profileID: profile) == workMap, "named map IDs independent within profile")
        try require(EntryPage.topologyKey(mapID: profile, profileID: profile) == nil, "first-map descriptor remains legacy-compatible")
        for key in ["", "record-key", "map:", "map:invalid", "map:" + homeMap.uuidString + ":extra", " map:" + homeMap.uuidString] {
            try require(EntryPage(key: key, section: .topology).topologyMapID(profileID: profile) == nil, "malformed map key rejected")
        }
        try require(EntryPage(key: first.key, section: .documentation).topologyMapID(profileID: profile) == nil, "record page never resolves as map")
        var layout = WorkspaceLayout()
        layout.select(.page(legacy.id)); layout.select(.page(first.id)); layout.move(.page(second.id), to: .secondary)
        let styles = [WorkspaceTab.page(first.id).dragToken: WorkspaceTabStyle(pinned: true, name: "Дом", color: "green")]
        let snapshot = WorkspaceSnapshot(layout: layout, fraction: 0.65, pages: [legacy, first, second], consoles: [], windows: [WorkspaceWindowSnapshot(tab: .page(first.id), frame: "{{100, 100}, {800, 600}}")], paths: [:], tabStyles: styles)
        let restored = try JSONDecoder().decode(WorkspaceSnapshot.self, from: JSONEncoder().encode(snapshot))
        let restoredPages = restored.restorablePages(profileID: profile)
        try require(restoredPages.count == 3 && Set(restoredPages.compactMap { $0.topologyMapID(profileID: profile) }) == [profile, homeMap, workMap], "all distinct maps captured and restored")
        try require(restored.windows.first?.tab == .page(first.id) && restored.tabStyles?[WorkspaceTab.page(first.id).dragToken]?.isPinned == true, "map window and customization retained")
        try require(restored.layout.secondarySelection == .page(second.id) && restored.fraction == 0.65, "multiple maps retain pane selections and sizes")
        // A configuration reload prunes tabs whose connection record was
        // deleted. Map identity uses the same key slot but is not a record:
        // the reopened named map must survive that subsequent reload too.
        let record = EntryPage(key: "fixture-record", section: .documentation)
        let removedRecord = EntryPage(key: "removed-record", section: .sftp)
        let recordTools = EntryPage(key: "removed-record", section: .scanner)
        let globalTools = EntryPage(section: .scanner)
        let loadedRecordKeys: Set<String> = ["fixture-record"]
        let pagesBeforeReload = restoredPages + [record, removedRecord, recordTools, globalTools]
        let pagesAfterReload = pagesBeforeReload.filter { page in
            !page.requiresRecordBinding || page.key.map { loadedRecordKeys.contains($0) } == true
        }
        try require(Set(pagesAfterReload.map(\.id)) == [legacy.id, first.id, second.id, record.id, globalTools.id], "reload preserves named maps and global tools while pruning deleted record pages and keyed tools")
        var layoutAfterReload = restored.layout
        layoutAfterReload.normalize(valid: Set(pagesAfterReload.map { .page($0.id) }))
        let afterReloadSnapshot = WorkspaceSnapshot(layout: layoutAfterReload, fraction: restored.fraction, pages: pagesAfterReload, consoles: [], windows: restored.windows, paths: [:])
        let afterSecondLaunch = try JSONDecoder().decode(WorkspaceSnapshot.self, from: JSONEncoder().encode(afterReloadSnapshot))
        try require(afterSecondLaunch.restorablePages(profileID: profile).contains(where: { $0.id == first.id }) && afterSecondLaunch.layout.secondarySelection == .page(second.id), "named maps still restore after reload and a second quit/relaunch cycle")
        let duplicate = EntryPage(key: first.key, section: .topology)
        let aliasOfLegacy = EntryPage(key: "map:" + profile.uuidString, section: .topology)
        let invalid = EntryPage(key: "map:broken", section: .topology)
        var duplicateLayout = layout; duplicateLayout.select(.page(duplicate.id))
        let duplicated = WorkspaceSnapshot(layout: duplicateLayout, fraction: 0.5, pages: [legacy, aliasOfLegacy, first, second, duplicate, invalid], consoles: [], windows: [], paths: [:])
        let deduplicated = duplicated.restorablePages(profileID: profile)
        try require(deduplicated.count == 3 && deduplicated.contains(where: { $0.id == duplicate.id }) && !deduplicated.contains(where: { $0.id == first.id }), "one page per map, active page preferred")
        var cleanedLayout = duplicateLayout
        cleanedLayout.normalize(valid: Set(deduplicated.map { .page($0.id) }))
        try require(cleanedLayout.active == .page(duplicate.id), "deduplicating preserves active named map")
        let oldData = Data("{\"version\":1,\"layout\":{\"primary\":[],\"secondary\":[],\"focused\":0,\"split\":\"none\"},\"fraction\":0.5,\"pages\":[{\"id\":\"\(legacy.id)\",\"section\":\"topology\"}],\"consoles\":[],\"windows\":[],\"paths\":{}}".utf8)
        let old = try JSONDecoder().decode(WorkspaceSnapshot.self, from: oldData)
        try require(old.restorablePages(profileID: profile).first?.topologyMapID(profileID: profile) == profile && old.tabStyles == nil, "old map snapshot reads without migration or automatic operations")
    }
}

extension WorkspaceTests {
    static func tabReturnNavigation() throws {
        let first = WorkspaceTab.page(UUID()), second = WorkspaceTab.page(UUID()), third = WorkspaceTab.page(UUID()), document = WorkspaceTab.page(UUID())
        var layout = WorkspaceLayout()
        layout.select(first); layout.select(second); layout.select(third); layout.select(first); layout.open(document)
        layout = try JSONDecoder().decode(WorkspaceLayout.self, from: JSONEncoder().encode(layout))
        layout.remove(document)
        try require(layout.active == first, "closing documentation returns to opener rather than adjacent web tab, including after persistence")
        layout.open(document); layout.select(third); layout.select(document); layout.remove(document)
        try require(layout.active == first, "opener has priority over subsequent tab visits")
        layout.open(document); layout.remove(first); layout.select(second); layout.select(document); layout.remove(document)
        try require(layout.active == second, "closed opener falls back to most recently selected remaining tab")
        layout.open(document); layout.remove(third)
        try require(layout.active == document, "closing background tab never steals focus")
        layout.move(second, to: .secondary); layout.select(document); layout.remove(document)
        try require(layout.active == second && layout.focused == .secondary, "return follows opener moved to another pane")
        let replacement = WorkspaceTab.console(UUID())
        layout.open(document); layout.replace(second, with: replacement); layout.remove(document)
        try require(layout.active == replacement, "reconnect migrates opener identity")
        layout.open(document); layout.insert(document, in: .primary); layout.remove(document)
        try require(layout.active == replacement, "drag reordering preserves opener")
        let legacy = Data("{\"primary\":[],\"secondary\":[],\"focused\":0,\"split\":\"none\"}".utf8)
        let old = try JSONDecoder().decode(WorkspaceLayout.self, from: legacy)
        try require(old.active == nil, "legacy snapshot without history remains readable")
        layout.open(document); layout.normalize(valid: [document]); layout.remove(document)
        try require(layout.active == nil, "normalization prunes deleted opener and stale history")
    }
}

extension WorkspaceTests {
    static func environmentLabels() throws {
        let prod = ConnectionAppearance(environment: .init(label: .production))
        let lab = ConnectionAppearance(environment: .init(label: .lab))
        let edge = try RecordEnvironment.makeCustom(badge: "EDGE", title: "Филиалы", color: .green)
        let edgeStyle = ConnectionAppearance(environment: .init(label: edge))
        let suppress = ConnectionAppearance(environment: .init(label: nil))
        var profiles = HubProfiles()
        profiles.profiles[0].folderPaths = ["Sites/Switches", "Sites/Hidden", "Testing"]
        profiles.profiles[0].folderAppearances = ["Sites": prod, "Sites/Switches": lab, "Sites/Hidden": suppress]
        profiles.profiles[1].folderAppearances = ["Sites": ConnectionAppearance(environment: .init(label: .development))]
        let groups = ["server": "Sites/New/Devices", "switch": "Sites/Switches/Rack"]
        let styles = profiles.profiles[0].folderAppearances!
        try require(RecordEnvironment.resolved(inFolder: groups["server"]!, styles: styles) == .production, "implicit subfolders inherit nearest label")
        try require(RecordEnvironment.resolved(inFolder: groups["switch"]!, styles: styles) == .lab, "nearest labeled ancestor wins")
        try require(RecordEnvironment.resolved(inFolder: "Sites/Switches/Rack", styles: ["Sites": prod, "Sites/Switches": edgeStyle]) == edge, "custom folder environment is inherited with its color and title")
        try require(RecordEnvironment.resolved(.init(label: edge), inFolder: groups["switch"]!, styles: styles) == edge, "a record can override a built-in with a custom environment")
        try require(RecordEnvironment.resolved(inFolder: "SitesOther", styles: styles) == nil, "no partial-prefix or root fallback")
        try require(RecordEnvironment.resolved(inFolder: "Sites/Hidden/Sub", styles: styles) == nil, "folder can stop inheritance")
        try require(RecordEnvironment.resolved(.init(label: nil), inFolder: groups["server"]!, styles: styles) == nil, "record can stop inheritance")
        try require(RecordEnvironment.resolved(.init(label: .staging), inFolder: groups["server"]!, styles: styles) == .staging, "record override wins")
        try require(RecordEnvironment.resolved(inFolder: groups["switch"]!, styles: profiles.profiles[1].folderAppearances!) == .development, "folder label belongs to its profile")
        let moved = try FolderRenamePlan(profiles: profiles, groups: groups, keys: Set(groups.keys), old: "Sites", name: "Racks", appearance: prod, parent: "Testing")
        let movedStyles = moved.profiles.profiles[0].folderAppearances!
        try require(movedStyles["Sites"] == nil && movedStyles["Testing/Racks"] == prod && RecordEnvironment.resolved(inFolder: moved.groups["switch"]!, styles: movedStyles) == .lab, "rename and move preserve explicit subtree labels")
        let removed = try FolderRemovalPlan(profiles: moved.profiles, groups: moved.groups, keys: Set(groups.keys), folder: "Testing/Racks/Switches")
        try require(RecordEnvironment.resolved(inFolder: removed.groups["switch"]!, styles: removed.profiles.profiles[0].folderAppearances!) == .production, "removing a folder recomputes promoted records' labels")
    }

    static func folderRenaming() throws {
        var profiles = HubProfiles(); profiles.discover(["first", "shared"]); profiles.assign("shared", to: HubProfiles.workID, enabled: true)
        profiles.profiles[0].folderPaths = ["Parent/Child", "Occupied/Child"]
        profiles.profiles[1].folderPaths = ["Parent/Independent"]
        let groups = ["first": "Parent/Child", "shared": "Parent/Child", "other": "Parent/Independent"]
        let plan = try FolderRenamePlan(profiles: profiles, groups: groups, keys: ["first", "shared"], old: "Parent", name: "Renamed", appearance: .init())
        try require(plan.groups["first"] == "Renamed/Child" && plan.groups["shared"] == "Renamed/Child" && plan.groups["other"] == groups["other"], "folder rename keeps stable record keys and moves active subtree")
        try require(plan.profiles.profiles[1].folderPaths == profiles.profiles[1].folderPaths && plan.profiles.profiles[0].folderPaths?.contains("Renamed/Child") == true, "independent profile folders are not renamed")
        do { _ = try FolderRenamePlan(profiles: profiles, groups: groups, keys: ["first"], old: "Parent", name: "Occupied", appearance: .init()); throw ConfigError.message("FAIL: collision accepted") } catch ConfigError.message(let text) { try require(!text.hasPrefix("FAIL:"), "folder collision rejected") }
        do { _ = try FolderRenamePlan(profiles: profiles, groups: groups, keys: ["first"], old: "Parent", name: "../Bad", appearance: .init()); throw ConfigError.message("FAIL: invalid name accepted") } catch ConfigError.message(let text) { try require(!text.hasPrefix("FAIL:"), "folder invalid path rejected") }
        let moved = try FolderRenamePlan(profiles: profiles, groups: groups, keys: ["first", "shared"],
                                         old: "Parent", name: "Parent", appearance: .init(), parent: "Occupied")
        try require(moved.groups["first"] == "Occupied/Parent/Child", "nesting a folder moves its records and descendants")
        do {
            _ = try FolderRenamePlan(profiles: profiles, groups: groups, keys: ["first"], old: "Parent", name: "Parent", appearance: .init(), parent: "Parent/Child")
            throw ConfigError.message("FAIL: moving into a descendant was accepted")
        } catch ConfigError.message(let text) { try require(!text.hasPrefix("FAIL:"), "folder cycle rejected") }
        let deleted = try FolderRemovalPlan(profiles: moved.profiles, groups: moved.groups,
                                            keys: ["first", "shared"], folder: "Occupied/Parent/Child")
        try require(deleted.groups["first"] == "Occupied/Parent" && deleted.groups["shared"] == "Occupied/Parent",
                    "deletion keeps records and moves them to the parent")
        let promoted = try FolderRemovalPlan(profiles: profiles, groups: groups, keys: ["first", "shared"], folder: "Parent")
        try require(promoted.groups["first"] == "Child" && promoted.profiles.profiles[0].folderPaths?.contains("Child") == true
                    && promoted.profiles.profiles[1].folderPaths == profiles.profiles[1].folderPaths, "deletion promotes subfolders in the active profile")
    }
}
