import SwiftUI
import AppKit
import LocalAuthentication
import Security

struct VaultRecordPayload: Codable {
    var value: BackupRecord
    var totp: TOTPToken?
}
struct VaultSharedPayload: Codable {
    var profile: UUID
    var document: SharedCredentialDocument
    var passwords: [String: String]
    var blockedBindings: [String]? = nil
    static let localCredentialRequired = UUID(uuidString: "E70514AA-C534-482A-BF11-7C049CD88D99")!
}
struct VaultMigrationReaders {
    var authorize: (LAContext) async throws -> Bool
    var password: (SSHAlias, URL) throws -> String?
    var totp: (String) throws -> TOTPToken?
    var shared: (String, UUID, LAContext) throws -> String?
    var auxiliary: (@MainActor (AliasStore, LAContext) throws -> [String: Data])? = nil
    static var live: Self { Self(authorize: { try await $0.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Перенести пароли и MFA в зашифрованную базу SSH Hub") }, password: { try SSHPasswordStore.storedPassword(for: $0, config: $1) }, totp: { try RecordTOTPStore.read($0) }, shared: { try SharedCredentialKeychain().read(scope: $0, id: $1, context: $2) }, auxiliary: { try VaultMigrationData.capture($0, context: $1) }) }
}
struct VaultBuiltinSnapshot: Codable {
    var config: String
    var objects: [String: Data]
    static func includes(_ name: String) -> Bool {
        if name.hasPrefix("ssh-key/") || name.hasPrefix("file-asset/") || name.hasPrefix("secret/") { return true }
        // Window placement, active sessions and host-specific preferences stay
        // encrypted in the database, but are not synchronized between devices.
        if name.hasPrefix("private-file/") {
            let path = String(name.dropFirst(13))
            return !VaultMigrationData.isGeneratedRuntimePath(path) && !["Connections/", "Vaults/", "Updates/", "UpdateStaging/", "SessionLogs/", "AHSPassTransfers/"].contains(where: path.hasPrefix)
        }
        if name.hasPrefix("preferences/") {
            let key = String(name.dropFirst(12))
            return !["workspace", "connectionHistory", "sessionJournal", "NS", "database.", "profiles.v1", "favoriteAliases", "aliasGroups", "connectionAppearance", "last", "window", "selected", "collapsedFolders", "sidebarOrder"].contains(where: { key.hasPrefix($0) })
        }
        return false
    }
    func validate(allowLegacyRuntime: Bool = false) throws {
        guard config.hasPrefix("/"), config.utf8.count <= 4096, !config.contains("\n"), objects.count <= 15000,
              objects.values.reduce(0, { $0 + $1.count }) <= 280_000_000 else { throw VaultError.message("Некорректные встроенные материалы снимка.") }
        for (name, data) in objects {
            guard Self.includes(name) || (allowLegacyRuntime && name.hasPrefix("private-file/") && VaultMigrationData.isGeneratedRuntimePath(String(name.dropFirst(13)))), name.utf8.count <= 8192, !name.contains("\0"), !name.split(separator: "/").contains(".."), data.count <= 100_000_000 else { throw VaultError.message("Недопустимый объект встроенного хранилища.") }
            if name.hasPrefix("ssh-key/") {
                let value = try JSONDecoder().decode(VaultSSHKey.self, from: data)
                try VaultSSHKeys.validate(value)
                guard name == "ssh-key/" + value.id else { throw VaultError.message("Неверный идентификатор SSH-ключа.") }
            }
            if name == RecordEnvironmentCatalog.objectName { _ = try RecordEnvironmentCatalog.decode(data) }
            else if name.hasPrefix("preferences/") { _ = try PropertyListSerialization.propertyList(from: data, format: nil) }
        }
    }
}
struct VaultCollection: Codable, Equatable {
    var format = 1
    var values: [String: Data] = [:]
    mutating func discardGeneratedRuntime() throws {
        guard let data = values["builtin"] else { return }
        var builtin = try JSONDecoder().decode(VaultBuiltinSnapshot.self, from: data)
        try builtin.validate(allowLegacyRuntime: true)
        let filtered = builtin.objects.filter { name, _ in
            !name.hasPrefix("private-file/") || !VaultMigrationData.isGeneratedRuntimePath(String(name.dropFirst(13)))
        }
        guard filtered.count != builtin.objects.count else { return }
        builtin.objects = filtered
        values["builtin"] = filtered.isEmpty ? nil : try Self.encode(builtin)
    }
    func validate() throws {
        guard (1...2).contains(format), values.count <= 1100, values.values.reduce(0, { $0 + $1.count }) <= 300_000_000 else { throw VaultError.message("Снимок синхронизации слишком большой или неподдерживаемый.") }
        if !values.isEmpty {
            guard let data = values["profiles"] else { throw VaultError.message("В снимке отсутствуют профили.") }
            let profiles = try JSONDecoder().decode([HubProfile].self, from: data)
            guard !profiles.isEmpty else { throw VaultError.message("В снимке нет профилей.") }
            let profileIDs = Set(profiles.map(\.id))
            let recordIDs = Set(values.keys.filter { $0.hasPrefix("record/") }.compactMap { UUID(uuidString: String($0.dropFirst(7))) })
            for (name, data) in values where name.hasPrefix("record/") {
                let record = try JSONDecoder().decode(VaultRecordPayload.self, from: data).value
                guard Set(record.profileIDs ?? []).isSubset(of: profileIDs),
                      record.tunnelGatewayID.map(recordIDs.contains) != false,
                      record.winboxGatewayID.map(recordIDs.contains) != false else { throw VaultError.message("Нарушены связи записей снимка.") }
            }
            for (name, data) in values where name.hasPrefix("shared/") {
                let payload = try JSONDecoder().decode(VaultSharedPayload.self, from: data)
                guard profileIDs.contains(payload.profile), (Array(payload.document.bindings.keys) + (payload.blockedBindings ?? [])).allSatisfy({ UUID(uuidString: $0).map(recordIDs.contains) == true }),
                      Set(payload.blockedBindings ?? []).isDisjoint(with: payload.document.bindings.keys) else { throw VaultError.message("Нарушены связи общих учётных данных.") }
            }
        }
        for (name, data) in values {
            if name == "builtin", format >= 2 { try JSONDecoder().decode(VaultBuiltinSnapshot.self, from: data).validate()
            } else if name == "profiles" {
                let profiles = try JSONDecoder().decode([HubProfile].self, from: data)
                guard profiles.count <= 50, profiles.allSatisfy(\.valid), Set(profiles.map(\.id)).count == profiles.count else { throw VaultError.message("Некорректные профили снимка.") }
            } else if name.hasPrefix("record/"), let id = UUID(uuidString: String(name.dropFirst(7))) {
                let record = try JSONDecoder().decode(VaultRecordPayload.self, from: data)
                guard record.value.id == id, record.totp?.valid != false else { throw VaultError.message("Некорректная запись снимка.") }
                let profiles = record.value.profileIDs?.map { HubProfile(id: $0, name: $0.uuidString) }
                var archiveValue = record.value
                if format >= 2 {
                    guard archiveValue.record.aliasName.map({ SSHConfig.matches($0, "^[A-Za-z0-9_][A-Za-z0-9_.-]*$") }) != false else { throw VaultError.message("Недопустимый SSH-алиас снимка.") }
                    archiveValue.record.aliasName = nil; archiveValue.record.aliasSource = nil
                }
                try HubBackup(version: 3, records: [archiveValue], folders: [], folderAppearances: [:], templates: [], profiles: profiles).validate()
            } else if name.hasPrefix("shared/"), UUID(uuidString: String(name.dropFirst(7))) != nil {
                let value = try JSONDecoder().decode(VaultSharedPayload.self, from: data)
                guard name == "shared/" + value.profile.uuidString, value.document.validation == nil, value.passwords.count <= 10000,
                      value.document.recordAHSPass?.isEmpty != false, value.document.services == nil,
                      value.passwords.values.allSatisfy(BackupCredentialSecret.validPassword), Set(value.passwords.keys).isSubset(of: Set(value.document.presets.filter { $0.kdbx == nil }.map { $0.id.uuidString })) else { throw VaultError.message("Некорректные общие учётные данные снимка.") }
            } else { throw VaultError.message("Неизвестный объект снимка синхронизации.") }
        }
    }
    static func encode<T: Encodable>(_ value: T) throws -> Data { let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]; return try encoder.encode(value) }
}

@MainActor final class VaultWorkspace: ObservableObject {
    enum SyncPasswordPrompt: String, Identifiable {
        case firstUpload, existingSnapshot
        var id: Self { self }
    }

    private struct CachedCloudAvatar: Codable {
        let server: String
        let vault: UUID
        let tag: String
        let image: Data
    }

    private struct SavedSyncKey: Codable {
        let server: String
        let vault: UUID
        let key: VaultSyncKey

        func matches(_ endpoint: VaultSyncEndpoint) -> Bool {
            server == endpoint.address && vault == endpoint.vault && key.valid
        }
    }

    private(set) var config: URL
    @Published private(set) var url: URL
    @Published private var customDatabaseName: String?
    @Published private(set) var database: PortableVault?
    @Published private(set) var unlocked = false
    @Published private(set) var requiresUpgrade = false
    @Published var error: String?
    @Published var status: String?
    @Published var busy = false
    @Published var conflicts: [String] = []
    @Published var endpoint = VaultSyncEndpoint()
    @Published private(set) var cloudSession: VaultCloudSession?
    @Published private(set) var cloudAvatar: Data?
    private var cloudAvatarTag: String?
    private(set) var cloudAvatarRevision = UUID()
    @Published private var rejectedCloudToken: String?
    @Published private var savedSyncKey: SavedSyncKey?
    @Published private var syncKeyNeedsPassword = false
    @Published var syncPasswordPrompt: SyncPasswordPrompt?
    var clientFactory: (VaultSyncEndpoint, String) throws -> any VaultSyncTransport = { try VaultSyncClient(endpoint: $0, token: $1) }
    private var pending: (VaultCollection, VaultCollection, VaultCollection, Int)?
    private var task: Task<Void, Never>?
    private var client: (any VaultSyncTransport)?
    private var generation = UUID()
    private let runtimeCache = VaultRuntimeCache()
    private var observer: NSObjectProtocol?
    private var biometricContext: LAContext?
    let biometricStorage: VaultBiometricStorage
    @Published private(set) var biometricEnabled = false
    var onWillLock: (() -> Void)?
    private var terminationObserver: NSObjectProtocol?
    let required: Bool
    var exists: Bool { FileManager.default.fileExists(atPath: url.path) }
    var databaseName: String {
        if let customDatabaseName { return customDatabaseName }
        let name = url.deletingPathExtension().lastPathComponent
        return name.range(of: "^[a-f0-9]{64}$", options: .regularExpression) == nil ? name : "Основная база"
    }
    var syncPasswordRequired: Bool { syncKeyNeedsPassword || savedSyncKey?.matches(endpoint) != true }
    var activeCloudSession: VaultCloudSession? {
        guard let session = cloudSession, session.token != rejectedCloudToken, session.expiresAt > Date().timeIntervalSince1970 else { return nil }
        return session
    }
    func updateCloudSession(_ session: VaultCloudSession, expiresAt: Double) throws {
        guard unlocked, !AppAccess.shared.locked, let database, cloudSession == session, endpoint.enabled,
              endpoint.address == session.server, endpoint.vault == session.vault,
              expiresAt.isFinite, expiresAt > session.expiresAt else { return }
        var renewed = session
        renewed.expiresAt = expiresAt
        try database.set("cloud/session", VaultCollection.encode(renewed))
        cloudSession = renewed
    }
    func rejectCloudSession(_ session: VaultCloudSession) {
        guard unlocked, !AppAccess.shared.locked, cloudSession == session,
              endpoint.address == session.server, endpoint.vault == session.vault else { return }
        rejectedCloudToken = session.token
        clearCloudAvatar()
    }
    private func clearCloudAvatar() {
        cloudAvatar = nil
        cloudAvatarTag = nil
        cloudAvatarRevision = UUID()
    }
    private func applyCloudAvatar(_ image: Data?, tag: String?, session: VaultCloudSession) {
        cloudAvatarTag = tag
        cloudAvatar = image
        let cached: CachedCloudAvatar?
        if let image, let tag { cached = CachedCloudAvatar(server: session.server, vault: session.vault, tag: tag, image: image) }
        else { cached = nil }
        try? database?.set("cloud/avatar", cached.map { try VaultCollection.encode($0) })
    }

    private func matchesCloudAccount(_ session: VaultCloudSession) -> Bool {
        unlocked && !AppAccess.shared.locked && activeCloudSession?.token == session.token &&
            endpoint.address == session.server && endpoint.vault == session.vault
    }
    func refreshCloudAvatar(tag: String?, revision: UUID, client: VaultSyncClient, session: VaultCloudSession) async {
        guard matchesCloudAccount(session), cloudAvatarRevision == revision, tag != cloudAvatarTag else { return }
        guard tag != nil else { applyCloudAvatar(nil, tag: nil, session: session); return }
        guard let reply = try? await client.api("api/v1/avatar", fields: nil),
              let newTag = reply["avatarTag"] as? String, let encoded = reply["png"] as? String,
              let image = CloudAvatar.decode(encoded), !Task.isCancelled,
              matchesCloudAccount(session), cloudAvatarRevision == revision else { return }
        applyCloudAvatar(image, tag: newTag, session: session)
    }
    func changeCloudAvatar(file: URL?) {
        guard !busy, let session = activeCloudSession, matchesCloudAccount(session) else { return }
        let target = endpoint
        let operation = generation
        cloudAvatarRevision = UUID()
        busy = true; error = nil; status = nil
        task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer { if generation == operation { busy = false; client = nil } }
            do {
                let image: Data?
                if let file {
                    image = try await Task.detached(priority: .userInitiated) { try CloudAvatar.prepare(file) }.value
                } else { image = nil }
                try Task.checkCancellation()
                guard generation == operation, matchesCloudAccount(session) else { return }
                let transport = try VaultSyncClient(endpoint: target, token: session.token)
                client = transport
                let field: Any = image.map { $0.base64EncodedString() as Any } ?? NSNull()
                let result = try await transport.api("api/v1/avatar", fields: ["png": field])
                guard generation == operation, matchesCloudAccount(session) else { return }
                cloudAvatarRevision = UUID()
                applyCloudAvatar(image, tag: result["avatarTag"] as? String, session: session)
                status = image == nil ? "Аватар удалён" : "Аватар обновлён"
            } catch {
                if generation == operation, matchesCloudAccount(session) { self.error = error.localizedDescription }
            }
        }
    }
    init(config: URL, root: URL? = nil, file: URL? = nil, required: Bool = false, biometrics: VaultBiometricStorage? = nil) {
        self.config = config; self.required = required; self.biometricStorage = biometrics ?? (required ? VaultBiometricKeychain() : VaultNoBiometrics())
        let base = root ?? HubPaths.applicationSupport.appendingPathComponent(Bundle.main.bundleIdentifier ?? "com.olshaniki.ssh-aliases").appendingPathComponent("Vaults")
        url = file ?? base.appendingPathComponent(VaultCrypto.digest(Data(config.standardizedFileURL.path.utf8)) + ".sqlite3")
        if FileManager.default.fileExists(atPath: url.path) {
            do { database = try PortableVault(url: url) } catch { self.error = error.localizedDescription }
            installBridge()
        }
        if required { installBridge() }
        refreshBiometrics()
        terminationObserver = NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { [weak self] _ in MainActor.assumeIsolated { self?.lock() } }
        observer = NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main) { [weak self] _ in Task { @MainActor in self?.lock() } }
    }
    deinit { if let terminationObserver { NotificationCenter.default.removeObserver(terminationObserver) }; if let observer { NSWorkspace.shared.notificationCenter.removeObserver(observer) }; runtimeCache.clear() }
    func lock() {
        onWillLock?(); biometricContext?.invalidate(); biometricContext = nil
        generation = UUID(); task?.cancel(); client?.cancel(); client = nil; busy = false; pending = nil; conflicts = []
        database?.lock(); unlocked = false; customDatabaseName = nil; cloudSession = nil; rejectedCloudToken = nil; savedSyncKey = nil; syncKeyNeedsPassword = false
        syncPasswordPrompt = nil; clearCloudAvatar()
        endpoint = VaultSyncEndpoint(); error = nil; status = nil; runtimeCache.clear()
        NotificationCenter.default.post(name: RecordTOTPStore.changed, object: nil)
    }
    func installBridge() {
        let database = self.database, runtimeCache = self.runtimeCache
        PortableSecretBridge.install(read: { service, account in
            guard let database else { throw VaultError.message("База хранилища повреждена или недоступна. Доступ к старым секретам автоматически не переключается.") }
            return try database.get(service + "/" + account)
        }, write: { service, account, data in
            guard let database else { throw VaultError.locked }; try database.set(service + "/" + account, data)
        }, materialize: { service, account, name in
            guard let database else { throw VaultError.locked }
            // Hold the database lock through materialization. A concurrent lock
            // waits for this copy, then clears it; no late copy recreates it.
            return try database.transaction {
                guard database.unlocked else { throw VaultError.locked }
                return try runtimeCache.access { cache in
                    if service == "session-log" {
                        let data = try VaultSessionLog.read(account, read: { try database.get($0) })
                        let folder = cache.appendingPathComponent("log-" + VaultCrypto.digest(data))
                        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                        let file = folder.appendingPathComponent("session.log")
                        if !FileManager.default.fileExists(atPath: file.path) { try PrivateMaterialFile.write(data, to: file) }; return file
                    }
                    if service == "ssh-key" {
                        guard let data = try database.get("ssh-key/" + account) else { throw VaultError.locked }
                        let key = try JSONDecoder().decode(VaultSSHKey.self, from: data)
                        try VaultSSHKeys.validate(key)
                        guard key.id == account, ["identity", "identity.pub"].contains(name) else { throw VaultError.locked }
                        let folder = cache.appendingPathComponent("key-" + account)
                        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                        let file = folder.appendingPathComponent(name)
                        if !FileManager.default.fileExists(atPath: file.path) {
                            let value = name == "identity" ? key.privateData : Data((key.publicText ?? "").utf8)
                            guard !value.isEmpty else { throw VaultError.message("Публичный SSH-ключ отсутствует в базе.") }
                            try PrivateMaterialFile.write(value, to: file)
                        }
                        return file
                    }
                    guard !name.isEmpty, name == URL(fileURLWithPath: name).lastPathComponent, name != ".", name != "..", let data = try database.get(service + "/" + account) else { throw VaultError.locked }
                    let folder = cache.appendingPathComponent(VaultCrypto.digest(Data((service + "/" + account).utf8) + Data(VaultCrypto.digest(data).utf8)))
                    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                    let file = folder.appendingPathComponent(name)
                    if !FileManager.default.fileExists(atPath: file.path) { try PrivateMaterialFile.write(data, to: file) }
                    return file
            }
            }
        }, atomic: { body in guard let database else { throw VaultError.locked }; try database.transaction(body) }, list: { service, prefix in
            guard let database else { throw VaultError.locked }; let scope = service + "/"
            return try database.names().filter { $0.hasPrefix(scope + prefix) }.map { String($0.dropFirst(scope.count)) }
        })
    }
    func unlock(_ password: String, store: AliasStore) throws {
        guard !AppAccess.shared.locked else { throw VaultError.locked }
        if database == nil { database = try PortableVault(url: url) }
        do {
            try database!.unlock(password); installBridge(); unlocked = true
            try hydrate(store); try store.localRepository.write(store.localRecords, expected: store.localRecords)
            store.reload(); error = nil; status = "Хранилище разблокировано."
        } catch { lock(); throw error }
    }
    func select(_ file: URL) throws {
        lock(); database = nil; url = file; requiresUpgrade = false
        if exists { database = try PortableVault(url: file) }
        installBridge(); refreshBiometrics(); error = nil; status = nil
    }
    func refreshBiometrics() {
        biometricEnabled = database.map { required ? UserDefaults.standard.bool(forKey: "database.biometry." + $0.biometricAccount) : (try? biometricStorage.contains($0.biometricAccount)) == true } ?? false
    }
    func open(_ password: String) throws {
        if database == nil { database = try PortableVault(url: url) }
        try database!.unlock(password); adoptConfig(); installBridge(); requiresUpgrade = (try database!.get("app/storage-version").map { try JSONDecoder().decode(Int.self, from: $0) } ?? 1) < 2; unlocked = true; error = nil
    }
    private func adoptConfig() {
        guard let database else { return }
        customDatabaseName = (try? database.get("app/database-name")).flatMap { try? JSONDecoder().decode(String.self, from: $0) }
        if let data = try? database.get("app/config"), let path = try? JSONDecoder().decode(String.self, from: data) { config = URL(fileURLWithPath: path) }
        else if let names = try? database.names(), let name = names.first(where: { $0.hasPrefix("records/") }) { config = URL(fileURLWithPath: String(name.dropFirst(8))) }
    }
    func renameDatabase(_ name: String) throws {
        guard unlocked, let database else { throw VaultError.locked }
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.count <= 100, !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw VaultError.message("Введи имя базы длиной от 1 до 100 символов в одну строку.")
        }
        try database.set("app/database-name", VaultCollection.encode(name))
        customDatabaseName = name
    }
    func setBiometrics(_ enabled: Bool) throws {
        guard unlocked, let database else { throw VaultError.locked }
        if enabled { try biometricStorage.write(database.biometricKey(), account: database.biometricAccount) }
        else { try biometricStorage.remove(database.biometricAccount) }
        if required { UserDefaults.standard.set(enabled, forKey: "database.biometry." + database.biometricAccount) }
        refreshBiometrics()
    }
    func openWithBiometrics() async throws {
        guard !busy, let database else { throw VaultError.locked }
        busy = true; let operation = generation, context = LAContext(); biometricContext = context
        context.localizedReason = "Разблокировать базу SSH Hub"; context.touchIDAuthenticationAllowableReuseDuration = 0
        defer { context.invalidate(); if generation == operation { busy = false; biometricContext = nil } }
        let storage = biometricStorage, account = database.biometricAccount
        let key = try await Task.detached { try storage.read(account, context: context) }.value
        guard generation == operation, !Task.isCancelled else { throw VaultError.locked }
        try database.unlock(biometricKey: key); adoptConfig(); installBridge(); requiresUpgrade = (try database.get("app/storage-version").map { try JSONDecoder().decode(Int.self, from: $0) } ?? 1) < 2; unlocked = true; error = nil
    }
    func upgrade(context: LAContext, raw: (() throws -> [String: Data])? = nil, capture: ((AliasStore, LAContext) throws -> [String: Data])? = nil) throws {
        guard unlocked, let database else { throw VaultError.locked }
        let copy = url.deletingLastPathComponent().appendingPathComponent(url.deletingPathExtension().lastPathComponent + "-перед-обновлением-" + UUID().uuidString + ".sqlite3")
        try database.backup(to: copy)
        let raw = try raw?() ?? VaultMigrationData.rawFiles()
        try database.transaction {
            for (name, data) in raw where try database.get(name) == nil { try database.set(name, data) }
            AppAccess.shared.authorizeDatabase()
            let legacy = AliasStore(configURL: config, openedVault: self, legacyImport: true)
            var values = try capture?(legacy, context) ?? VaultMigrationData.capture(legacy, context: context)
            var records = legacy.localRecords
            for profile in legacy.profiles.profiles {
                let repository = SharedCredentialRepository(config: config, profileID: profile.id)
                values["shared-metadata/" + repository.scope] = try JSONEncoder().encode(repository.load())
            }
            try VaultMigrationData.keys(records: &records, values: &values, config: config)
            for (name, data) in values {
                let missing = try database.get(name) == nil
                if name.hasPrefix("shared-metadata/") || name.hasPrefix("ssh-key") || missing { try database.set(name, data) }
            }
            try database.set("records/" + config.standardizedFileURL.path, VaultCollection.encode(records))
            try database.set("app/config", VaultCollection.encode(config.standardizedFileURL.path))
            try database.set("app/storage-version", VaultCollection.encode(2))
        }
        requiresUpgrade = false
    }
    func createEmpty(password: String) throws {
        guard !exists else { throw VaultError.message("База уже существует. Выбери новое имя файла.") }
        let db = try PortableVault(url: url, password: password, create: true)
        try db.transaction {
            try db.set("records/" + config.standardizedFileURL.path, VaultCollection.encode([LocalConnectionRecord]()))
            try db.set("app/config", VaultCollection.encode(config.standardizedFileURL.path))
            try db.set("app/profiles", VaultCollection.encode(HubProfiles()))
            try db.set("app/storage-version", VaultCollection.encode(2))
        }
        database = db; installBridge(); requiresUpgrade = false; unlocked = true; error = nil
    }
    func exportBackup(to url: URL) throws { guard unlocked, let database else { throw VaultError.locked }; try database.backup(to: url); status = "Зашифрованная копия базы сохранена. Для открытия нужен мастер-пароль." }
    func create(store: AliasStore, password: String, backup: URL, passwords: Bool, mfa: Bool, readers: VaultMigrationReaders = .live) async throws {
        guard !exists, !AppAccess.shared.locked, !PortableSecretBridge.active else { throw VaultError.message("Хранилище уже настроено или приложение заблокировано.") }
        try store.requireVaultIdle()
        let auth = AppAccess.shared.authorizationRevision, entries = store.ordered, records = store.localRecords, profiles = store.profiles
        let fingerprint = entries.map { $0.favoriteID + $0.options.map { $0.key + $0.value }.joined() }
        let context = LAContext(); defer { context.invalidate() }
        if passwords || mfa { guard try await readers.authorize(context) else { throw VaultError.locked } }
        guard auth == AppAccess.shared.authorizationRevision, !AppAccess.shared.locked, store.ordered.map({ $0.favoriteID + $0.options.map { $0.key + $0.value }.joined() }) == fingerprint else { throw VaultError.message("Рабочая область изменилась. Повтори перенос.") }
        let backupData = try store.captureBackup()
        var values: [String: Data] = [:], migrated: [LocalConnectionRecord] = []
        for (entry, exported) in zip(entries, backupData.records) {
            var record = exported.record
            let source = records.first { $0.id == entry.localID }
            record.id = entry.localID ?? UUID()
            record.originIdentity = entry.originIdentity ?? source?.originIdentity ?? (entry.localID == nil ? SSHRecordIdentity(source: entry.source, name: entry.name) : nil)
            record.suppressedAlias = source?.suppressedAlias ?? (source?.aliasName).map { SSHRecordIdentity(source: source?.aliasSource ?? entry.source, name: $0) }
            migrated.append(record)
            values["binding/" + entry.favoriteID] = try VaultCollection.encode(record.id)
            if passwords, let value = try readers.password(entry, config) { values["com.olshaniki.sshhub.ssh-password.v1/" + SSHPasswordStore.account(for: entry, config: config)] = Data(value.utf8) }
            if mfa, let value = try readers.totp(RecordTOTPStore.account(config: config, record: entry.favoriteID)) { values["totp/" + RecordTOTPStore.account(config: config, record: entry.favoriteID)] = try VaultCollection.encode(value) }
            values["document/" + entry.favoriteID] = try VaultCollection.encode(exported.document)
            values["winbox/" + entry.favoriteID] = try VaultCollection.encode(exported.winbox ?? WinboxSettings())
            for file in exported.licenseFiles ?? [] { values["license/" + file.metadata.id.uuidString] = file.data }
            values["commands/" + entry.favoriteID] = try VaultCollection.encode(exported.commands)
            values["inventory/" + entry.favoriteID] = try VaultCollection.encode(exported.inventory ?? RecordInventory())
            values["attachment-index/" + entry.favoriteID] = try VaultCollection.encode(exported.attachments.map(\.metadata))
            for item in exported.attachments { values["attachment/" + entry.favoriteID + "/" + item.metadata.id.uuidString] = item.data }
        }
        for profile in profiles.profiles {
            let repository = SharedCredentialRepository(config: config, profileID: profile.id), document = try repository.load()
            values["shared-metadata/" + repository.scope] = try VaultCollection.encode(document)
            if passwords { for preset in document.presets where preset.kdbx == nil {
                if let secret = try readers.shared(repository.scope, preset.id, context) { values["com.olshaniki.sshhub.shared-credentials.v1/" + repository.scope + ":" + preset.id.uuidString.lowercased()] = Data(secret.utf8) }
            } }
        }
        if let capture = readers.auxiliary { values.merge(try capture(store, context), uniquingKeysWith: { current, _ in current }) }
        try VaultMigrationData.keys(records: &migrated, values: &values, config: config)
        values["app/storage-version"] = try VaultCollection.encode(2)
        values["records/" + config.standardizedFileURL.path] = try VaultCollection.encode(migrated)
        values["app/config"] = try VaultCollection.encode(config.standardizedFileURL.path)
        values["app/profiles"] = try VaultCollection.encode(profiles); values["app/groups"] = try VaultCollection.encode(store.groups)
        values["app/appearances"] = try VaultCollection.encode(store.appearances); values["app/favorites"] = try VaultCollection.encode(store.favorites.sorted())
        // Original materials are preserved, plus an encrypted complete migration
        // snapshot for rollback, independent of legacy JSON/backup export rules.
        values["migration/archive"] = try VaultCollection.encode(backupData)
        let stage = url.deletingLastPathComponent().appendingPathComponent(".migration-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: stage) }
        var staging: PortableVault? = try PortableVault(url: stage, password: password, create: true)
        try staging!.transaction { for (name, value) in values { try staging!.set(name, value) } }
        guard try staging!.all() == values else { throw VaultError.message("Проверка переноса не прошла.") }
        try staging!.backup(to: backup); staging = nil
        guard auth == AppAccess.shared.authorizationRevision, !AppAccess.shared.locked, store.localRecords == records, store.profiles == profiles else { throw VaultError.message("Перенос отменён: рабочая область изменилась.") }
        // Atomic no-replace rename; SQLite must not be opened through hard-link aliases.
        guard Darwin.renamex_np(stage.path, url.path, UInt32(RENAME_EXCL)) == 0 else { throw VaultError.message("Не удалось опубликовать новую базу. Исходные данные сохранены.") }
        database = try PortableVault(url: url, password: password); installBridge(); unlocked = true
        try hydrate(store); store.reload(); status = "Перенос завершён. Исходные файлы и Связка ключей сохранены."
    }
    func hydrate(_ store: AliasStore) throws {
        guard let database else { throw VaultError.locked }
        customDatabaseName = try database.get("app/database-name").map { try JSONDecoder().decode(String.self, from: $0) }
        if let value = try database.get("app/profiles") { let profiles = try JSONDecoder().decode(HubProfiles.self, from: value); guard profiles.valid else { throw VaultError.message("Некорректные профили базы.") }; store.profiles = profiles }
        if let value = try database.get("app/groups") { store.groups = try JSONDecoder().decode([String: String].self, from: value) }
        if let value = try database.get("app/appearances") { store.appearances = try JSONDecoder().decode([String: ConnectionAppearance].self, from: value) }
        store.customRecordEnvironments = try RecordEnvironmentCatalog.decode(database.get(RecordEnvironmentCatalog.objectName))
        if let value = try database.get("app/favorites") { store.favorites = Set(try JSONDecoder().decode([String].self, from: value)) }
        store.localRecords = try store.localRepository.load()
        if let value = try database.get("sync/endpoint") { endpoint = try JSONDecoder().decode(VaultSyncEndpoint.self, from: value) }
        if let value = try database.get("cloud/session") { cloudSession = try JSONDecoder().decode(VaultCloudSession.self, from: value) }
        if let session = activeCloudSession, let value = try? database.get("cloud/avatar"),
           let avatar = try? JSONDecoder().decode(CachedCloudAvatar.self, from: value), avatar.image.count <= CloudAvatar.maxBytes,
           avatar.server == session.server, avatar.vault == session.vault {
            cloudAvatarTag = avatar.tag; cloudAvatar = avatar.image
        }
        savedSyncKey = try database.get("sync/key").map { try JSONDecoder().decode(SavedSyncKey.self, from: $0) }
    }
    func login(password: String) {
        guard !busy, unlocked, let database, !AppAccess.shared.locked else { return }
        busy = true; error = nil; status = nil
        let operation = generation, auth = AppAccess.shared.authorizationRevision, target = endpoint
        task = Task { @MainActor [weak self] in
            guard let self else { return }; defer { if self.generation == operation { self.busy = false } }
            do {
                let transport = try VaultSyncClient(endpoint: target)
                self.client = transport
                let session = try await transport.login(username: target.username, password: password)
                guard self.generation == operation, !AppAccess.shared.locked, auth == AppAccess.shared.authorizationRevision else { throw VaultError.locked }
                if let old = try database.get("sync/endpoint").map({ try JSONDecoder().decode(VaultSyncEndpoint.self, from: $0) }), try database.get("sync/base") != nil,
                   old.vault != session.vault || old.address != session.server { throw VaultError.message("Эта локальная база связана с другой облачной учётной записью. Автоматический перенос данных между пользователями запрещён.") }
                var connected = target; connected.vault = session.vault; connected.username = session.username; connected.enabled = true
                try database.transaction { try database.set("cloud/session", VaultCollection.encode(session)); try database.set("sync/endpoint", VaultCollection.encode(connected)) }
                if self.endpoint.address != connected.address || self.endpoint.vault != connected.vault { self.syncKeyNeedsPassword = false }
                self.clearCloudAvatar()
                self.endpoint = connected; self.cloudSession = session
                self.status = "Вход выполнен: " + session.username + ". Локальные данные сохраняются и без сервера."
            } catch { if self.generation == operation { self.error = error.localizedDescription } }
            if self.generation == operation { self.client = nil }
        }
    }
    func logout() {
        guard !busy, let session = cloudSession, let database else { return }
        var targetEndpoint = endpoint; targetEndpoint.enabled = false
        do { try database.transaction {
            try database.set("cloud/session", nil)
            try database.set("cloud/avatar", nil)
            try database.set("sync/endpoint", VaultCollection.encode(targetEndpoint))
        } }
        catch { self.error = error.localizedDescription; return }
        endpoint = targetEndpoint; cloudSession = nil; conflicts = []; pending = nil
        clearCloudAvatar()
        syncPasswordPrompt = nil
        // Local sign-out succeeds even while offline. Revoke remotely if reachable;
        // administrator disable/reset revokes all device sessions immediately.
        let target = VaultSyncEndpoint(enabled: false, address: session.server, username: session.username, vault: session.vault)
        task = Task { if let transport = try? VaultSyncClient(endpoint: target, token: session.token) { _ = try? await transport.api("api/v1/logout", fields: [:]) } }
        status = "Вы вышли из облака. Локальная база и её мастер-пароль сохранены."
    }
    func saveEndpoint() throws {
        guard let database, unlocked else { throw VaultError.locked }
        if endpoint.enabled { try endpoint.validate() }
        if let cloudSession, cloudSession.server != endpoint.address || cloudSession.vault != endpoint.vault { throw VaultError.message("Перед сменой сервера выйди из облачной учётной записи.") }
        let previous = try database.get("sync/endpoint").map { try JSONDecoder().decode(VaultSyncEndpoint.self, from: $0) }
        if let previous, previous.vault != endpoint.vault || previous.address != endpoint.address {
            guard (try database.get("sync/base")) == nil else { throw VaultError.message("У этого хранилища уже есть история синхронизации. Для другого сервера создай отдельное хранилище; замена адреса не должна обходить проверку ревизий.") }
        }
        try database.set("sync/endpoint", VaultCollection.encode(endpoint)); status = endpoint.enabled ? "Сервер сохранён. Обмен запускается по кнопке." : "Синхронизация отключена. Локальные данные сохранены."
    }
    private func rememberSyncKey(_ key: VaultSyncKey, database: PortableVault) throws {
        let saved = SavedSyncKey(server: endpoint.address, vault: endpoint.vault, key: key)
        try database.set("sync/key", VaultCollection.encode(saved))
        savedSyncKey = saved
        syncKeyNeedsPassword = false
        syncPasswordPrompt = nil
    }
    func collect(_ store: AliasStore) throws -> VaultCollection {
        guard let database, unlocked else { throw VaultError.locked }
        let entries = store.ordered, backup = try store.captureBackup()
        var result = VaultCollection(format: 2), ids: [String: UUID] = [:], oldIDs: [UUID: UUID] = [:]
        for (entry, value) in zip(entries, backup.records) {
            let name = "binding/" + entry.favoriteID
            let id = try database.get(name).map { try JSONDecoder().decode(UUID.self, from: $0) } ?? entry.localID ?? UUID()
            try database.set(name, VaultCollection.encode(id)); ids[entry.favoriteID] = id; oldIDs[value.id] = id
        }
        result.values["profiles"] = try VaultCollection.encode(store.profiles.profiles)
        for (entry, source) in zip(entries, backup.records) {
            var value = source; value.record.id = ids[entry.favoriteID]!
            value.record.aliasName = store.localRecords.first { $0.id == entry.localID }?.aliasName
            value.tunnelGatewayID = value.tunnelGatewayID.flatMap { oldIDs[$0] }; value.winboxGatewayID = value.winboxGatewayID.flatMap { oldIDs[$0] }
            if !value.record.identity.isEmpty && VaultSSHKeys.identifier(value.record.identity) == nil { value.record.identity = "/__ssh_hub_select_local_key__" }
            value.winbox?.applicationPath = ""
            value.record.extraOptions.removeAll { $0.key.lowercased() == "certificatefile" }
            value.record.rawSSHOptions = value.record.rawSSHOptions?.filter { SSHConfig.tokens($0).first?.lowercased() != "certificatefile" }
            if value.record.transport?.certificateAuthority.hasPrefix(VaultFileAssets.prefix) != true { value.record.transport?.certificateAuthority = "" }
            if let id = value.tunnelGatewayID { value.record.transport?.tunnel?.sshID = "sync:" + id.uuidString }
            if let id = value.winboxGatewayID { value.winbox?.tunnel?.sshID = "sync:" + id.uuidString }
            value.record.serial?.device = "/dev/cu.select-local-device"
            value.profileIDs = value.profileIDs?.sorted { $0.uuidString < $1.uuidString }
            value.attachments.sort { $0.metadata.id.uuidString < $1.metadata.id.uuidString }
            value.licenseFiles?.sort { $0.metadata.id.uuidString < $1.metadata.id.uuidString }
            value.password = try SSHPasswordStore.storedPassword(for: entry, config: config)
            let totp = try RecordTOTPStore.read(RecordTOTPStore.account(config: config, record: entry.favoriteID), allowInteraction: false)
            result.values["record/" + value.id.uuidString] = try VaultCollection.encode(VaultRecordPayload(value: value, totp: totp))
        }
        for profile in store.profiles.profiles {
            let repository = SharedCredentialRepository(config: config, profileID: profile.id)
            var document = try repository.load(), secrets: [String: String] = [:]
            let keys = Dictionary(uniqueKeysWithValues: entries.map { (SharedCredentialRepository.recordKey($0), ids[$0.favoriteID]!.uuidString) })
            let external = Set(document.presets.filter { $0.kdbx != nil }.map(\.id))
            let blockedKeys = document.externalKeys.union(document.bindings.filter { external.contains($0.value) || $0.value == VaultSharedPayload.localCredentialRequired }.keys)
            let blocked = blockedKeys.compactMap { keys[$0] }.sorted()
            document.bindings = Dictionary(uniqueKeysWithValues: document.bindings.filter { !blockedKeys.contains($0.key) }.compactMap { key, value in keys[key].map { ($0, value) } })
            document.recordKeePass = nil; document.recordAHSPass = nil; document.services = nil
            document.kdbxDatabases = nil; document.presets.removeAll { $0.kdbx != nil }
            for index in document.presets.indices where !document.presets[index].identityFile.isEmpty && VaultSSHKeys.identifier(document.presets[index].identityFile) == nil { document.presets[index].identityFile = "/__ssh_hub_select_local_key__" }
            for preset in document.presets { if let secret = try SharedCredentialKeychain().read(scope: repository.scope, id: preset.id, context: nil) { secrets[preset.id.uuidString] = secret } }
            result.values["shared/" + profile.id.uuidString] = try VaultCollection.encode(VaultSharedPayload(profile: profile.id, document: document, passwords: secrets, blockedBindings: blocked.isEmpty ? nil : blocked))
        }
        let objects = try database.all().filter { VaultBuiltinSnapshot.includes($0.key) }
        if !objects.isEmpty { result.values["builtin"] = try VaultCollection.encode(VaultBuiltinSnapshot(config: config.standardizedFileURL.path, objects: objects)) }
        try result.validate(); return result
    }
    func synchronize(store: AliasStore, password: String? = nil, choices: [String: Bool] = [:]) {
        guard !busy else { return }; busy = true; error = nil; status = nil
        let operation = generation
        task = Task { @MainActor [weak self, weak store] in
            guard let self, let store else { return }
            defer { if self.generation == operation { self.busy = false; self.client = nil } }
            do {
                guard self.endpoint.enabled, let db = self.database, self.unlocked, !AppAccess.shared.locked else { throw VaultError.locked }
                guard let session = self.activeCloudSession, session.server == self.endpoint.address, session.vault == self.endpoint.vault else { throw VaultError.message("Войди в облачную учётную запись.") }
                try store.requireVaultIdle()
                let auth = AppAccess.shared.authorizationRevision, local = try self.collect(store)
                let lastSeen = try db.get("sync/revision").map { try JSONDecoder().decode(Int.self, from: $0) } ?? 0
                let client = try self.clientFactory(self.endpoint, session.token); self.client = client
                let revision = try await client.head()
                guard self.generation == operation, !AppAccess.shared.locked, auth == AppAccess.shared.authorizationRevision else { throw VaultError.locked }
                guard revision >= lastSeen else { throw VaultError.message("На сервере более старая ревизия. Автоматическая перезапись остановлена.") }
                let prompt: SyncPasswordPrompt = revision == 0 ? .firstUpload : .existingSnapshot
                if let currentPrompt = self.syncPasswordPrompt, currentPrompt != prompt {
                    self.syncPasswordPrompt = prompt
                    return
                }
                let authorization: VaultSyncAuthorization
                if let password, !password.isEmpty { authorization = .password(password) }
                else if !self.syncPasswordRequired, let saved = self.savedSyncKey { authorization = .saved(saved.key) }
                else { self.syncPasswordPrompt = prompt; return }
                var base = try db.get("sync/base").map { try JSONDecoder().decode(VaultCollection.self, from: $0) } ?? VaultCollection()
                try base.discardGeneratedRuntime()
                var remote: VaultCollection
                let key: VaultSyncKey
                if revision == 0 {
                    remote = VaultCollection()
                    switch authorization {
                    case .password(let password): key = try VaultSyncKey(password: password)
                    case .saved(let saved): key = saved
                    }
                } else {
                    let snapshot = try await client.pull(authorization: authorization, revision: revision, lastSeen: lastSeen)
                    key = snapshot.1
                    remote = try JSONDecoder().decode(VaultCollection.self, from: snapshot.0)
                    try remote.discardGeneratedRuntime(); try remote.validate()
                }
                guard self.generation == operation, !AppAccess.shared.locked, auth == AppAccess.shared.authorizationRevision, try self.collect(store) == local else { throw VaultError.message("Рабочая область изменилась во время обмена. Повтори синхронизацию.") }
                // An authenticated snapshot already proves the key, even if its merge needs review.
                if revision > 0, case .password = authorization { try self.rememberSyncKey(key, database: db) }
                let resolvedChoices: [String: Bool]
                if let pending = self.pending, pending.0 == base, pending.1 == local, pending.2 == remote, pending.3 == revision { resolvedChoices = choices } else { resolvedChoices = [:] }
                var merge = VaultMerge(base: base.values, local: local.values, remote: remote.values)
                for name in merge.conflicts where resolvedChoices[name] != nil { merge.values[name] = resolvedChoices[name]! ? local.values[name] : remote.values[name] }
                let unresolved = merge.conflicts.subtracting(resolvedChoices.keys)
                if !unresolved.isEmpty { self.conflicts = unresolved.sorted(); self.pending = (base, local, remote, revision); throw VaultError.message("Есть изменения одного объекта на обоих устройствах. Выбери версию для каждого конфликта и повтори обмен.") }
                let merged = VaultCollection(format: max(local.format, remote.format), values: merge.values); try merged.validate()
                try store.requireVaultIdle()
                try self.apply(merged, previous: local, store: store)
                let saved = merged == remote ? revision : try await client.push(VaultCollection.encode(merged), key: key, expected: revision)
                guard self.generation == operation, !AppAccess.shared.locked, auth == AppAccess.shared.authorizationRevision, try self.collect(store).values == merged.values else { throw VaultError.message("Снимок обработан, но локальные данные уже изменились. Повтори обмен для новых изменений.") }
                if revision == 0, saved > 0, case .password = authorization { try self.rememberSyncKey(key, database: db) }
                try db.transaction { try db.set("sync/base", VaultCollection.encode(merged)); try db.set("sync/revision", VaultCollection.encode(saved)) }
                self.conflicts = []; self.pending = nil; self.status = "Синхронизировано · ревизия \(saved)."
            } catch {
                if self.generation == operation {
                    if error is VaultSyncPasswordRequired {
                        self.syncKeyNeedsPassword = true
                        self.syncPasswordPrompt = .existingSnapshot
                        return
                    }
                    if error is VaultCloudAuthenticationRequired, let db = self.database {
                        do { try db.set("cloud/session", nil); self.cloudSession = nil; self.clearCloudAvatar() }
                        catch { self.error = error.localizedDescription; return }
                        self.syncPasswordPrompt = nil
                    }
                    self.error = error.localizedDescription
                }
            }
        }
    }
    func conflictTitle(_ name: String) -> String {
        guard let pending, let data = pending.1.values[name] ?? pending.2.values[name], let value = try? JSONDecoder().decode(VaultRecordPayload.self, from: data) else { return name == "profiles" ? "Профили и папки" : name == "builtin" ? "SSH-ключи, настройки и интеграции" : "Общие учётные данные" }
        return value.value.record.title
    }
    func apply(_ collection: VaultCollection, previous: VaultCollection, store: AliasStore) throws {
        guard let database else { throw VaultError.locked }
        let oldConfig = self.config
        let builtin = try collection.values["builtin"].map { try JSONDecoder().decode(VaultBuiltinSnapshot.self, from: $0) }
        let syncedEnvironments = try builtin.map { try RecordEnvironmentCatalog.decode($0.objects[RecordEnvironmentCatalog.objectName]) }
        let beforeRecords = store.localRecords, beforeProfiles = store.profiles, beforeAppearances = store.appearances, beforeGroups = store.groups, beforeFavorites = store.favorites
        var records = beforeRecords, profiles = store.profiles
        let payloads = try collection.values.filter { $0.key.hasPrefix("record/") }.values.map { try JSONDecoder().decode(VaultRecordPayload.self, from: $0) }
        let incoming = Set(payloads.map { $0.value.id }), deleted = Set(previous.values.keys.filter { $0.hasPrefix("record/") }).subtracting(collection.values.keys).compactMap { UUID(uuidString: String($0.dropFirst(7))) }
        records.removeAll { deleted.contains($0.id) }
        var oldByID: [UUID: SSHAlias] = [:]
        for entry in store.ordered { if let data = try database.get("binding/" + entry.favoriteID), let id = try? JSONDecoder().decode(UUID.self, from: data) { oldByID[id] = entry } }
        let suppliedProfiles = try collection.values["profiles"].map { try JSONDecoder().decode([HubProfile].self, from: $0) } ?? []
        if !suppliedProfiles.isEmpty {
            profiles.profiles = suppliedProfiles
            if !suppliedProfiles.contains(where: { $0.id == profiles.active }) { profiles.active = suppliedProfiles[0].id }
        }
        let validProfiles = Set(profiles.profiles.map(\.id))
        profiles.membership = profiles.membership.mapValues { $0.intersection(validProfiles) }
        for id in deleted {
            if let entry = oldByID[id] {
                profiles.membership.removeValue(forKey: entry.favoriteID)
                store.groups.removeValue(forKey: entry.favoriteID)
                store.appearances.removeValue(forKey: entry.favoriteID)
                store.favorites.remove(entry.favoriteID)
            }
        }
        if let builtin { config = URL(fileURLWithPath: builtin.config); store.config = SSHConfig(url: config) }
        let config = self.config
        do { try database.transaction {
            if let builtin {
                try builtin.validate()
                for name in try database.all().keys where VaultBuiltinSnapshot.includes(name) && builtin.objects[name] == nil { try database.set(name, nil) }
                for (name, data) in builtin.objects { try database.set(name, data) }
                try database.set("app/config", VaultCollection.encode(config.standardizedFileURL.path))
            }
            var byID: [UUID: SSHAlias] = [:]
            for payload in payloads {
                let source = payload.value, existing = beforeRecords.first { $0.id == source.id }
                var record = source.record
                record.originIdentity = existing?.originIdentity ?? oldByID[source.id].flatMap { $0.localID == nil ? SSHRecordIdentity(source: $0.source, name: $0.name) : nil }; record.suppressedAlias = existing?.suppressedAlias; record.aliasName = collection.format >= 2 ? source.record.aliasName : nil; record.aliasSource = record.aliasName == nil ? nil : config
                // Paths are device-local. Preserve this Mac's key/CA/serial path;
                // a new imported record needs explicit local key selection.
                record.identity = collection.format >= 2 ? source.record.identity : (existing?.identity ?? source.record.identity)
                record.extraOptions.removeAll { $0.key.lowercased() == "certificatefile" || (collection.format < 2 && $0.key.lowercased() == "identityfile") }
                if var transport = record.transport { transport.certificateAuthority = collection.format >= 2 ? (source.record.transport?.certificateAuthority ?? "") : (existing?.transport?.certificateAuthority ?? ""); if collection.format < 2 { transport.wireGuardID = existing?.transport?.wireGuardID }; record.transport = transport }
                if record.kind == .serial { record.serial = existing?.serial ?? record.serial }
                if let id = source.tunnelGatewayID { record.transport?.tunnel?.sshID = localFavorite(id: id, existing: beforeRecords) }
                guard record.validation == nil else { throw VaultError.message("Полученная запись требует исправления локальных параметров подключения.") }
                if let index = records.firstIndex(where: { $0.id == record.id }) { records[index] = record } else { records.append(record) }
                let entry = record.entry(config: config, privateConfig: store.localRepository.privateConfig(record.id)); byID[record.id] = entry
                let key = entry.favoriteID
                try database.set("binding/" + key, VaultCollection.encode(record.id))
                try database.set("document/" + key, VaultCollection.encode(source.document))
                var winbox = source.winbox ?? WinboxSettings()
                winbox.applicationPath = (try database.get("winbox/" + key)).flatMap { try? JSONDecoder().decode(WinboxSettings.self, from: $0) }?.applicationPath ?? ""
                if let id = source.winboxGatewayID { winbox.tunnel?.sshID = localFavorite(id: id, existing: beforeRecords) }
                try database.set("winbox/" + key, VaultCollection.encode(winbox))
                for file in source.licenseFiles ?? [] { try database.set("license/" + file.metadata.id.uuidString, file.data) }
                try database.set("commands/" + key, VaultCollection.encode(source.commands))
                try database.set("inventory/" + key, VaultCollection.encode(source.inventory ?? RecordInventory()))
                try database.set("attachment-index/" + key, VaultCollection.encode(source.attachments.map(\.metadata)))
                for item in source.attachments { try database.set("attachment/" + key + "/" + item.metadata.id.uuidString, item.data) }
                try database.set("com.olshaniki.sshhub.ssh-password.v1/" + SSHPasswordStore.account(for: entry, config: config), source.password.map { Data($0.utf8) })
                try database.set("totp/" + RecordTOTPStore.account(config: config, record: key), payload.totp.map { try VaultCollection.encode($0) })
                store.appearances = ConnectionAppearance.setting(source.appearance, for: key, in: store.appearances)
                store.groups[key] = source.group
                if source.favorite { store.favorites.insert(key) } else { store.favorites.remove(key) }
                profiles.membership[key] = Set((source.profileIDs ?? []).filter { id in profiles.profiles.contains { $0.id == id } })
            }
            for data in collection.values.filter({ $0.key.hasPrefix("shared/") }).values {
                let payload = try JSONDecoder().decode(VaultSharedPayload.self, from: data)
                guard profiles.profiles.contains(where: { $0.id == payload.profile }) else { throw VaultError.message("Нет профиля общих учётных данных.") }
                let repository = SharedCredentialRepository(config: config, profileID: payload.profile), destinationBefore = try repository.load()
                let old = try config == oldConfig ? destinationBefore : SharedCredentialRepository(config: oldConfig, profileID: payload.profile).load()
                var document = payload.document
                document.bindings = Dictionary(uniqueKeysWithValues: document.bindings.compactMap { key, value in UUID(uuidString: key).flatMap { byID[$0] }.map { (SharedCredentialRepository.recordKey($0), value) } })
                document.kdbxDatabases = old.kdbxDatabases
                let blocked = Set((payload.blockedBindings ?? []).compactMap { UUID(uuidString: $0).flatMap { byID[$0] }.map { SharedCredentialRepository.recordKey($0) } })
                document.recordKeePass = old.recordKeePass?.filter { blocked.contains($0.key) }
                document.recordAHSPass = old.recordAHSPass?.filter { blocked.contains($0.key) }
                document.services = old.services
                document.presets += old.presets.filter { $0.kdbx != nil }
                for key in blocked {
                    if document.recordKeePass?[key] != nil || document.recordAHSPass?[key] != nil { continue }
                    if let id = old.bindings[key], old.presets.contains(where: { $0.id == id && $0.kdbx != nil }) { document.bindings[key] = id }
                    else { document.bindings[key] = VaultSharedPayload.localCredentialRequired }
                }
                for index in document.presets.indices where document.presets[index].kdbx == nil {
                    if collection.format < 2 { document.presets[index].identityFile = old.presets.first { $0.id == document.presets[index].id }?.identityFile ?? document.presets[index].identityFile }
                }
                try repository.write(document, expected: destinationBefore)
                for preset in document.presets where preset.kdbx == nil { try database.set("com.olshaniki.sshhub.shared-credentials.v1/" + repository.scope + ":" + preset.id.uuidString.lowercased(), payload.passwords[preset.id.uuidString].map { Data($0.utf8) }) }
            }
            guard profiles.valid, incoming.count <= 1000 else { throw VaultError.message("Профили после слияния превышают лимиты.") }
            try store.localRepository.write(records, expected: config == oldConfig ? beforeRecords : store.localRepository.load())
            try database.set("app/profiles", VaultCollection.encode(profiles)); try database.set("app/groups", VaultCollection.encode(store.groups)); try database.set("app/appearances", VaultCollection.encode(store.appearances)); try database.set("app/favorites", VaultCollection.encode(store.favorites.sorted()))
        } } catch { self.config = oldConfig; store.config = SSHConfig(url: oldConfig); store.profiles = beforeProfiles; store.appearances = beforeAppearances; store.groups = beforeGroups; store.favorites = beforeFavorites; throw error }
        if let syncedEnvironments { store.customRecordEnvironments = syncedEnvironments }
        store.profiles = profiles; store.stopOperations(clear: true); TemplateLibrary.shared.reload(); CommandLibrary.shared.reload(); SessionJournal.shared.reload(); TunnelManager.shared.reloadForDatabase(); store.scanner.reloadTemplates(); store.reload(); _ = store.credentialVault()
        NotificationCenter.default.post(name: RecordTOTPStore.changed, object: nil)
    }
    private func localFavorite(id: UUID, existing: [LocalConnectionRecord]) -> String { existing.first { $0.id == id }?.originIdentity?.key ?? config.standardizedFileURL.path + "::record:" + id.uuidString }
}

extension AliasStore {
    func requireVaultIdle() throws {
        guard !endingWorkspace, !AppAccess.shared.locked, !ConsoleStore.shared.hasSessions, !SFTPRegistry.shared.hasSessions,
              !connectionSessions.values.contains(where: { $0.files?.busy == true || $0.desktop?.connected == true || $0.desktop?.starting == true }),
              !scanner.running, !ToolkitSession.pending, !TunnelSession.pending, !RecordLogsModel.pending, !InventoryModel.pending, !WinboxModel.hasPendingOperations,
              !TopologyModel.pending, !InfrastructureIntegrationModel.pending, !MonitoringHTTPTransport.pending, !MaintenanceModel.pending, !AssistantAPI.pending else { throw VaultError.message("Заверши активные сеансы и операции перед переносом или применением синхронизации.") }
    }
    @discardableResult func persistPortable<T: Encodable>(_ name: String, _ value: T) -> Bool {
        guard PortableSecretBridge.active else { return false }
        do { try PortableSecretBridge.write("app", name, VaultCollection.encode(value)) } catch { self.error = error.localizedDescription }; return true
    }
}
