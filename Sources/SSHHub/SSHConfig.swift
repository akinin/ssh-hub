import Foundation
import Security

// Central filesystem location, with an explicit owned-root injection for QA.
// Production keeps the existing Application Support paths unchanged.
enum HubPaths {
    private static let mutex = NSLock()
    private static var override: URL?
    static var testingRoot: URL? {
        get { mutex.lock(); defer { mutex.unlock() }; return override }
        set { mutex.lock(); defer { mutex.unlock() }; override = newValue }
    }
    static var applicationSupport: URL {
        testingRoot ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    }
}

// All application preferences use the open database. Only the selected database
// URL and biometric availability are device bootstrap state, never record data.
final class HubPreferences: UserDefaults, @unchecked Sendable {
    static let shared = HubPreferences(suiteName: "com.olshaniki.sshhub.database-preferences")!
    private let valueLock = NSRecursiveLock()
    private var registered: [String: Any] = [:]
    private var transient: [String: Any] = [:]
    var legacyImport = false
    override func register(defaults registrationDictionary: [String: Any]) { valueLock.lock(); defer { valueLock.unlock() }; registered.merge(registrationDictionary, uniquingKeysWith: { _, new in new }) }
    override func object(forKey key: String) -> Any? {
        valueLock.lock(); defer { valueLock.unlock() }
        if PortableSecretBridge.active {
            if let data = try? PortableSecretBridge.read("preferences", key), let value = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) { return value }
            return registered[key]
        }
        return transient[key] ?? (legacyImport ? UserDefaults.standard.object(forKey: key) : nil) ?? registered[key]
    }
    override func set(_ value: Any?, forKey key: String) {
        if !PortableSecretBridge.active { valueLock.lock(); transient[key] = value; valueLock.unlock(); return }
        do {
            let data = try value.map { try PropertyListSerialization.data(fromPropertyList: $0, format: .binary, options: 0) }
            willChangeValue(forKey: key)
            defer { didChangeValue(forKey: key) }
            try PortableSecretBridge.write("preferences", key, data)
            NotificationCenter.default.post(name: UserDefaults.didChangeNotification, object: self)
        } catch { NotificationCenter.default.post(name: Notification.Name("SSHHubDatabaseWriteFailed"), object: nil, userInfo: ["message": error.localizedDescription]) }
    }
    override func removeObject(forKey key: String) { set(nil, forKey: key) }
    override func data(forKey key: String) -> Data? { object(forKey: key) as? Data }
    override func string(forKey key: String) -> String? { object(forKey: key) as? String }
    override func array(forKey key: String) -> [Any]? { object(forKey: key) as? [Any] }
    override func stringArray(forKey key: String) -> [String]? { object(forKey: key) as? [String] }
    override func dictionary(forKey key: String) -> [String: Any]? { object(forKey: key) as? [String: Any] }
    override func bool(forKey key: String) -> Bool { (object(forKey: key) as? NSNumber)?.boolValue ?? false }
    override func integer(forKey key: String) -> Int { (object(forKey: key) as? NSNumber)?.intValue ?? 0 }
    override func double(forKey key: String) -> Double { (object(forKey: key) as? NSNumber)?.doubleValue ?? 0 }
    override func float(forKey key: String) -> Float { (object(forKey: key) as? NSNumber)?.floatValue ?? 0 }
    override func set(_ value: Bool, forKey key: String) { set(NSNumber(value: value) as Any, forKey: key) }
    override func set(_ value: Int, forKey key: String) { set(NSNumber(value: value) as Any, forKey: key) }
    override func set(_ value: Double, forKey key: String) { set(NSNumber(value: value) as Any, forKey: key) }
    override func set(_ value: Float, forKey key: String) { set(NSNumber(value: value) as Any, forKey: key) }
}

// Installed only for an explicitly created portable vault. Missing/locked vault
// is a hard failure, never an implicit fallback to stale Keychain credentials.
enum PortableSecretBridge {
    private static let mutex = NSLock()
    private static var reader: ((String, String) throws -> Data?)?
    private static var writer: ((String, String, Data?) throws -> Void)?
    private static var listing: ((String, String) throws -> [String])?
    private static var transaction: (((() throws -> Void)) throws -> Void)?
    private static var materializer: ((String, String, String) throws -> URL)?
    static var active: Bool { mutex.lock(); defer { mutex.unlock() }; return reader != nil }
    static func install(read: ((String, String) throws -> Data?)?, write: ((String, String, Data?) throws -> Void)?, materialize: ((String, String, String) throws -> URL)? = nil, atomic: (((() throws -> Void)) throws -> Void)? = nil, list: ((String, String) throws -> [String])? = nil) {
        mutex.lock(); defer { mutex.unlock() }; reader = read; writer = write; materializer = materialize; transaction = atomic; listing = list
    }
    static func read(_ service: String, _ account: String) throws -> Data? {
        mutex.lock(); let read = reader; mutex.unlock(); return try read?(service, account)
    }
    static func write(_ service: String, _ account: String, _ data: Data?) throws {
        mutex.lock(); let write = writer; mutex.unlock(); try write?(service, account, data)
    }
    static func atomic(_ body: () throws -> Void) throws {
        mutex.lock(); let perform = transaction; mutex.unlock()
        if let perform { try perform(body) } else { try body() }
    }
    static func identity(_ value: String) -> String {
        let prefix = "/__ssh_hub_key__/"
        guard active else { return value.hasPrefix(prefix) ? "/nonexistent/closed-ssh-hub-key" : value }
        var id = String(value.dropFirst(prefix.count))
        if !value.hasPrefix(prefix) {
            guard let data = try? read("ssh-key-origin", (value as NSString).expandingTildeInPath), let mapped = String(data: data, encoding: .utf8) else { return "/nonexistent/import-ssh-key-into-database" }; id = mapped
        }
        let publicKey = id.hasSuffix(".pub"); if publicKey { id = String(id.dropLast(4)) }
        guard id.count == 64, id.allSatisfy({ "0123456789abcdef".contains($0) }) else { return "/nonexistent/missing-ssh-hub-key" }
        return file("ssh-key", id, publicKey ? "identity.pub" : "identity").path
    }
    static func names(_ service: String, prefix: String = "") throws -> [String] {
        mutex.lock(); let list = listing; mutex.unlock(); return try list?(service, prefix) ?? []
    }
    static func file(_ service: String, _ account: String, _ name: String) -> URL {
        mutex.lock(); let make = materializer; mutex.unlock()
        return (try? make?(service, account, name)) ?? URL(fileURLWithPath: "/nonexistent/locked-ssh-hub-material")
    }
}
// Application-owned secret services are stored in the selected encrypted database.
// The biometric database-unlock item and the optional legacy app verifier are
// intentionally handled by their own Keychain adapters.
enum HubSecretItems {
    private static func fields(_ query: CFDictionary) -> (String, String)? {
        guard PortableSecretBridge.active, let q = query as? [String: Any], let service = q[kSecAttrService as String] as? String,
              let account = q[kSecAttrAccount as String] as? String else { return nil }
        return ("secret/" + service, account)
    }
    static func copyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
        guard let (service, account) = fields(query) else { return SecItemCopyMatching(query, result) }
        do {
            guard let data = try PortableSecretBridge.read(service, account) else { return errSecItemNotFound }
            let q = query as NSDictionary
            if (q[kSecReturnData] as? Bool) == true { result?.pointee = data as CFData }
            else { result?.pointee = [kSecAttrAccount: account] as CFDictionary }
            return errSecSuccess
        } catch { return errSecInteractionNotAllowed }
    }
    static func update(_ query: CFDictionary, _ attributes: CFDictionary) -> OSStatus {
        guard let (service, account) = fields(query) else { return SecItemUpdate(query, attributes) }
        do {
            guard try PortableSecretBridge.read(service, account) != nil else { return errSecItemNotFound }
            guard let data = (attributes as NSDictionary)[kSecValueData] as? Data else { return errSecParam }
            try PortableSecretBridge.write(service, account, data); return errSecSuccess
        } catch { return errSecInteractionNotAllowed }
    }
    static func add(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
        guard let (service, account) = fields(query) else { return SecItemAdd(query, result) }
        do {
            guard try PortableSecretBridge.read(service, account) == nil else { return errSecDuplicateItem }
            guard let data = (query as NSDictionary)[kSecValueData] as? Data else { return errSecParam }
            try PortableSecretBridge.write(service, account, data); return errSecSuccess
        } catch { return errSecInteractionNotAllowed }
    }
    static func delete(_ query: CFDictionary) -> OSStatus {
        guard let (service, account) = fields(query) else { return SecItemDelete(query) }
        do { try PortableSecretBridge.write(service, account, nil); return errSecSuccess }
        catch { return errSecInteractionNotAllowed }
    }
}

// Virtual application files are encrypted database objects. Explicit external
// imports/exports and system SSH files keep their separately authorized paths.
enum HubPrivateFiles {
    static var root: URL { HubPaths.applicationSupport.appendingPathComponent(Bundle.main.bundleIdentifier ?? "com.olshaniki.ssh-aliases") }
    static func key(_ url: URL) -> String? {
        let prefix = root.standardizedFileURL.path + "/", path = url.standardizedFileURL.path
        guard PortableSecretBridge.active, path.hasPrefix(prefix) else { return nil }
        return String(path.dropFirst(prefix.count))
    }
    static func read(_ url: URL, limit: Int) throws -> Data? {
        guard let key = key(url) else { return nil }
        guard let data = try PortableSecretBridge.read("private-file", key) else { return nil }
        guard data.count <= limit else { throw ConfigError.message("Файл в базе превышает допустимый размер.") }; return data
    }
    static func write(_ data: Data, to url: URL, overwrite: Bool = true) throws {
        guard let key = key(url) else { throw ConfigError.message("Некорректный путь данных базы.") }
        try PortableSecretBridge.atomic {
            if !overwrite, try PortableSecretBridge.read("private-file", key) != nil { throw ConfigError.message("Данные уже существуют.") }
            try PortableSecretBridge.write("private-file", key, data)
        }
    }
    static func names(in folder: URL) throws -> [URL] {
        guard let prefix = key(folder) else { throw VaultFileError.unavailable }
        return try PortableSecretBridge.names("private-file", prefix: prefix + "/").map { root.appendingPathComponent($0) }
    }
    static func remove(_ file: URL) throws {
        guard let key = key(file) else { throw VaultFileError.unavailable }; try PortableSecretBridge.write("private-file", key, nil)
    }
    enum VaultFileError: Error { case unavailable }
}
import Darwin

// Imported CA certificates are canonical database objects; the path returned to
// curl is a short-lived runtime copy owned by the open database.
enum VaultFileAssets {
    static let prefix = "/__ssh_hub_asset__/"
    static func store(_ data: Data) throws -> String {
        guard data.count <= 1_048_576, !data.isEmpty,
              String(data: data, encoding: .utf8)?.contains("-----BEGIN CERTIFICATE-----") == true else { throw ConfigError.message("Выбери CA-сертификат в формате PEM, до 1 МБ.") }
        let id = UUID().uuidString.lowercased()
        try PortableSecretBridge.write("file-asset", id, data)
        return prefix + id
    }
    static func importFile(_ url: URL) throws -> String {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { throw ConfigError.message("Не удалось прочитать CA-сертификат.") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true); defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, (1...1_048_576).contains(info.st_size) else { throw ConfigError.message("Выбери обычный CA-сертификат до 1 МБ.") }
        return try store(handle.read(upToCount: 1_048_577) ?? Data())
    }
    static func runtime(_ value: String) -> String {
        guard PortableSecretBridge.active else { return value }
        guard value.hasPrefix(prefix), let id = UUID(uuidString: String(value.dropFirst(prefix.count))) else { return "/nonexistent/import-ca-into-database" }
        return PortableSecretBridge.file("file-asset", id.uuidString.lowercased(), "ca.pem").path
    }
}

struct SSHOption: Identifiable, Equatable, Codable {
    let key: String
    let value: String
    var id: String { key + "=" + value }
}

struct SSHRecordIdentity: Codable, Equatable {
    var source: URL
    var name: String
    var key: String { source.standardizedFileURL.path + "::" + name.lowercased() }
    var valid: Bool { source.isFileURL && source.path.hasPrefix("/") && SSHConfig.matches(name, "^[A-Za-z0-9_][A-Za-z0-9_.-]*$") }
}

struct SSHAlias: Identifiable {
    let name: String
    let source: URL
    let line: Int
    var options: [SSHOption] = []
    var localID: UUID?
    var connectionFile: URL?
    var recordKind: RecordKind?
    var website: String?
    var recordAlias: String?
    var serial: SerialSettings?
    var transport: ConnectionSettings?
    var originIdentity: SSHRecordIdentity?
    var isQuickConnection = false
    // Runtime-only binding. Never serialize a profile scope or temporary SSH target.
    var credentialRuntimeScope: String?
    var sharedCredentialScope: String?
    var usesAHSPassCredentials = false
    var preparedConfigSource: URL?
    var preparedSSHTarget: String?
    var wireGuardRevision: String?
    var networkProxyPort: Int?
    var networkForwardPort: Int?
    var networkProxyCommand: String?
    var id: String { localID.map { "record:" + $0.uuidString } ?? "\(source.path):\(line):\(name)" }
    var canSSH: Bool { recordKind == nil || recordKind == .ssh }
    var canConnect: Bool { canSSH || recordKind?.isSession == true }
    var isConsole: Bool { canSSH || recordKind?.isConsole == true }
    var sshTarget: String { preparedSSHTarget ?? (localID == nil ? name : connectionFile != nil ? originIdentity?.name ?? "connection" : recordAlias ?? "connection") }
    var sshAlias: String? { localID == nil ? name : recordAlias }
    var secondaryTitle: String {
        if canSSH { return sshAlias.map { "\($0) (\(host))" } ?? host }
        switch recordKind {
        case .serial: return (serial ?? SerialSettings()).summary
        case .web, .website, .webdav, .rtsp, .rtsps: return website ?? ""
        case .localShell: return "Этот Mac · " + (transport?.shell ?? "/bin/zsh")
        case .docker: return transport?.container ?? ""
        case .kubernetes: return (transport?.namespace ?? "default") + "/" + (transport?.container ?? "")
        case .adb: return transport?.adbNetwork == true ? host + ":" + port : transport?.device.isEmpty == false ? transport!.device : "USB · единственное устройство"
        case .information: return "Информационная запись"
        default: return host + ":" + port
        }
    }
    func connectionConfig(fallback: URL) -> URL { connectionFile ?? fallback }
    func credentialConfig(fallback: URL) -> URL { localID == nil ? fallback : source }
    func value(_ key: String) -> String? {
        options.first { $0.key.lowercased() == key.lowercased() }?.value
    }
    var host: String { value("HostName") ?? originIdentity?.name ?? name }
    var user: String { value("User") ?? NSUserName() }
    var port: String { value("Port") ?? "22" }
    var command: String {
        if recordKind == .serial { return "Serial · " + (serial ?? SerialSettings()).summary }
        if let connectionFile, localID != nil {
            return ["ssh", "-F", connectionFile.path, "--", sshTarget].map(SSHConfig.shellQuote).joined(separator: " ")
        }
        return "ssh " + (name.hasPrefix("-") ? "-- " : "") + SSHConfig.shellQuote(name)
    }
}

enum RecordKind: String, Codable, CaseIterable, Identifiable {
    case ssh, website, information, serial, rdp, vnc, web, rtsp, rtsps, telnet, ftp, ftps, webdav, mosh, adb, docker, kubernetes, localShell
    var id: String { rawValue }
    var title: String { switch self { case .ssh: return "SSH"; case .website: return "Веб-ссылка"; case .information: return "Информационная запись"; case .serial: return "Serial port"; case .rdp: return "RDP"; case .vnc: return "VNC"; case .web: return "Встроенный веб"; case .rtsp: return "RTSP"; case .rtsps: return "RTSPS"; case .telnet: return "Telnet"; case .ftp: return "FTP"; case .ftps: return "FTPS"; case .webdav: return "WebDAV"; case .mosh: return "Mosh"; case .adb: return "ADB"; case .docker: return "Docker"; case .kubernetes: return "Kubernetes"; case .localShell: return "Локальная консоль" } }
    var icon: String { switch self { case .ssh, .mosh, .telnet, .localShell: return "terminal"; case .website, .web: return "globe"; case .rtsp, .rtsps: return "video"; case .information: return "doc.text"; case .serial: return "cable.connector"; case .rdp, .vnc: return "desktopcomputer"; case .ftp, .ftps, .webdav: return "folder.badge.gearshape"; case .adb: return "iphone"; case .docker, .kubernetes: return "shippingbox" } }
    var badge: String { switch self {
        case .website, .web: return "WEB"
        case .information: return "INFO"
        case .serial: return "COM"
        case .localShell: return "LOCAL"
        case .kubernetes: return "K8S"
        default: return rawValue.uppercased()
    } }
    var isWeb: Bool { self == .website || self == .web }
    var isStream: Bool { self == .rtsp || self == .rtsps }
    var isFiles: Bool { [.ftp, .ftps, .webdav].contains(self) }
    var isDesktop: Bool { self == .rdp || self == .vnc }
    var isConsole: Bool { [.ssh, .serial, .telnet, .mosh, .adb, .docker, .kubernetes, .localShell].contains(self) }
    var isSession: Bool { isConsole || isDesktop || isFiles || isWeb || isStream }
    var hasPassword: Bool { isDesktop || isFiles }
    var defaultPort: String { switch self { case .rdp: return "3389"; case .vnc: return "5900"; case .rtsp: return "554"; case .rtsps: return "322"; case .telnet: return "23"; case .ftp, .ftps: return "21"; case .webdav: return "443"; case .adb: return "5555"; default: return "22" } }

    func streamURL(_ text: String) -> URL? {
        guard isStream, !text.isEmpty, text.utf8.count <= 2048,
              !text.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              !text.contains(where: \.isWhitespace), var parts = URLComponents(string: text),
              parts.scheme?.lowercased() == rawValue, parts.host?.isEmpty == false,
              parts.user == nil, parts.password == nil, parts.fragment == nil,
              parts.port.map({ (1...65535).contains($0) }) ?? true else { return nil }
        parts.scheme = rawValue
        return parts.url
    }

    func streamPlaybackURL(_ text: String, username: String? = nil, password: String = "") -> URL? {
        guard let address = streamURL(text) else { return nil }
        guard let username else { return address }
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        guard !username.isEmpty, !username.contains(":"),
              !username.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              !password.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              let user = username.addingPercentEncoding(withAllowedCharacters: unreserved),
              let secret = password.addingPercentEncoding(withAllowedCharacters: unreserved),
              user.utf8.count + 1 + secret.utf8.count < 128,
              var parts = URLComponents(url: address, resolvingAgainstBaseURL: false) else { return nil }
        parts.percentEncodedUser = user
        parts.percentEncodedPassword = secret
        parts.scheme = rawValue
        return parts.url
    }

    func streamPlayerArguments(_ text: String, trustedLeaf: URL? = nil, certificateName: String? = nil) -> [String]? {
        guard let stream = streamURL(text) else { return nil }
        var args = ["--mpv-demuxer-lavf-format=rtsp", "--mpv-rtsp-transport=tcp", "--mpv-ytdl=no"]
        if self == .rtsps {
            args.append("--mpv-tls-verify=yes")
            var tls = "tls_verify=1,timeout=5000000"
            if let trustedLeaf {
                guard trustedLeaf.isFileURL, !trustedLeaf.path.contains(",") else { return nil }
                tls += ",ca_file=" + trustedLeaf.path
                if let certificateName, SSHConfig.matches(certificateName, "^[A-Za-z0-9][A-Za-z0-9.\\-]{0,252}$") {
                    tls += ",verifyhost=" + certificateName
                }
            }
            args.append("--mpv-demuxer-lavf-o=" + tls)
        }
        return args + [stream.absoluteString]
    }
}

struct WebLoginSelectors: Codable, Equatable {
    var username = ""
    var password = ""
    var submit = ""
    var next: String? = nil
    var isTwoStep: Bool { next != nil }
    var validation: String? {
        let values = [username, password, submit] + (next.map { [$0] } ?? [])
        return values.allSatisfy { !$0.trimmingCharacters(in: .whitespaces).isEmpty && $0.utf8.count <= 512 && !$0.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) } && (isTwoStep ? username != next! && password != submit : Set(values).count == 3) ? nil : "Укажи CSS-селекторы полей логина, пароля и кнопки входа, до 512 байт каждый."
    }
}

struct ConnectionSettings: Codable, Equatable {
    var domain = ""
    var path = "/"
    var shell = "/bin/zsh"
    var workingDirectory = ""
    var device = ""
    var adbNetwork = false
    var container = ""
    var namespace = "default"
    var context = ""
    var containerShell = "/bin/sh"
    var width = 1280
    var height = 800
    var ftpsImplicit = false
    var certificateAuthority = ""
    var wireGuardID: UUID? = nil
    var tunnel: RecordTunnelSettings? = nil
    var streamAuthentication: Bool? = nil
    var webAutoLogin: Bool? = nil
    var webLoginSelectors: WebLoginSelectors? = nil
    var rdpClipboard: Bool? = nil
    var rdpSharedFolder: String? = nil
    var rdpMonitors: Int? = nil
    var rdpAutoResize: Bool? = nil
    var vncViewOnly: Bool? = nil
    var vncAutoReconnect: Bool? = nil
    var vncClipboardUTF8: Bool? = nil
    var validation: String? {
        guard (320...3840).contains(width), (200...2160).contains(height) else { return "Проверь размер рабочего стола." }
        if wireGuardID != nil && tunnel != nil { return "Выбери WireGuard или SSH-туннель." }
        if let tunnel, let error = tunnel.validation { return error }
        if let selectors = webLoginSelectors, let error = selectors.validation { return error }
        let monitors = rdpMonitors ?? 1
        guard (1...4).contains(monitors), width * monitors <= 8192, width * height * monitors <= 33_000_000,
              rdpSharedFolder.map({ $0.isEmpty || ($0.hasPrefix("/") && $0.utf8.count <= 4096 && !$0.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })) }) ?? true else { return "Проверь число мониторов, разрешение и общую папку RDP (до 8192 пикселей по ширине и 33 Мп)." }
        let fields = [domain, path, shell, workingDirectory, device, container, namespace, context, containerShell, certificateAuthority]
        guard fields.allSatisfy({ $0.utf8.count <= 4096 && !$0.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) }) else { return "Проверь параметры подключения и размер рабочего стола." }
        return nil
    }
}

struct RecordTunnelSettings: Codable, Equatable {
    var sshID: String
    var validation: String? { sshID.isEmpty || sshID.utf8.count > 4096 || sshID.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) ? "Выбери SSH-запись для туннеля." : nil }
}

struct SSHSnapshot {
    let aliases: [SSHAlias]
    let data: Data
    let warnings: [String]
}

enum SSHAuthentication: String, Codable, CaseIterable, Identifiable {
    case automatic, key, password, keyAndPassword
    var id: String { rawValue }
    var title: String { switch self { case .automatic: return "Автоматически"; case .key: return "SSH-ключ"; case .password: return "Пароль"; case .keyAndPassword: return "SSH-ключ и пароль" } }
    var usesPassword: Bool { self == .password || self == .keyAndPassword }
    var usesKey: Bool { self == .key || self == .keyAndPassword }
    static func selected(key: Bool, password: Bool) -> Self { key ? (password ? .keyAndPassword : .key) : (password ? .password : .automatic) }
    var options: [(String, String)] {
        switch self {
        case .automatic: return []
        case .key: return [("PubkeyAuthentication", "yes"), ("PreferredAuthentications", "publickey")]
        case .password: return [("PubkeyAuthentication", "no"), ("PreferredAuthentications", "password,keyboard-interactive"), ("PasswordAuthentication", "yes"), ("KbdInteractiveAuthentication", "yes")]
        case .keyAndPassword: return [("PubkeyAuthentication", "yes"), ("PreferredAuthentications", "publickey,password,keyboard-interactive"), ("PasswordAuthentication", "yes"), ("KbdInteractiveAuthentication", "yes")]
        }
    }
}
extension SSHAlias {
    var authentication: SSHAuthentication {
        if value("PubkeyAuthentication")?.lowercased() == "no" { return .password }
        if value("PreferredAuthentications")?.lowercased() == "publickey" { return .key }
        if value("PreferredAuthentications")?.lowercased() == "publickey,password,keyboard-interactive" { return .keyAndPassword }
        return .automatic
    }
    var availabilityEndpoint: (host: String, port: UInt16)? {
        guard transport?.wireGuardID == nil else { return nil }
        if let kind = recordKind, kind.isStream {
            guard let url = website.flatMap(kind.streamURL), let host = url.host,
                  let port = UInt16(url.port.map(String.init) ?? kind.defaultPort) else { return nil }
            return (host, port)
        }
        if recordKind?.isWeb == true || recordKind == .webdav {
            guard let text = website, let url = URL(string: text), ["http", "https"].contains(url.scheme?.lowercased() ?? ""), let host = url.host, !host.isEmpty,
                  url.user == nil, url.password == nil, !text.contains(where: { $0.isWhitespace || $0 == "\0" }),
                  let port = UInt16(exactly: url.port ?? (url.scheme?.lowercased() == "https" ? 443 : 80)), port > 0 else { return nil }
            return (host, port)
        }
        guard canSSH || recordKind.map({ [RecordKind.rdp, .vnc, .telnet, .ftp, .ftps, .mosh].contains($0) }) == true || (recordKind == .adb && transport?.adbNetwork == true),
              !host.isEmpty, let port = UInt16(port), port > 0 else { return nil }
        return (host, port)
    }
}

enum SSHLegacyCompatibility {
    static let keyExchange = SSHOption(key: "KexAlgorithms", value: "+diffie-hellman-group14-sha1")
    private static let managedOptions = [
        SSHOption(key: "HostKeyAlgorithms", value: "+ssh-rsa"),
        SSHOption(key: "Ciphers", value: "+aes128-cbc")
    ]
    // Marks reversible overrides separately from any user-authored directives.
    private static let managedComment = "# SSH Hub legacy SSH"

    static var keyExchangeDirective: String { keyExchange.key + " " + keyExchange.value }
    static let managedDirectives = managedOptions.map { $0.key + " " + $0.value + " " + managedComment }

    static func isKeyExchangeKey(_ key: String) -> Bool { key.caseInsensitiveCompare(keyExchange.key) == .orderedSame }
    static func isKeyExchangeDirective(_ line: String) -> Bool {
        let parts = SSHConfig.tokens(line)
        return parts.count == 2 && isKeyExchangeKey(parts[0]) && parts[1] == keyExchange.value
    }
    static func isManagedDirective(_ line: String) -> Bool {
        guard line.trimmingCharacters(in: .whitespacesAndNewlines).hasSuffix(managedComment) else { return false }
        let parts = SSHConfig.tokens(line)
        guard parts.count == 2 else { return false }
        return managedOptions.contains { parts[0].caseInsensitiveCompare($0.key) == .orderedSame && parts[1] == $0.value }
    }
}

struct AliasDraft {
    var name = ""
    var host = ""
    var user = NSUserName()
    var port = "22"
    var identity = ""
    var jump = ""
    var authentication: SSHAuthentication = .automatic
    var rawOptions: [String] = []
    var legacySSHCompatibility = false
    var manageIdentitiesOnly = true
    var manageAuthentication = true
    var inheritedFields: Set<String> = []
    var trimmedName: String { name.trimmingCharacters(in: .whitespaces) }
    var trimmedHost: String { host.trimmingCharacters(in: .whitespaces) }

    func validation(existing: [SSHAlias]) -> String? {
        if !SSHConfig.matches(trimmedName, "^[A-Za-z0-9_][A-Za-z0-9_.-]*$") {
            return "Алиас: латинские буквы, цифры, точка, дефис или подчёркивание. Первый символ — буква, цифра или подчёркивание."
        }
        if existing.contains(where: { $0.name.caseInsensitiveCompare(trimmedName) == .orderedSame }) {
            return "Алиас с таким именем уже существует, в том числе в подключённых файлах."
        }
        if !SSHConfig.matches(trimmedHost, "^[A-Za-z0-9_:.%\\-]+$") {
            return "Укажи IP-адрес или имя сервера без пробелов. IPv6 вводится без квадратных скобок."
        }
        let login = user.trimmingCharacters(in: .whitespaces)
        if login.isEmpty || login.contains(where: { $0.isNewline || $0 == "\0" }) {
            return "Укажи пользователя SSH одной строкой."
        }
        guard let number = Int(port), (1...65535).contains(number) else {
            return "Порт должен быть числом от 1 до 65535."
        }
        if identity.contains(where: { $0.isNewline || $0 == "\0" }) {
            return "Путь к ключу должен занимать одну строку."
        }
        if !jump.isEmpty && !SSHConfig.matches(jump, "^[A-Za-z0-9_.:@,%+\\-\\[\\]]+$") {
            return "Промежуточный сервер: алиас или user@host:port. Несколько серверов разделяются запятой."
        }
        if let error = Self.validateRawOptions(rawOptions) { return error }
        return nil
    }
    static func validateRawOptions(_ lines: [String]) -> String? {
        guard lines.count <= 2000, lines.reduce(0, { $0 + $1.utf8.count }) <= 256_000,
              lines.allSatisfy({ line in
                  let parts = SSHConfig.tokens(line)
                  return !line.contains(where: { $0.isNewline || $0 == "\0" }) && parts.count > 1 &&
                      SSHConfig.matches(parts[0], "^[A-Za-z][A-Za-z0-9]+$") && !["host", "match", "include"].contains(parts[0].lowercased())
              }) else { return "Некорректные дополнительные параметры SSH." }
        return nil
    }

    var renderedRawOptions: [String] {
        rawOptions.filter {
            !SSHLegacyCompatibility.isManagedDirective($0) &&
            (!legacySSHCompatibility || !SSHLegacyCompatibility.isKeyExchangeDirective($0))
        }
    }

    var block: String { renderBlock(resolveVaultIdentity: true) }

    func renderBlock(resolveVaultIdentity: Bool) -> String {
        var result = "Host \(trimmedName)\n"
        if !inheritedFields.contains("hostname") { result += "    HostName \(SSHConfig.configQuote(trimmedHost))\n" }
        if !inheritedFields.contains("user") { result += "    User \(SSHConfig.configQuote(user.trimmingCharacters(in: .whitespaces)))\n" }
        if !inheritedFields.contains("port") { result += "    Port \(port)\n" }
        if !identity.trimmingCharacters(in: .whitespaces).isEmpty {
            result += "    IdentityFile \(SSHConfig.configQuote(identity.trimmingCharacters(in: .whitespaces)))\n"
            if manageIdentitiesOnly { result += "    IdentitiesOnly yes\n" }
        }
        if manageAuthentication { for (key, value) in authentication.options { result += "    \(key) \(value)\n" } }
        if !jump.isEmpty { result += "    ProxyJump \(jump)\n" }
        if legacySSHCompatibility {
            result += "    " + SSHLegacyCompatibility.keyExchangeDirective + "\n"
            result += SSHLegacyCompatibility.managedDirectives.map { "    " + $0 + "\n" }.joined()
        }
        result += renderedRawOptions.map { "    " + $0 + "\n" }.joined()
        guard resolveVaultIdentity else { return result }
        return result.components(separatedBy: "\n").map { line in
            let parts = SSHConfig.tokens(line)
            guard parts.first?.lowercased() == "identityfile", let value = parts.dropFirst().first, PortableSecretBridge.active || value.hasPrefix("/__ssh_hub_key__/") else { return line }
            return "    IdentityFile " + SSHConfig.configQuote(PortableSecretBridge.identity(value))
        }.joined(separator: "\n")
    }
}

enum ConfigError: LocalizedError {
    case message(String)
    var errorDescription: String? {
        if case .message(let message) = self { return message }
        return nil
    }
}

final class SSHConfig {
    let url: URL
    let sshDirectory: URL
    init(url: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh/config")) {
        self.url = url
        self.sshDirectory = url.deletingLastPathComponent()
    }

    static func matches(_ text: String, _ pattern: String) -> Bool {
        text.range(of: pattern, options: .regularExpression) != nil
    }
    static func shellQuote(_ text: String) -> String {
        if matches(text, "^[A-Za-z0-9_][A-Za-z0-9_.-]*$") { return text }
        return "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
    static func configQuote(_ text: String) -> String {
        return "\"" + text.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    // Tokenize values without running a shell or evaluating Match exec directives.
    static func tokens(_ line: String) -> [String] {
        var result: [String] = [], value = ""
        var quote: Character?, escaped = false
        for char in line {
            if escaped { value.append(char); escaped = false; continue }
            if char == "\\" { escaped = true; continue }
            if let current = quote {
                if char == current { quote = nil } else { value.append(char) }
            } else if char == "\"" || char == "'" {
                quote = char
            } else if char == "#" { break
            } else if char.isWhitespace || (char == "=" && result.isEmpty) {
                if !value.isEmpty { result.append(value); value = "" }
            } else { value.append(char) }
        }
        if escaped { value.append("\\") }
        if !value.isEmpty { result.append(value) }
        return result
    }

    func load() throws -> SSHSnapshot {
        let data = FileManager.default.fileExists(atPath: url.path) ? try Data(contentsOf: url) : Data()
        guard String(data: data, encoding: .utf8) != nil else {
            throw ConfigError.message("SSH-конфиг не в UTF-8. Приложение не будет его изменять.")
        }
        var aliases: [SSHAlias] = [], warnings: [String] = [], active: [Int] = []
        var visited = Set<String>()
        try parse(url, aliases: &aliases, active: &active, warnings: &warnings, visited: &visited, depth: 0)
        return SSHSnapshot(aliases: aliases, data: data, warnings: warnings)
    }

    private func parse(_ file: URL, aliases: inout [SSHAlias], active: inout [Int],
                       warnings: inout [String], visited: inout Set<String>, depth: Int) throws {
        let resolved = file.resolvingSymlinksInPath()
        guard depth < 16, visited.insert(resolved.path).inserted else { return }
        guard FileManager.default.fileExists(atPath: file.path) else { return }
        let content: String
        do { content = try String(contentsOf: file, encoding: .utf8) }
        catch {
            if depth == 0 { throw error }
            warnings.append("Не удалось прочитать \(file.path): \(error.localizedDescription)")
            return
        }
        for (index, line) in content.components(separatedBy: "\n").enumerated() {
            let parts = Self.tokens(line)
            guard let first = parts.first else { continue }
            let key = first.lowercased()
            if key == "host" {
                active = []
                for name in parts.dropFirst() where !name.contains(where: { "*?!".contains($0) }) {
                    aliases.append(SSHAlias(name: name, source: file, line: index + 1))
                    active.append(aliases.count - 1)
                }
            } else if key == "match" {
                active = []
            } else if key == "include" {
                for pattern in parts.dropFirst() {
                    for child in expand(pattern) {
                        try parse(child, aliases: &aliases, active: &active, warnings: &warnings,
                                  visited: &visited, depth: depth + 1)
                    }
                }
            } else if parts.count > 1 {
                for index in active {
                    aliases[index].options.append(SSHOption(key: first, value: parts.dropFirst().joined(separator: " ")))
                }
            }
        }
    }

    private func expand(_ pattern: String) -> [URL] {
        let expanded = (pattern as NSString).expandingTildeInPath
        let absolute = expanded.hasPrefix("/") ? expanded : sshDirectory.appendingPathComponent(expanded).path
        var state = glob_t()
        let status = absolute.withCString { Darwin.glob($0, 0, nil, &state) }
        defer { globfree(&state) }
        guard status == 0, let paths = state.gl_pathv else { return [] }
        return (0..<Int(state.gl_pathc)).compactMap { index in
            guard let path = paths[index] else { return nil }
            return URL(fileURLWithPath: String(cString: path))
        }
    }

    // Preserve the original document verbatim. A Host * boundary keeps any original
    // leading global directives outside the new Host block.
    static func inserting(_ block: String, into original: String) -> String {
        if original.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return block + "\n" + original
        }
        let directive = original.components(separatedBy: .newlines)
            .lazy.compactMap { tokens($0).first?.lowercased() }.first
        let boundary = directive != nil && directive != "host" && directive != "match" ? "Host *\n\n" : ""
        return block + "\n" + boundary + original
    }

    @discardableResult func create(_ draft: AliasDraft, expectedData: Data, resolveVaultIdentity: Bool = true) throws -> URL? {
        let fm = FileManager.default
        if !fm.fileExists(atPath: sshDirectory.path) {
            try fm.createDirectory(at: sshDirectory, withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
        }
        let lockURL = sshDirectory.appendingPathComponent(".ssh-aliases.lock")
        let fd = Darwin.open(lockURL.path, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw ConfigError.message("Не удалось открыть блокировку SSH-конфига.") }
        defer { Darwin.close(fd) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            throw ConfigError.message("Другое окно приложения сохраняет конфиг. Повтори через секунду.")
        }
        defer { flock(fd, LOCK_UN) }
        let current = try load()
        guard current.data == expectedData else {
            throw ConfigError.message("Конфиг изменился после открытия формы. Закрой форму, обнови список и повтори сохранение.")
        }
        if let error = draft.validation(existing: current.aliases) { throw ConfigError.message(error) }
        guard let original = String(data: current.data, encoding: .utf8) else {
            throw ConfigError.message("Невозможно прочитать конфиг.")
        }
        let target = url.resolvingSymlinksInPath()
        var backup: URL?
        if fm.fileExists(atPath: target.path) {
            let formatter = DateFormatter()
            formatter.dateFormat = "yyyyMMdd-HHmmss"
            let suffix = formatter.string(from: Date()) + "-" + String(UUID().uuidString.prefix(6))
            let backupURL = target.deletingLastPathComponent()
                .appendingPathComponent(target.lastPathComponent + ".backup-" + suffix)
            let backupFD = Darwin.open(backupURL.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0o600)
            guard backupFD >= 0 else { throw ConfigError.message("Не удалось создать резервную копию SSH-конфига.") }
            let backupHandle = FileHandle(fileDescriptor: backupFD, closeOnDealloc: true)
            try backupHandle.write(contentsOf: current.data)
            try backupHandle.synchronize()
            try backupHandle.close()
            backup = backupURL
        }
        let newData = Data(Self.inserting(draft.renderBlock(resolveVaultIdentity: resolveVaultIdentity), into: original).utf8)
        // Stage with restricted permissions before replacing the destination.
        let staged = target.deletingLastPathComponent().appendingPathComponent(".ssh-config-" + UUID().uuidString)
        guard fm.createFile(atPath: staged.path, contents: newData, attributes: [.posixPermissions: 0o600]) else {
            throw ConfigError.message("Нет доступа для сохранения SSH-конфига.")
        }
        defer { try? fm.removeItem(at: staged) }
        let latest = fm.fileExists(atPath: target.path) ? try Data(contentsOf: target) : Data()
        guard latest == current.data else {
            throw ConfigError.message("Конфиг изменился во время сохранения. Изменения не записаны.")
        }
        guard Darwin.rename(staged.path, target.path) == 0 else {
            throw ConfigError.message("Не удалось заменить SSH-конфиг: \(String(cString: strerror(errno)))")
        }
        return backup
    }
}

struct SerialSettings: Codable, Equatable {
    var device = ""
    var baud = 115200
    var dataBits = 8
    var parity = "none"
    var stopBits = 1
    var flow = "none"
    static let speeds = [1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400]
    var summary: String { "\(device) · \(baud) · \(dataBits)\(parity == "even" ? "E" : parity == "odd" ? "O" : "N")\(stopBits)" }
    var validation: String? {
        guard device.hasPrefix("/dev/cu.") || device.hasPrefix("/dev/tty.") || SSHConfig.matches(device, "^/dev/ttys[0-9]+$") else { return "Выбери serial-устройство /dev/cu.* или /dev/tty.*." }
        guard !device.contains(where: { $0.isWhitespace || $0 == "\0" }), !device.dropFirst(5).contains("/"), Self.speeds.contains(baud), [7, 8].contains(dataBits), ["none", "even", "odd"].contains(parity), [1, 2].contains(stopBits), ["none", "rtscts", "xonxoff"].contains(flow) else { return "Некорректные параметры serial port." }
        return nil
    }
    var arguments: [String] { [device, String(baud), String(dataBits), parity, String(stopBits), flow] }
    static var devices: [String] { ((try? FileManager.default.contentsOfDirectory(atPath: "/dev")) ?? []).filter { $0.hasPrefix("cu.") || $0.hasPrefix("tty.") }.sorted().map { "/dev/" + $0 } }
}

// Kept with transport schemas so every import/editor validates the same combinations.
enum WireGuardRecordValidation {
    static func check(kind: RecordKind, tunnel: RecordTunnelSettings?) throws {
        guard [.ssh, .rdp, .vnc, .web, .website, .telnet, .ftp, .ftps, .webdav].contains(kind), tunnel == nil else { throw ConfigError.message("WireGuard поддерживает SSH/SFTP, RDP, VNC, Telnet, FTP/FTPS, WebDAV и сайты. Совмещение с SSH-туннелем не поддерживается.") }
    }
}
