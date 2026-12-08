import Foundation

struct AHSPassConfiguration: Codable, Equatable, Sendable {
    let origin: String
    let token: String
    let initialDatabaseID: String?

    init(address: String, token: String, databaseID: String) throws {
        let address = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var url = URLComponents(string: address), url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty, url.user == nil, url.password == nil,
              url.path.isEmpty || url.path == "/", url.query == nil, url.fragment == nil,
              url.port.map({ (1...65535).contains($0) }) ?? true else {
            throw ConfigError.message("Укажи HTTPS-адрес сервера AHS Pass без пути и параметров.")
        }
        url.scheme = "https"; url.host = host.lowercased(); url.path = ""
        if url.port == 443 { url.port = nil }
        guard let origin = url.string, origin.utf8.count <= 512,
              !origin.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw ConfigError.message("Некорректный адрес AHS Pass.")
        }
        let token = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard SSHConfig.matches(token, "^ahsp_[A-Za-z0-9_-]{20,250}$") else {
            throw ConfigError.message("Вставь API-токен AHS Pass с правом vault:read.")
        }
        let databaseID = databaseID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard databaseID.isEmpty || AHSPassReference.validDatabaseID(databaseID) else {
            throw ConfigError.message("Проверь идентификатор базы AHS Pass.")
        }
        self.origin = origin; self.token = token; initialDatabaseID = databaseID.isEmpty ? nil : databaseID
    }
}

struct AHSPassCredentialStore: AHSPassCredentialSource {
    let scope: String
    private let service = "ahs-pass/configuration"

    func load() throws -> AHSPassConfiguration? {
        guard PortableSecretBridge.active else { throw SharedCredentialError.locked }
        guard let data = try PortableSecretBridge.read(service, scope) else { return nil }
        let value = try JSONDecoder().decode(AHSPassConfiguration.self, from: data)
        return try AHSPassConfiguration(address: value.origin, token: value.token, databaseID: value.initialDatabaseID ?? "")
    }

    func save(_ value: AHSPassConfiguration) throws {
        guard PortableSecretBridge.active else { throw SharedCredentialError.locked }
        try PortableSecretBridge.write(service, scope, JSONEncoder().encode(value))
    }

    func password(_ reference: AHSPassReference) async throws -> String {
        guard let config = try load() else { throw ConfigError.message("Подключи AHS Pass в настройках хранилищ паролей.") }
        guard config.origin == reference.origin else { throw ConfigError.message("Сервер AHS Pass изменился. Выбери запись на новом сервере.") }
        return try await AHSPassClient(config: config).password(reference)
    }
}

struct AHSPassClient: Sendable {
    struct Database: Decodable, Identifiable, Sendable {
        let id: String
        let name: String
    }
    struct Databases: Decodable, Sendable {
        let databases: [Database]
        let activeDatabaseId: String
    }
    struct Page: Sendable {
        let entries: [AHSPassReference]
        let hasNext: Bool
    }
    struct Group: Decodable, Identifiable, Sendable {
        let id: String
        let name: String
        let depth: Int
        let writable: Bool
        let isRecycleBin: Bool

        var pickerTitle: String { String(repeating: "  ", count: min(8, max(0, depth))) + name }
    }
    struct Transfer: Encodable, Sendable {
        let groupId: String
        let title: String
        let username: String
        let password: String
        let url: String
    }
    private struct Pagination: Decodable {
        let page: Int
        let pages: Int
    }
    private struct GroupList: Decodable {
        let groups: [Group]
        let pagination: Pagination
    }
    private struct CreatedEntry: Decodable {
        let entry: ListedEntry
    }
    private struct PasswordUpdate: Encodable {
        let databaseId: String
        let revision: String
        let expectedTitle: String
        let expectedUsername: String
        let password: String
    }
    private struct PasswordRevision: Decodable { let id: UUID; let revision: String }
    private struct UpdatedPassword: Decodable { let id: UUID }
    private struct ListedEntry: Decodable {
        let id: UUID
        let title: String
        let username: String
        let entryType: String?
    }
    private struct PasswordEntry: Decodable {
        let id: UUID
        let username: String
        let password: String
        let entryType: String?
        let expires: Bool?
        let expiryTime: String?
    }
    private struct List<Entry: Decodable>: Decodable {
        let entries: [Entry]
        let pagination: Pagination
    }

    let config: AHSPassConfiguration
    var read: @Sendable (URLRequest) async throws -> Data = { try await AHSPassHTTPS.read($0) }

    func databases(_ requested: String? = nil) async throws -> Databases {
        let value: Databases = try await request("databases", database: requested ?? config.initialDatabaseID)
        let visible = value.databases.filter { AHSPassReference.validDatabaseID($0.id) && !$0.name.isEmpty }
        guard visible.contains(where: { $0.id == value.activeDatabaseId }),
              requested == nil || requested == value.activeDatabaseId else {
            throw ConfigError.message("Выбранная база AHS Pass недоступна.")
        }
        return Databases(databases: visible, activeDatabaseId: value.activeDatabaseId)
    }

    func entries(database: String, search: String, page: Int) async throws -> Page {
        _ = try await databases(database)
        let list: List<ListedEntry> = try await request("entries", database: database, query: pageQuery(search: search, page: page))
        try validatePage(page, actual: list.pagination.page, pages: list.pagination.pages)
        let values = list.entries.compactMap { item -> AHSPassReference? in
            guard item.entryType == nil || item.entryType == "login" else { return nil }
            let reference = AHSPassReference(origin: config.origin, databaseID: database, id: item.id, title: item.title, username: item.username)
            return reference.valid ? reference : nil
        }
        _ = try await databases(database)
        return Page(entries: values, hasNext: page < list.pagination.pages)
    }

    func writableGroups(database: String) async throws -> [Group] {
        _ = try await databases(database)
        var groups: [Group] = []
        var seen = Set<String>()
        for page in 1...20 {
            let result: GroupList = try await request("groups", database: database, query: pageQuery(search: "", page: page))
            try validatePage(page, actual: result.pagination.page, pages: result.pagination.pages)
            groups += result.groups.filter { group in
                group.writable && !group.isRecycleBin && !group.name.isEmpty &&
                    AHSPassReference.validDatabaseID(group.id) && seen.insert(group.id).inserted
            }
            if page >= result.pagination.pages {
                _ = try await databases(database)
                return groups
            }
        }
        throw ConfigError.message("В базе AHS Pass слишком много групп для выбора.")
    }

    func create(_ draft: Transfer, database: String, requestID: UUID, validate: @MainActor () throws -> Void) async throws -> AHSPassReference {
        let proposed = AHSPassReference(origin: config.origin, databaseID: database, id: requestID, title: draft.title, username: draft.username)
        guard proposed.valid, AHSPassReference.validDatabaseID(draft.groupId),
              draft.password.utf8.count <= 16384, draft.url.utf8.count <= 4096 else {
            throw ConfigError.message("Проверь название, логин и адрес записи AHS Pass.")
        }
        _ = try await databases(database)
        try await validate()
        let result: CreatedEntry = try await request("entries", database: database, method: "POST", body: JSONEncoder().encode(draft), requestID: requestID)
        let reference = AHSPassReference(origin: config.origin, databaseID: database, id: result.entry.id,
                                         title: result.entry.title, username: result.entry.username)
        guard reference.valid, result.entry.entryType == nil || result.entry.entryType == "login" else {
            throw ConfigError.message("Не удалось подтвердить создание записи. Проверь выбранную базу в AHS Pass.")
        }
        return reference
    }

    func updatePassword(_ password: String, reference: AHSPassReference, validate: @MainActor () throws -> Void = {}) async throws {
        guard reference.valid, reference.origin == config.origin else {
            throw ConfigError.message("Сервер AHS Pass изменился. Выбери запись заново.")
        }
        guard Self.validReplacementPassword(password) else {
            throw ConfigError.message("Укажи новый пароль одной строкой до 16 КБ.")
        }
        let path = "entries/" + reference.id.uuidString.lowercased() + "/password"
        let current: PasswordRevision = try await request(path, database: reference.databaseID)
        guard current.id == reference.id, SSHConfig.matches(current.revision, "^[a-f0-9]{64}$") else {
            throw ConfigError.message("AHS Pass не подтвердил версию выбранной записи.")
        }
        try await validate()
        let payload = PasswordUpdate(databaseId: reference.databaseID, revision: current.revision, expectedTitle: reference.title,
                                     expectedUsername: reference.username, password: password)
        let response: UpdatedPassword = try await request(path,
            database: reference.databaseID, method: "PUT", body: JSONEncoder().encode(payload), requestID: UUID())
        guard response.id == reference.id else { throw ConfigError.message("AHS Pass не подтвердил обновление выбранной записи.") }
    }

    static func validReplacementPassword(_ password: String) -> Bool {
        !password.isEmpty && password.utf8.count <= 16384 && !password.contains { $0 == "\0" || $0.isNewline }
    }

    func password(_ reference: AHSPassReference) async throws -> String {
        guard reference.valid, reference.origin == config.origin else {
            throw ConfigError.message("Некорректная привязка AHS Pass.")
        }
        _ = try await databases(reference.databaseID)
        for page in 1...8 {
            let list: List<PasswordEntry> = try await request("entries", database: reference.databaseID,
                query: pageQuery(search: reference.title, page: page))
            try validatePage(page, actual: list.pagination.page, pages: list.pagination.pages)
            let matches = list.entries.filter { $0.id == reference.id }
            if matches.count == 1, let item = matches.first {
                guard item.username == reference.username, item.entryType == nil || item.entryType == "login" else {
                    throw ConfigError.message("Логин в AHS Pass изменился. Выбери запись заново.")
                }
                if item.expires == true {
                    let formatter = ISO8601DateFormatter()
                    let date = item.expiryTime.flatMap { value -> Date? in
                        formatter.formatOptions = [.withInternetDateTime]
                        if let date = formatter.date(from: value) { return date }
                        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
                        return formatter.date(from: value)
                    }
                    guard let date, date > Date() else { throw ConfigError.message("Срок действия записи AHS Pass истёк.") }
                }
                guard !item.password.isEmpty, item.password.utf8.count <= 16384,
                      !item.password.contains(where: { $0 == "\0" || $0.isNewline }) else {
                    throw ConfigError.message("В записи AHS Pass нет подходящего пароля.")
                }
                _ = try await databases(reference.databaseID)
                return item.password
            }
            guard matches.isEmpty, page < list.pagination.pages else { break }
        }
        throw ConfigError.message("Запись AHS Pass недоступна или переименована. Выбери её заново.")
    }

    private func pageQuery(search: String, page: Int) -> [URLQueryItem] {
        [.init(name: "search", value: search), .init(name: "page", value: String(page)), .init(name: "perPage", value: "30")]
    }

    private func validatePage(_ page: Int, actual: Int, pages: Int) throws {
        guard page == actual, pages >= 0 else { throw ConfigError.message("AHS Pass вернул некорректную страницу записей.") }
    }

    private func request<Value: Decodable>(_ path: String, database: String?, query: [URLQueryItem] = [],
                                           method: String = "GET", body: Data? = nil, requestID: UUID? = nil) async throws -> Value {
        try Task.checkCancellation()
        guard database.map(AHSPassReference.validDatabaseID) ?? true,
              var address = URLComponents(string: config.origin) else { throw ConfigError.message("Некорректные данные подключения AHS Pass.") }
        address.path = "/api/v1/" + path
        address.queryItems = query.isEmpty ? nil : query
        guard let url = address.url else { throw ConfigError.message("Некорректный адрес AHS Pass.") }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 12)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("Bearer " + config.token, forHTTPHeaderField: "Authorization")
        if let database {
            request.setValue(database, forHTTPHeaderField: "X-AHS-Database")
            request.setValue("ahs_pass_database=" + database, forHTTPHeaderField: "Cookie")
        }
        if let body, let requestID {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue(requestID.uuidString, forHTTPHeaderField: "Idempotency-Key")
        }
        let data = try await read(request)
        do { return try JSONDecoder().decode(Value.self, from: data) }
        catch { throw ConfigError.message("AHS Pass вернул ответ в неподдерживаемом формате.") }
    }
}

private final class AHSPassHTTPS: NSObject, URLSessionTaskDelegate {
    static func read(_ request: URLRequest) async throws -> Data {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForResource = 15
        let session = URLSession(configuration: configuration, delegate: AHSPassHTTPS(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse else { throw ConfigError.message("AHS Pass вернул некорректный ответ.") }
            switch http.statusCode {
            case 200 where request.httpMethod != "POST", 201 where request.httpMethod == "POST": break
            case 403 where request.httpMethod == "PUT":
                throw ConfigError.message("AHS Pass запретил изменение пароля. Проверь право vault:write и доступ к записи.")
            case 404 where request.url?.path.hasSuffix("/password") == true:
                throw ConfigError.message("Запись недоступна или сервер AHS Pass ещё не поддерживает смену пароля из SSH Hub.")
            case 409 where request.httpMethod == "PUT":
                throw ConfigError.message("Запись AHS Pass изменилась. Проверь её и повтори сохранение.")
            case 403 where request.httpMethod == "POST":
                throw ConfigError.message("AHS Pass запретил запись. Проверь право vault:write и доступ на изменение выбранной группы.")
            case 401, 403: throw ConfigError.message("AHS Pass отклонил токен или доступ к базе.")
            case 429: throw ConfigError.message("Достигнут лимит запросов AHS Pass. Повтори попытку позже.")
            default: throw ConfigError.message("AHS Pass не смог выполнить запрос (HTTP \(http.statusCode)).")
            }
            let limit = 4 * 1024 * 1024
            guard http.expectedContentLength <= limit else { throw ConfigError.message("Ответ AHS Pass слишком большой. Уточни поиск или ограничь доступ токена.") }
            var data = Data()
            if http.expectedContentLength > 0 { data.reserveCapacity(Int(http.expectedContentLength)) }
            for try await byte in bytes {
                guard data.count < limit else { throw ConfigError.message("Ответ AHS Pass слишком большой. Уточни поиск или ограничь доступ токена.") }
                data.append(byte)
            }
            try Task.checkCancellation()
            return data
        } catch is CancellationError { throw CancellationError() }
        catch let error as ConfigError { throw error }
        catch {
            try Task.checkCancellation()
            throw ConfigError.message("Не удалось подключиться к AHS Pass по HTTPS. Проверь адрес, сеть и сертификат.")
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
