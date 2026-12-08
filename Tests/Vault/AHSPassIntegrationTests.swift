import Foundation
import XCTest
@testable import SSHHub

final class AHSPassIntegrationTests: XCTestCase {
    private let identifier = UUID(uuidString: "4B8BCD34-A37A-4240-BF70-AD2E5AC42014")!
    private let anotherID = UUID(uuidString: "38402CD2-30CE-4719-BA3B-75CD8E931DB2")!
    private let token = "ahsp_owned_test_token_not_a_secret_abc"
    private let origin = "https://pass.example.test"

    private func reference() -> AHSPassReference {
        AHSPassReference(origin: origin, databaseID: "owned", id: identifier, title: "Test server", username: "operator")
    }

    func testIndependentTogglesAndExclusiveRecordBinding() throws {
        var document = try JSONDecoder().decode(SharedCredentialDocument.self, from: Data(#"{"presets":[],"bindings":{},"requiresAuthentication":false}"#.utf8))
        XCTAssertEqual(document.activeServices, .keePass)
        XCTAssertEqual(RecordCredentialServices(keePass: false, ahsPass: false), .none)
        document.services = RecordCredentialServices(keePass: true, ahsPass: true)
        XCTAssertTrue(document.activeServices.usesKeePass)
        XCTAssertTrue(document.activeServices.usesAHSPass)
        let local = SharedCredentialPreset(title: "Owned fixture")
        document.presets = [local]
        try document.setChoice(.preset(local.id), for: "record")
        try document.setChoice(.ahsPass(reference()), for: "record")
        XCTAssertNil(document.bindings["record"])
        XCTAssertTrue(document.hasBinding("record"))
        document.moveBinding(from: "record", to: "renamed")
        XCTAssertFalse(document.hasBinding("record"))
        XCTAssertEqual(document.choice(for: "renamed"), .ahsPass(reference()))
        document.services = .keePass
        XCTAssertEqual(document.choice(for: "renamed"), .ahsPass(reference()))
        XCTAssertNil(document.validation)
        try document.setChoice(.record, for: "renamed")
        XCTAssertFalse(document.hasBinding("renamed"))
    }

    func testExistingMenuAndBadgeLayoutsShowNewActionsAndRespectCustomization() throws {
        let menu = [CustomMenuItem(id: "export"), CustomMenuItem(id: "keePass"), CustomMenuItem(id: "delete")]
        let visible = CustomMenuLayout.visible(try JSONEncoder().encode(menu), for: .record)
        XCTAssertEqual(Array(visible.prefix(5).map(\.id)), ["export", "keePass", "ahsPassReceive", "ahsPassSend", "delete"])

        let oldBadges = [RecordRowBadgeItem(id: "recordType"), RecordRowBadgeItem(id: "mfa", visible: false)]
        let badges = RecordRowBadgeSettings.decode(try JSONEncoder().encode(oldBadges))
        XCTAssertTrue(badges.contains(RecordRowBadgeItem(id: "ahsPass")))
        XCTAssertTrue(badges.contains(RecordRowBadgeItem(id: "mfa", visible: false)))
        XCTAssertFalse(VaultBuiltinSnapshot.includes("private-file/AHSPassTransfers/fixture.json"))
    }

    func testOriginAndDatabaseArePinnedAndPasswordUsesExactRecordID() async throws {
        let config = try AHSPassConfiguration(address: "HTTPS://PASS.EXAMPLE.TEST:443/", token: token, databaseID: "owned")
        XCTAssertEqual(config.origin, origin)
        for address in ["http://pass.example.test", "https://owner@pass.example.test", "https://pass.example.test/path"] {
            XCTAssertThrowsError(try AHSPassConfiguration(address: address, token: token, databaseID: ""))
        }
        let reference = reference(), unrelated = anotherID, token = token
        let client = AHSPassClient(config: config, read: { request in
            XCTAssertEqual(request.url?.host, "pass.example.test")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Cookie"), "ahs_pass_database=owned")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer " + token)
            XCTAssertFalse(request.url?.absoluteString.contains(token) == true)
            if request.url?.path == "/api/v1/databases" {
                return Data(#"{"activeDatabaseId":"owned","databases":[{"id":"owned","name":"Owned fixture"}]}"#.utf8)
            }
            XCTAssertEqual(request.url?.path, "/api/v1/entries")
            let query = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?.queryItems
            XCTAssertEqual(query?.first { $0.name == "search" }?.value, "Test server")
            return try JSONSerialization.data(withJSONObject: [
                "entries": [
                    ["id": unrelated.uuidString, "title": reference.title, "username": reference.username, "password": "unrelated-fixture"],
                    ["id": reference.id.uuidString, "title": reference.title, "username": reference.username, "password": "selected-fixture"]
                ],
                "pagination": ["page": 1, "pages": 1]
            ])
        })
        let list = try await client.entries(database: "owned", search: "Test server", page: 1)
        XCTAssertEqual(list.entries.map(\.id), [unrelated, reference.id])
        let password = try await client.password(reference)
        XCTAssertEqual(password, "selected-fixture")
    }

    func testServerDatabaseFallbackAndChangedLoginFailClosed() async throws {
        let config = try AHSPassConfiguration(address: origin, token: token, databaseID: "")
        let ref = reference()
        for activeDatabase in ["another", "owned"] {
            let client = AHSPassClient(config: config, read: { request in
                if request.url?.path == "/api/v1/databases" {
                    return try JSONSerialization.data(withJSONObject: ["activeDatabaseId": activeDatabase,
                        "databases": [["id": activeDatabase, "name": "Owned fixture"]]])
                }
                XCTAssertEqual(activeDatabase, "owned", "Never read entries after an unexpected database")
                return try JSONSerialization.data(withJSONObject: [
                    "entries": [["id": ref.id.uuidString, "username": "different", "password": "fixture"]],
                    "pagination": ["page": 1, "pages": 1]
                ])
            })
            do {
                _ = try await client.password(ref)
                XCTFail("Unexpected AHS Pass credential")
            } catch {
                XCTAssertTrue(error.localizedDescription.contains(activeDatabase == "owned" ? "Логин" : "база"))
            }
        }
    }

    func testTransferUsesSelectedDatabaseAndWritableGroupWithoutExtraSecrets() async throws {
        let config = try AHSPassConfiguration(address: origin, token: token, databaseID: "owned")
        let id = identifier
        let transport = AHSPassClient(config: config, read: { request in
            XCTAssertEqual(request.value(forHTTPHeaderField: "Cookie"), "ahs_pass_database=owned")
            switch request.url?.path {
            case "/api/v1/databases":
                return Data(#"{"activeDatabaseId":"owned","databases":[{"id":"owned","name":"Owned fixture"}]}"#.utf8)
            case "/api/v1/groups":
                let query = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?.queryItems
                if query?.first(where: { $0.name == "page" })?.value == "2" {
                    return Data(#"{"groups":[{"id":"servers","name":"Servers","depth":1,"writable":true,"isRecycleBin":false}],"pagination":{"page":2,"pages":2}}"#.utf8)
                }
                return Data(#"{"groups":[{"id":"readonly","name":"Read only","depth":0,"writable":false,"isRecycleBin":false},{"id":"trash","name":"Trash","depth":0,"writable":true,"isRecycleBin":true}],"pagination":{"page":1,"pages":2}}"#.utf8)
            default:
                XCTAssertEqual(request.url?.path, "/api/v1/entries")
                XCTAssertEqual(request.httpMethod, "POST")
                XCTAssertEqual(request.value(forHTTPHeaderField: "Content-Type"), "application/json")
                XCTAssertEqual(request.value(forHTTPHeaderField: "Idempotency-Key"), id.uuidString)
                let body = try XCTUnwrap(request.httpBody)
                XCTAssertEqual(try JSONDecoder().decode([String: String].self, from: body), [
                    "groupId": "servers", "title": "Test server", "username": "operator",
                    "url": "ssh://example.test:22", "password": ""
                ])
                return try JSONSerialization.data(withJSONObject: [
                    "entry": ["id": id.uuidString, "title": "Test server", "username": "operator", "entryType": "login"]
                ])
            }
        })
        let groups = try await transport.writableGroups(database: "owned")
        XCTAssertEqual(groups.map(\.id), ["servers"])
        let draft = AHSPassClient.Transfer(groupId: "servers", title: "Test server", username: "operator",
                                           password: "", url: "ssh://example.test:22")
        let created = try await transport.create(draft, database: "owned", requestID: id) {}
        XCTAssertEqual(created, reference())
    }

    func testTransferStopsBeforePostingWhenDatabaseOrReviewIsStale() async throws {
        let config = try AHSPassConfiguration(address: origin, token: token, databaseID: "")
        for selected in ["other", "owned"] {
            let transport = AHSPassClient(config: config, read: { request in
                XCTAssertEqual(request.url?.path, "/api/v1/databases")
                XCTAssertEqual(request.httpMethod, "GET")
                return try JSONSerialization.data(withJSONObject: [
                    "activeDatabaseId": selected, "databases": [["id": selected, "name": selected]]
                ])
            })
            let draft = AHSPassClient.Transfer(groupId: "servers", title: "Test server", username: "operator",
                                               password: "owned-fixture", url: "ssh://example.test:22")
            do {
                _ = try await transport.create(draft, database: "owned", requestID: identifier) {
                    XCTAssertEqual(selected, "owned")
                    throw SharedCredentialError.changed
                }
                XCTFail("Posted a transfer after the target changed")
            } catch {
                XCTAssertEqual(error as? SharedCredentialError, selected == "owned" ? .changed : nil)
            }
        }
    }

    func testPasswordUpdateWritesOnlyPasswordAndIdentityToExactEntry() async throws {
        let config = try AHSPassConfiguration(address: origin, token: token, databaseID: "different-default")
        let reference = reference()
        let revision = String(repeating: "a", count: 64)
        let client = AHSPassClient(config: config, read: { request in
            XCTAssertEqual(request.url?.path, "/api/v1/entries/" + reference.id.uuidString.lowercased() + "/password")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Cookie"), "ahs_pass_database=owned")
            XCTAssertEqual(request.value(forHTTPHeaderField: "X-AHS-Database"), "owned")
            if request.httpMethod == "GET" {
                XCTAssertNil(request.httpBody)
                return try JSONEncoder().encode(["id": reference.id.uuidString, "revision": revision])
            }
            XCTAssertEqual(request.httpMethod, "PUT")
            XCTAssertNotNil(request.value(forHTTPHeaderField: "Idempotency-Key"))
            XCTAssertEqual(try JSONDecoder().decode([String: String].self, from: XCTUnwrap(request.httpBody)), [
                "databaseId": "owned", "expectedTitle": reference.title, "expectedUsername": reference.username,
                "password": "new-fixture", "revision": revision,
            ])
            return try JSONEncoder().encode(["id": reference.id])
        })
        try await client.updatePassword("new-fixture", reference: reference)

        let noRequest = AHSPassClient(config: config, read: { _ in
            XCTFail("An empty or invalid password must not be sent")
            return Data()
        })
        for password in ["", "two\nlines", String(repeating: "a", count: 16_385)] {
            do { try await noRequest.updatePassword(password, reference: reference); XCTFail("Invalid password") }
            catch { XCTAssertTrue(error.localizedDescription.contains("16 КБ")) }
        }
    }

    func testPasswordUpdateRequiresConfirmationForSelectedEntry() async throws {
        let config = try AHSPassConfiguration(address: origin, token: token, databaseID: "")
        let unrelated = anotherID
        let correct = identifier
        let client = AHSPassClient(config: config, read: { request in
            if request.httpMethod == "GET" {
                return try JSONEncoder().encode(["id": correct.uuidString, "revision": String(repeating: "a", count: 64)])
            }
            return try JSONEncoder().encode(["id": unrelated])
        })
        do {
            try await client.updatePassword("new-fixture", reference: reference())
            XCTFail("Accepted the wrong entry in the response")
        } catch { XCTAssertTrue(error.localizedDescription.contains("не подтвердил")) }
    }

    func testCredentialIsDiscardedWhenProviderLocksDuringRequest() async throws {
        let config = URL(fileURLWithPath: "/tmp/ssh-hub-ahspass-test-config")
        let repository = SharedCredentialRepository(config: config, profileID: UUID(), root: URL(fileURLWithPath: "/tmp/ssh-hub-ahspass-unused"))
        let entry = SSHAlias(name: "owned", source: config, line: 1, options: [SSHOption(key: "User", value: "operator")],
                             localID: UUID(), recordKind: .web)
        var document = SharedCredentialDocument(requiresAuthentication: true)
        document.services = .both
        try document.setChoice(.ahsPass(reference()), for: SharedCredentialRepository.recordKey(entry))
        let source = SuspendedPassSource()
        let runtime = SharedCredentialRuntime(repository: repository, document: document, secrets: SharedCredentialKeychain(), ahsPass: source)
        runtime.authorizeKeePassAfterApplicationLogin()
        let prepared = try runtime.preparedEntry(entry, config: config)
        XCTAssertTrue(prepared.usesAHSPassCredentials)
        let request = Task { try await runtime.externalPassword(prepared, config: config) }
        await source.waitUntilRequested()
        runtime.lock()
        await source.complete()
        do { _ = try await request.value; XCTFail("Password returned after lock") }
        catch { XCTAssertEqual(error as? SharedCredentialError, .changed) }
        document.services = .keePass
        runtime.update(document)
        XCTAssertThrowsError(try runtime.preparedEntry(entry, config: config))
        guard case .blocked = runtime.password(entry, config: config) else { return XCTFail("Disabled provider fell back") }
    }
}

private actor SuspendedPassSource: AHSPassCredentialSource {
    private var response: CheckedContinuation<String, Never>?
    private var started: CheckedContinuation<Void, Never>?

    func password(_ reference: AHSPassReference) async throws -> String {
        await withCheckedContinuation { response in
            self.response = response
            started?.resume(); started = nil
        }
    }

    func waitUntilRequested() async {
        if response == nil {
            await withCheckedContinuation { started = $0 }
        }
    }

    func complete() {
        response?.resume(returning: "selected-fixture")
        response = nil
    }
}
