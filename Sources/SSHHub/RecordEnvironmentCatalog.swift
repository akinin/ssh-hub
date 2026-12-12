import Foundation

// A user-created environment belongs to the open database. Keep unused choices in its
// encrypted, synchronized preferences. Individual assignments remain portable on export.
enum RecordEnvironmentCatalog {
    static let objectName = "preferences/recordEnvironments.v1"
    private static let maximumBytes = 512 * 1024

    static func decode(_ data: Data?) throws -> [RecordEnvironment] {
        guard let data else { return [] }
        guard data.count <= maximumBytes else { throw VaultError.message("Список окружений слишком велик.") }
        let labels = try PropertyListDecoder().decode([RecordEnvironment].self, from: data)
        var ids = Set(RecordEnvironment.presets.map(\.id))
        for label in labels {
            guard case .custom = label, ids.insert(label.id).inserted else {
                throw VaultError.message("Список окружений содержит повторяющийся или зарезервированный код.")
            }
        }
        return labels
    }

    static func encode(_ labels: [RecordEnvironment]) throws -> Data {
        let data = try PropertyListEncoder().encode(labels)
        guard data.count <= maximumBytes else { throw VaultError.message("Список окружений слишком велик.") }
        return data
    }
}

extension AliasStore {
    var availableRecordEnvironments: [RecordEnvironment] {
        guard !endingWorkspace, portableVault?.unlocked == true, !AppAccess.shared.locked else { return [] }
        return environmentChoices(saved: customRecordEnvironments)
    }

    private func environmentChoices(saved: [RecordEnvironment]) -> [RecordEnvironment] {
        var custom: [String: RecordEnvironment] = [:]
        func include(_ label: RecordEnvironment?) {
            if let label, case .custom = label, custom[label.id] == nil { custom[label.id] = label }
        }
        saved.forEach { include($0) }
        // A record imported on its own still makes its label available in the picker.
        // On a code collision prefer the catalog, without rewriting either assignment.
        let folders = folderAppearances
        for path in folders.keys.sorted() { include(folders[path]?.environment?.label) }
        for key in appearances.keys.sorted() where profiles.contains(key) { include(appearances[key]?.environment?.label) }
        return RecordEnvironment.presets + custom.values.sorted { $0.id < $1.id }
    }

    func createRecordEnvironment(_ label: RecordEnvironment) throws {
        guard !endingWorkspace, !AppAccess.shared.locked, let vault = portableVault,
              vault.unlocked, let database = vault.database else { throw VaultError.locked }
        guard case .custom = label else { throw VaultError.message("Это встроенное окружение уже есть в списке.") }
        let updated = try database.transaction {
            var saved = try RecordEnvironmentCatalog.decode(database.get(RecordEnvironmentCatalog.objectName))
            guard !environmentChoices(saved: saved).contains(where: { $0.id == label.id }) else {
                throw VaultError.message("Окружение с кодом «" + label.badge + "» уже есть. Его можно выбрать в списке.")
            }
            saved.append(label)
            try database.set(RecordEnvironmentCatalog.objectName, RecordEnvironmentCatalog.encode(saved))
            return saved
        }
        customRecordEnvironments = updated
    }
}
