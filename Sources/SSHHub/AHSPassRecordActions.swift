import SwiftUI

struct AHSPassRecordTarget: Identifiable {
    enum Action { case receive, send }

    let id = UUID()
    let action: Action
    let entry: SSHAlias
    let profile: UUID
    let authorization: UUID
    let edit: RecordCredentialEdit

    var title: String { action == .receive ? "Получить из AHS Pass" : "Передать в AHS Pass" }

    @MainActor func current(in store: AliasStore, vault: SharedCredentialVault) throws -> SSHAlias {
        guard !store.endingWorkspace, !AppAccess.shared.locked, AppAccess.shared.authorizationRevision == authorization,
              store.profiles.active == profile, store.sharedCredentials === vault,
              vault.repository.scope == edit.scope, vault.document.activeServices.usesAHSPass,
              let current = store.profileEntries.first(where: { $0.favoriteID == entry.favoriteID }),
              RecordCredentialChoice.supports(current), SSHPasswordStore.sameEndpoint(current, entry),
              current.authentication == entry.authentication,
              vault.document.choice(for: entry.favoriteID) == edit.original else { throw SharedCredentialError.changed }
        return current
    }
}

extension AliasStore {
    func openAHSPass(_ action: AHSPassRecordTarget.Action, for entry: SSHAlias) {
        guard !endingWorkspace, !AppAccess.shared.locked, RecordCredentialChoice.supports(entry) else { return }
        let vault = credentialVault()
        guard vault.document.activeServices.usesAHSPass else { return }
        let edit = RecordCredentialEdit(key: entry.favoriteID, document: vault.document, scope: vault.repository.scope)
        ahsPassTarget = AHSPassRecordTarget(action: action, entry: entry, profile: profiles.active,
                                           authorization: AppAccess.shared.authorizationRevision, edit: edit)
    }

    func ahsPassMarksFile(profile: UUID) -> HubFeatureFile {
        HubFeatureFile(feature: "AHSPassTransfers", config: config.url, profile: profile)
    }

    func rememberAHSPassTransfer(_ reference: AHSPassReference, key: String) throws {
        let file = ahsPassMarksFile(profile: profiles.active)
        var marks = try file.load([String: UUID].self, fallback: [:])
        guard marks[key] != nil || marks.count < 5000 else {
            throw ConfigError.message("Слишком много отметок передачи в AHS Pass.")
        }
        marks[key] = reference.id
        try file.write(marks)
        ahsPassTransfers = marks
    }
}

struct AHSPassRecordActionView: View {
    let target: AHSPassRecordTarget
    @ObservedObject var vault: SharedCredentialVault
    @EnvironmentObject private var store: AliasStore
    @Environment(\.dismiss) private var dismiss
    @State private var error: String?

    var body: some View {
        if vault.isLocked {
            VStack(alignment: .leading, spacing: 16) {
                HubSheetHeader(title: target.title, subtitle: store.title(target.entry), icon: "key")
                if let error { Text(error).font(.callout).foregroundStyle(.red) }
                HStack {
                    Spacer()
                    Button("Отмена") { dismiss() }.keyboardShortcut(.cancelAction)
                    Button("Разблокировать…") {
                        Task {
                            do {
                                _ = try target.current(in: store, vault: vault)
                                try await vault.unlock()
                            } catch { self.error = error.localizedDescription }
                        }
                    }.buttonStyle(.borderedProminent).disabled(vault.authenticating)
                }
            }.padding(20).frame(width: 520)
        } else if target.action == .receive {
            AHSPassEntryPicker(store: AHSPassCredentialStore(scope: target.edit.scope), recordTitle: store.title(target.entry)) { reference in
                let current = try target.current(in: store, vault: vault)
                guard !vault.isLocked,
                      try AHSPassCredentialStore(scope: target.edit.scope).load()?.origin == reference.origin else {
                    throw SharedCredentialError.changed
                }
                guard !current.canSSH || reference.username.isEmpty || SSHConfig.matches(reference.username, "^[A-Za-z0-9_.-]+$") else {
                    throw ConfigError.message("Логин выбранной записи AHS Pass не подходит для SSH.")
                }
                var edit = target.edit
                edit.choice = .ahsPass(reference)
                if let issue = edit.validation(vault: vault) { throw ConfigError.message(issue) }
                _ = try store.applyCredentialEdit(edit, target: current.favoriteID)
            }
        } else {
            AHSPassTransferView(target: target, vault: vault)
        }
    }
}

private struct AHSPassTransferView: View {
    let target: AHSPassRecordTarget
    @ObservedObject var vault: SharedCredentialVault
    @EnvironmentObject private var store: AliasStore
    @Environment(\.dismiss) private var dismiss
    @State private var client: AHSPassClient?
    @State private var databases: [AHSPassClient.Database] = []
    @State private var groups: [AHSPassClient.Group] = []
    @State private var database = ""
    @State private var group = ""
    @State private var title = ""
    @State private var username = ""
    @State private var address = ""
    @State private var includePassword = false
    @State private var loadingGroups = false
    @State private var transfer: Task<Void, Never>?
    @State private var submitted = false
    @State private var created = false
    @State private var error: String?

    private var configuration: AHSPassCredentialStore { AHSPassCredentialStore(scope: target.edit.scope) }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HubSheetHeader(title: target.title, subtitle: store.title(target.entry), icon: "square.and.arrow.up")
            Form {
                Section("Куда передать") {
                    Picker("База", selection: $database) {
                        if databases.isEmpty { Text("Выбери базу").tag("") }
                        ForEach(databases) { Text($0.name).tag($0.id) }
                    }
                    Picker("Группа", selection: $group) {
                        Text(loadingGroups ? "Загрузка…" : "Выбери группу").tag("")
                        ForEach(groups) { Text($0.pickerTitle).tag($0.id) }
                    }.disabled(loadingGroups || groups.isEmpty)
                }
                Section("Поля новой записи") {
                    TextField("Название", text: $title)
                    TextField("Логин", text: $username)
                    TextField("Адрес", text: $address)
                    Toggle("Передать сохранённый пароль", isOn: $includePassword)
                }
            }.formStyle(.grouped).disabled(transfer != nil || submitted)
            if let error { Text(error).font(.callout).foregroundStyle(created ? Color.orange : Color.red) }
            if created { Label("Запись создана в AHS Pass", systemImage: "checkmark.circle").foregroundStyle(.green) }
            HStack {
                if transfer != nil { ProgressView().controlSize(.small) }
                Spacer()
                Button(submitted && transfer == nil ? "Готово" : "Отмена") { dismiss() }
                    .keyboardShortcut(.cancelAction).disabled(transfer != nil)
                if !submitted {
                    Button("Передать", action: send).buttonStyle(.borderedProminent)
                        .disabled(transfer != nil || database.isEmpty || group.isEmpty || title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }.padding(22).frame(width: 620, height: 490)
            .task {
                do {
                    let entry = try target.current(in: store, vault: vault)
                    title = store.title(entry)
                    let prepared = try? vault.runtime.preparedEntry(entry, config: store.config.url)
                    username = prepared?.user ?? entry.user
                    address = Self.address(for: entry)
                    guard let config = try configuration.load() else {
                        throw ConfigError.message("Подключи AHS Pass в настройках хранилищ паролей.")
                    }
                    let client = AHSPassClient(config: config)
                    let catalog = try await client.databases(config.initialDatabaseID)
                    try Task.checkCancellation()
                    _ = try target.current(in: store, vault: vault)
                    self.client = client; databases = catalog.databases; database = catalog.activeDatabaseId
                } catch is CancellationError {} catch { self.error = error.localizedDescription }
            }
            .task(id: database) { await loadGroups(database) }
            .onDisappear { transfer?.cancel() }
    }

    private func loadGroups(_ selected: String) async {
        guard let client, !selected.isEmpty, selected == database, !Task.isCancelled else { return }
        groups = []; group = ""; error = nil; loadingGroups = true
        defer { if database == selected, !Task.isCancelled { loadingGroups = false } }
        do {
            let result = try await client.writableGroups(database: selected)
            try Task.checkCancellation()
            _ = try target.current(in: store, vault: vault)
            guard database == selected else { return }
            groups = result
            if result.count == 1 { group = result[0].id }
            if result.isEmpty { error = "В выбранной базе нет групп с правом записи." }
        } catch is CancellationError {} catch { if database == selected, !Task.isCancelled { self.error = error.localizedDescription } }
    }

    private func send() {
        guard let client, transfer == nil, !submitted, groups.contains(where: { $0.id == group }) else { return }
        let database = database, group = group, title = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let username = username, address = address, includePassword = includePassword
        error = nil
        transfer = Task {
            defer { transfer = nil }
            do {
                let entry = try target.current(in: store, vault: vault)
                let password: String
                if includePassword {
                    let prepared = try vault.runtime.preparedEntry(entry, config: store.config.url)
                    guard username == prepared.user else {
                        throw ConfigError.message("Для передачи сохранённого пароля укажи логин «\(prepared.user)» или выключи передачу пароля.")
                    }
                    guard let saved = try await SSHPasswordStore.resolvedPassword(for: prepared, config: prepared.credentialConfig(fallback: store.config.url)), !saved.isEmpty else {
                        throw ConfigError.message("У записи нет сохранённого пароля. Можно передать её без пароля.")
                    }
                    password = saved
                } else { password = "" }
                let draft = AHSPassClient.Transfer(groupId: group, title: title, username: username, password: password, url: address)
                let reference = try await client.create(draft, database: database, requestID: UUID()) {
                    try Task.checkCancellation()
                    _ = try target.current(in: store, vault: vault)
                    guard !vault.isLocked, try configuration.load() == client.config else { throw SharedCredentialError.changed }
                    submitted = true
                }
                created = true
                try Task.checkCancellation()
                let current = try target.current(in: store, vault: vault)
                guard !vault.isLocked else { throw SharedCredentialError.locked }
                try store.rememberAHSPassTransfer(reference, key: current.favoriteID)
            } catch is CancellationError {} catch {
                if created {
                    self.error = "Запись создана, но бейдж в SSH Hub не сохранён. " + error.localizedDescription
                } else {
                    self.error = error.localizedDescription + (submitted ? " Перед повторной передачей проверь, появилась ли запись в AHS Pass." : "")
                }
            }
        }
    }

    private static func address(for entry: SSHAlias) -> String {
        if let address = entry.website, var parts = URLComponents(string: address) {
            parts.user = nil; parts.password = nil; parts.query = nil; parts.fragment = nil
            return parts.string ?? ""
        }
        var parts = URLComponents()
        parts.scheme = (entry.recordKind ?? .ssh).rawValue
        parts.host = entry.host
        parts.port = Int(entry.port).flatMap { (1...65535).contains($0) ? $0 : nil }
        return parts.string ?? ""
    }
}
