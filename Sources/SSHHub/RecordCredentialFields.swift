import SwiftUI

struct RecordCredentialFields: View {
    @ObservedObject var vault: SharedCredentialVault
    @ObservedObject var workspace: KDBXWorkspace
    @Binding var choice: RecordCredentialChoice
    @Binding var username: String
    var replacementPassword: Binding<String>? = nil
    @State private var picking = false
    @State private var managing = false
    @State private var pickingAHSPass = false
    @State private var error: String?
    private var source: Binding<String> {
        Binding(get: {
            switch choice { case .record: return "record"; case .preset(let id): return "preset:" + id.uuidString; case .keePass: return "keepass"; case .ahsPass: return "ahspass" }
        }, set: { value in
            if value == "record" { choice = .record }
            else if value == "keepass" { choice = .keePass(nil) }
            else if value == "ahspass" { choice = .ahsPass(nil) }
            else if let id = UUID(uuidString: String(value.dropFirst(7))) { choice = .preset(id) }
        })
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if vault.isLocked {
                HStack { Text("Учётные данные"); Spacer(); Button("Разблокировать…") { Task { do { try await vault.unlock() } catch { self.error = error.localizedDescription } } }.disabled(vault.authenticating) }
            } else {
                Picker("Учётные данные", selection: source) {
                    Text("Из этой записи").tag("record")
                    if vault.document.activeServices.usesKeePass || choice.isKeePass { Text("Запись KeePass").tag("keepass") }
                    if vault.document.activeServices.usesAHSPass || choice.isAHSPass { Text("Запись AHS Pass").tag("ahspass") }
                    ForEach(vault.document.presets.filter { $0.kdbx == nil || vault.document.activeServices.usesKeePass || choice == .preset($0.id) }) { preset in
                        Text(preset.title).tag("preset:" + preset.id.uuidString)
                    }
                    if case .preset(let id) = choice, !vault.document.presets.contains(where: { $0.id == id }) {
                        Text("Удалённый общий набор").tag("preset:" + id.uuidString)
                    }
                }.accessibilityIdentifier("recordCredentialSource")
                if case .keePass(let reference) = choice, vault.document.activeServices.usesKeePass {
                    if let reference {
                        let link = vault.document.kdbxDatabases?.first { $0.id == reference.databaseID }
                        let entry = workspace.runtime.catalog(reference.databaseID)?.first { $0.id == reference.entryID }
                        Text((link?.title ?? "База недоступна") + " · " + (entry?.title ?? "Назначенная запись")).font(.callout)
                        if let user = entry?.username, !user.isEmpty { Text("Пользователь KeePass: " + user).font(.caption).foregroundStyle(.secondary) }
                        if entry == nil { Text("База закрыта. Открой её здесь перед подключением.").font(.caption).foregroundStyle(.secondary) }
                    } else { Text("Выбери запись базы KeePass.").font(.caption).foregroundStyle(.secondary) }
                    HStack {
                        Button("Выбрать / разблокировать…", systemImage: "key") { picking = true }.disabled(workspace.busy != nil)
                        Button("Базы KeePass…", systemImage: "lock.rectangle.stack") { managing = true }
                    }
                }
                if case .ahsPass(let reference) = choice, vault.document.activeServices.usesAHSPass {
                    if let reference {
                        Text(reference.title + (reference.username.isEmpty ? "" : " · " + reference.username)).font(.callout)
                    }
                    Button("Выбрать запись AHS Pass…", systemImage: "key") { pickingAHSPass = true }
                    if reference != nil, let replacementPassword {
                        RecordFieldRow("Новый пароль") {
                            LeadingSecureField(prompt: "Оставь пустым, чтобы не менять", text: replacementPassword)
                                .textFieldStyle(.roundedBorder)
                                .accessibilityIdentifier("recordAHSPassNewPassword")
                        }
                        Text("«Сохранить» обновит пароль выбранной записи в AHS Pass.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                if choice.isKeePass || choice.isAHSPass {
                    let enabled = choice.isKeePass ? vault.document.activeServices.usesKeePass : vault.document.activeServices.usesAHSPass
                    let service = choice.isKeePass ? "KeePass" : "AHS Pass"
                    Text(enabled ? "Логин и пароль берутся из " + service + "." : service + " выключен в настройках хранилищ паролей.")
                        .font(.caption).foregroundStyle(.secondary)
                } else if choice.isExternal {
                    Text("Пользователь, способ входа, пароль и ключ берутся из общего набора.").font(.caption).foregroundStyle(.secondary)
                }
            }
            if let error { Text(error).font(.caption).foregroundStyle(.red) }
        }.padding(12).background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 9))
            .sheet(isPresented: $pickingAHSPass) {
                AHSPassEntryPicker(store: AHSPassCredentialStore(scope: vault.repository.scope)) { reference in
                    choice = .ahsPass(reference)
                    if username.trimmingCharacters(in: .whitespaces).isEmpty { username = reference.username }
                }
            }
            .sheet(isPresented: $managing) { KDBXVaultsView(vault: vault, workspace: workspace) }
            .sheet(isPresented: $picking) {
                KDBXEntryPicker(links: vault.document.kdbxDatabases ?? [], workspace: workspace) { reference, entry in
                    choice = .keePass(reference)
                    if username.trimmingCharacters(in: .whitespaces).isEmpty { username = entry.username }
                }
            }
    }
}
extension RecordCredentialEdit {
    @MainActor func validation(vault: SharedCredentialVault) -> String? {
        guard scope == vault.repository.scope else { return "Профиль изменился. Открой редактор заново." }
        if choice != original && vault.isLocked { return "Разблокируй учётные данные перед изменением привязки." }
        if case .keePass(let reference) = choice {
            guard let reference else { return "Выбери запись KeePass." }
            if choice != original, vault.document.kdbxDatabases?.contains(where: { $0.id == reference.databaseID }) != true { return "База KeePass больше не подключена." }
        }
        if choice != original, case .ahsPass(let reference) = choice {
            guard vault.document.activeServices.usesAHSPass, let reference, reference.valid else { return "Выбери запись подключённого AHS Pass." }
        }
        if case .preset(let id) = choice, choice != original, !vault.document.presets.contains(where: { $0.id == id }) { return "Общий набор больше не существует." }
        return vault.loadError
    }

    @MainActor func passwordUpdateValidation(_ password: String, vault: SharedCredentialVault) -> String? {
        guard !password.isEmpty else { return nil }
        guard !vault.isLocked else { return "Разблокируй учётные данные, чтобы обновить пароль в AHS Pass." }
        guard vault.document.activeServices.usesAHSPass, case .ahsPass(.some) = choice else {
            return "Выбери запись подключённого AHS Pass."
        }
        return AHSPassClient.validReplacementPassword(password) ? nil : "Новый пароль AHS Pass должен занимать одну строку до 16 КБ."
    }
}

@MainActor struct AHSPassPasswordSave {
    let store: AliasStore
    let edit: RecordCredentialEdit
    let target: String
    private let profile: UUID
    private let authorization: UUID
    private let vault: SharedCredentialVault

    init(store: AliasStore, edit: RecordCredentialEdit, target: String) {
        self.store = store; self.edit = edit; self.target = target
        profile = store.profiles.active
        authorization = AppAccess.shared.authorizationRevision
        vault = store.credentialVault()
    }

    func check() throws {
        try Task.checkCancellation()
        guard !store.endingWorkspace, !AppAccess.shared.locked, AppAccess.shared.authorizationRevision == authorization,
              store.profiles.active == profile, store.sharedCredentials === vault,
              vault.repository.scope == edit.scope, !vault.isLocked,
              vault.document.activeServices.usesAHSPass else { throw SharedCredentialError.inactive }
        if let source = edit.sourceKey {
            guard store.profileEntries.contains(where: { $0.favoriteID == source }),
                  vault.document.choice(for: source) == edit.original else { throw SharedCredentialError.changed }
        }
        if target != edit.sourceKey, vault.document.hasBinding(target) { throw SharedCredentialError.changed }
    }

    func update(_ password: String) async throws {
        try check()
        if let issue = edit.passwordUpdateValidation(password, vault: vault) { throw ConfigError.message(issue) }
        guard case .ahsPass(let reference?) = edit.choice,
              let config = try AHSPassCredentialStore(scope: edit.scope).load() else {
            throw ConfigError.message("Подключи AHS Pass в настройках хранилищ паролей.")
        }
        try await AHSPassClient(config: config).updatePassword(password, reference: reference) {
            try check()
            guard try AHSPassCredentialStore(scope: edit.scope).load() == config else { throw SharedCredentialError.changed }
        }
    }
}
extension AliasStore {
    func applyCredentialEdit(_ edit: RecordCredentialEdit, target: String) throws -> CredentialBindingChange? {
        try credentialVault().applyRecordChoice(edit, target: target)
    }
    func rollbackCredentialEdit(_ change: CredentialBindingChange?) throws { if let change { try credentialVault().rollbackBindings(change) } }
}
