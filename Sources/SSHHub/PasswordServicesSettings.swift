import SwiftUI

struct PasswordServicesSettings: View {
    @ObservedObject var vault: SharedCredentialVault
    @ObservedObject var workspace: KDBXWorkspace
    @State private var manageKeePass = false
    @State private var manageAHSPass = false
    @State private var error: String?

    private var mode: RecordCredentialServices { vault.document.activeServices }

    var body: some View {
        Form {
            Section("Сервисы для текущего профиля") {
                serviceRow("KeePass", enabled: Binding(get: { mode.usesKeePass }, set: { change(keePass: $0, ahsPass: mode.usesAHSPass) })) { manageKeePass = true }
                serviceRow("AHS Pass", enabled: Binding(get: { mode.usesAHSPass }, set: { change(keePass: mode.usesKeePass, ahsPass: $0) })) { manageAHSPass = true }
                if vault.isLocked {
                    Button("Разблокировать…") {
                        Task { do { try await vault.unlock() } catch { self.error = error.localizedDescription } }
                    }.disabled(vault.authenticating)
                }
                if let error { Text(error).font(.caption).foregroundStyle(.red) }
            }
        }.formStyle(.grouped)
            .sheet(isPresented: $manageKeePass) { KDBXVaultsView(vault: vault, workspace: workspace) }
            .sheet(isPresented: $manageAHSPass) { AHSPassSettingsSheet(vault: vault) }
    }

    private func serviceRow(_ title: String, enabled: Binding<Bool>, configure: @escaping () -> Void) -> some View {
        HStack(spacing: 12) {
            Text(title)
            Spacer()
            Button("Настроить…", action: configure).accessibilityLabel("Настроить " + title)
            Toggle(title, isOn: enabled).labelsHidden().toggleStyle(.switch)
        }.disabled(vault.isLocked)
    }

    private func change(keePass: Bool, ahsPass: Bool) {
        do { try vault.setServices(RecordCredentialServices(keePass: keePass, ahsPass: ahsPass)); error = nil }
        catch { self.error = error.localizedDescription }
    }
}

struct AHSPassSettingsSheet: View {
    @ObservedObject var vault: SharedCredentialVault
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("Подключение AHS Pass", systemImage: "lock.rectangle.stack").font(.title2.bold())
            Form {
                if !vault.isLocked { AHSPassConnectionFields(vault: vault) }
            }.formStyle(.grouped)
            HStack {
                Spacer()
                Button("Готово") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }.padding(22).frame(width: 740, height: 430)
    }
}

private struct AHSPassConnectionFields: View {
    @ObservedObject var vault: SharedCredentialVault
    @State private var address = ""
    @State private var token = ""
    @State private var databaseID = ""
    @State private var saved = false
    @State private var request: Task<Void, Never>?
    @State private var status: String?
    @State private var error: String?

    private var store: AHSPassCredentialStore { AHSPassCredentialStore(scope: vault.repository.scope) }

    var body: some View {
        Section {
            Group {
                LabeledContent("HTTPS-адрес сервиса") {
                    TextField("HTTPS-адрес сервиса", text: $address, prompt: Text(verbatim: "https://pass.example.com"))
                        .labelsHidden()
                }
                LabeledContent("API-токен") {
                    SecureField("API-токен", text: $token, prompt: Text(saved ? "Оставь пустым, чтобы сохранить текущий" : "Вставь токен"))
                        .labelsHidden()
                }
                LabeledContent("ID базы") {
                    TextField("ID базы", text: $databaseID, prompt: Text("Необязательно")).labelsHidden()
                }
            }.textFieldStyle(.roundedBorder).disabled(request != nil)
            Text("Для выбора записей нужно право vault:read, для передачи — ещё и vault:write. Если токен ограничен базой, укажи её ID.")
                .font(.caption).foregroundStyle(.secondary)
            Button("Проверить и сохранить", systemImage: "checkmark.circle", action: save)
                .disabled(request != nil || address.isEmpty || (!saved && token.isEmpty))
            if request != nil { ProgressView().controlSize(.small) }
            if let status { Text(status).font(.caption).foregroundStyle(.secondary) }
            if let error { Text(error).font(.caption).foregroundStyle(.red) }
        }
        .onAppear {
            do {
                if let config = try store.load() { address = config.origin; databaseID = config.initialDatabaseID ?? ""; saved = true }
            } catch { self.error = error.localizedDescription }
        }
        .onDisappear { request?.cancel(); token = "" }
    }

    private func save() {
        let address = address, databaseID = databaseID, token = token
        error = nil; status = nil
        let access = AppAccess.shared.authorizationRevision
        request = Task {
            defer { request = nil }
            do {
                let previous = try store.load()
                let config = try AHSPassConfiguration(address: address, token: token.isEmpty ? previous?.token ?? "" : token, databaseID: databaseID)
                if token.isEmpty, previous?.origin != config.origin {
                    throw ConfigError.message("Для нового адреса введи токен этого сервера.")
                }
                let result = try await AHSPassClient(config: config).databases(config.initialDatabaseID)
                try Task.checkCancellation()
                guard AppAccess.shared.authorizationRevision == access, !AppAccess.shared.locked, !vault.isLocked else { return }
                try store.save(config)
                vault.runtime.credentialSourceChanged()
                saved = true; self.address = config.origin; self.token = ""
                status = "Подключено · доступных баз: \(result.databases.count)"
            } catch is CancellationError {} catch { self.error = error.localizedDescription }
        }
    }
}

struct AHSPassEntryPicker: View {
    @Environment(\.dismiss) private var dismiss
    let store: AHSPassCredentialStore
    var recordTitle: String? = nil
    let choose: (AHSPassReference) throws -> Void
    @State private var client: AHSPassClient?
    @State private var databases: [AHSPassClient.Database] = []
    @State private var database = ""
    @State private var search = ""
    @State private var matches: [AHSPassReference] = []
    @State private var selected: AHSPassReference?
    @State private var page = 1
    @State private var more = false
    @State private var busy = true
    @State private var error: String?
    @State private var revision = UUID()
    @State private var request: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HubSheetHeader(title: recordTitle == nil ? "Выбор записи AHS Pass" : "Получить из AHS Pass", subtitle: recordTitle ?? "", icon: "key")
            if recordTitle != nil {
                Text("SSH Hub будет брать логин и пароль для этой записи из AHS Pass.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if !databases.isEmpty {
                Picker("База", selection: $database) {
                    ForEach(databases) { Text($0.name).tag($0.id) }
                }
                HStack {
                    TextField("Поиск по названию или логину", text: $search).onSubmit { load(page: 1) }
                    Button("Найти") { load(page: 1) }
                }
            }
            if let error { Text(error).font(.callout).foregroundStyle(.red) }
            List(matches, id: \.self, selection: $selected) { reference in
                VStack(alignment: .leading, spacing: 2) {
                    Text(reference.title)
                    if !reference.username.isEmpty { Text(reference.username).font(.caption).foregroundStyle(.secondary) }
                }.tag(reference)
            }.frame(minHeight: 230)
            HStack {
                if busy { ProgressView().controlSize(.small) }
                if page > 1 { Button("Назад") { load(page: page - 1) }.disabled(busy) }
                if more { Button("Дальше") { load(page: page + 1) }.disabled(busy) }
                Spacer()
                Button("Отмена") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(recordTitle == nil ? "Выбрать" : "Привязать") {
                    guard let selected else { return }
                    do { try choose(selected); dismiss() }
                    catch { self.error = error.localizedDescription }
                }
                    .buttonStyle(.borderedProminent).disabled(selected == nil || busy)
            }
        }.padding(20).frame(width: 520)
            .task {
                defer { if database.isEmpty { busy = false } }
                do {
                    guard let config = try store.load() else { throw ConfigError.message("Подключи AHS Pass в настройках хранилищ паролей.") }
                    let lookup = AHSPassClient(config: config)
                    let catalog = try await lookup.databases(config.initialDatabaseID)
                    try Task.checkCancellation()
                    client = lookup; databases = catalog.databases; database = catalog.activeDatabaseId
                } catch is CancellationError {} catch { self.error = error.localizedDescription }
            }
            .onChange(of: database) { _, _ in load(page: 1) }
            .onDisappear { request?.cancel() }
    }

    private func load(page: Int) {
        guard let client, !database.isEmpty else { return }
        request?.cancel()
        let id = UUID(), database = database, query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        revision = id; selected = nil; matches = []; busy = true; error = nil
        request = Task {
            defer { if revision == id { busy = false; request = nil } }
            do {
                let result = try await client.entries(database: database, search: query, page: page)
                guard !Task.isCancelled, revision == id else { return }
                matches = Array(Set(result.entries)).sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
                self.page = page; more = result.hasNext
            } catch is CancellationError {} catch { if revision == id { self.error = error.localizedDescription } }
        }
    }
}
