import SwiftUI
import AppKit

enum RecordEditorSection: String, Identifiable {
    case general, connection, key, mfa, certificates, availability, commands, licenses, payments, preview
    var id: String { rawValue }
    var title: String { switch self { case .mfa: return "MFA"; case .certificates: return "Сертификаты"; case .licenses: return "Лицензии"; case .payments: return "Оплаты"; case .general: return "Общие"; case .connection: return "Подключение"; case .key: return "SSH-ключи"; case .availability: return "Доступность"; case .commands: return "Команды"; case .preview: return "SSH-конфиг" } }
    var icon: String { switch self { case .mfa: return "lock.rotation"; case .certificates: return "checkmark.shield"; case .licenses: return "key.horizontal"; case .payments: return "creditcard"; case .general: return "slider.horizontal.3"; case .connection: return "cable.connector"; case .key: return "key"; case .availability: return "waveform.path.ecg"; case .commands: return "terminal"; case .preview: return "doc.text" } }
}
struct RecordAddressFields: View {
    @Binding var address: String
    @Binding var appearance: ConnectionAppearance
    var isURL = false
    var identifier = "record"
    private var actualHost: String { isURL ? URLComponents(string: address).flatMap(\.host).map(RecordAddressPair.host) ?? "" : address }
    private var pair: RecordAddressPair { appearance.addresses ?? .inferred(actualHost) }
    private func field(_ key: WritableKeyPath<RecordAddressPair, String>) -> Binding<String> {
        Binding(get: { pair[keyPath: key] }, set: { text in var value = pair; value[keyPath: key] = text; apply(value) })
    }
    private func apply(_ value: RecordAddressPair) {
        appearance.addresses = value
        if isURL {
            if let result = RecordAddressPair.replacingURLHost(address, with: value.selected) { address = result }
        } else { address = value.selected }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            RecordFieldRow("Домен") { TextField("server.example.com", text: field(\.domain)).accessibilityIdentifier(identifier + "Domain") }
            RecordFieldRow("IP-адрес") { TextField("192.0.2.10 или 2001:db8::10", text: field(\.ip)).accessibilityIdentifier(identifier + "IP") }
            RecordFieldRow("Подключаться по") {
                Picker("Адрес подключения", selection: Binding(get: { pair.preferred }, set: { var value = pair; value.preferred = $0; apply(value) })) {
                    Text("Домену").tag(RecordAddressPair.Preference.domain)
                    Text("IP-адресу").tag(RecordAddressPair.Preference.ip)
                }.labelsHidden().pickerStyle(.segmented)
            }
            Text(isURL ? "Меняется только узел в адресе сайта. Протокол, порт и путь сохраняются. При выборе IP сертификат проверяется для IP-адреса." : "Выбранный адрес используется после сохранения записи. Порт, VPN и остальные параметры сохраняются.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }.textFieldStyle(.roundedBorder)
            .onAppear { if let value = appearance.addresses { appearance.addresses = value.reconciled(with: actualHost) } }
            .onChange(of: address) { _, _ in
                if let value = appearance.addresses, !actualHost.isEmpty, RecordAddressPair.host(actualHost) != value.selected { appearance.addresses = value.reconciled(with: actualHost) }
            }
    }
}
struct RecordNoteFields: View {
    @Binding var appearance: ConnectionAppearance
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Заметка").font(.caption).foregroundStyle(.secondary)
            TextEditor(text: Binding(get: { appearance.note ?? "" }, set: { appearance.note = $0.isEmpty ? nil : $0 }))
                .font(.body).scrollContentBackground(.hidden).frame(minHeight: 88, maxHeight: 140).padding(6)
                .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.2)))
                .accessibilityLabel("Заметка записи").accessibilityIdentifier("recordNote")
        }
    }
}
struct RecordSSHConnectionFields: View {
    @EnvironmentObject var store: AliasStore
    @Binding var host: String
    @Binding var appearance: ConnectionAppearance
    @Binding var user: String
    @Binding var port: String
    @Binding var jump: String
    @Binding var legacySSHCompatibility: Bool
    @Binding var authentication: SSHAuthentication
    @Binding var password: String
    @Binding var keepPassword: Bool
    @Binding var removePassword: Bool
    let reusePassword: Bool
    let identifier: String
    var usesExternalCredentials = false
    var changedAt: Date? = nil
    var savedPassword: (() throws -> String?)? = nil
    var passwordEntry: SSHAlias? = nil
    @State private var passwordCopied = false
    @State private var copyError: String?
    private var keyOnly: Bool { authentication == .key }
    private var canCopy: Bool { !password.isEmpty || savedPassword != nil || (usesExternalCredentials && passwordEntry != nil) }
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            RecordAddressFields(address: $host, appearance: $appearance, identifier: identifier)
            RecordFieldRow("Вход") {
                Picker("Способ входа", selection: $authentication) {
                    Text("Пароль").tag(SSHAuthentication.password)
                    Text("SSH-ключ").tag(SSHAuthentication.key)
                    if authentication == .automatic || authentication == .keyAndPassword { Text(authentication.title).tag(authentication) }
                }.pickerStyle(.segmented).accessibilityIdentifier(identifier + "Authentication")
            }
            RecordFieldRow("Пользователь") { TextField("root", text: $user).accessibilityIdentifier(identifier + "User") }
            RecordFieldRow("Пароль") {
                HStack(alignment: .top, spacing: 8) {
                    if keyOnly {
                        LeadingSecureField(prompt: reusePassword ? "Сохранён в базе" : "Пароль не сохранён", text: $password).frame(height: 26).disabled(true)
                    } else {
                        PasswordEntryView(prompt: reusePassword && !removePassword ? "Сохранён · оставь пустым" : "Запросить при подключении", text: $password, changedAt: changedAt, savedPassword: reusePassword && !removePassword ? savedPassword : nil).disabled(usesExternalCredentials)
                    }
                    Button { copyPassword() } label: { Image(systemName: passwordCopied ? "checkmark" : "doc.on.doc").frame(width: 20, height: 20) }
                        .buttonStyle(.bordered).frame(width: 36, height: 26).disabled(!canCopy)
                        .help(passwordCopied ? "Пароль скопирован" : "Копировать пароль").accessibilityLabel(passwordCopied ? "Пароль скопирован" : "Копировать пароль")
                }.accessibilityIdentifier(identifier + "Password")
            }
            if keyOnly {
                Text("Пароль сохраняется для копирования и не используется для входа по SSH-ключу.").font(.caption).foregroundStyle(.secondary)
            } else {
                Toggle("Сохранить в базе", isOn: $keepPassword).toggleStyle(.switch).disabled(usesExternalCredentials)
                if reusePassword && !removePassword && !usesExternalCredentials { Button("Удалить сохранённый пароль") { removePassword = true } }
            }
            if let copyError { Text(copyError).font(.caption).foregroundStyle(.red) }
            RecordFieldRow("Порт") { TextField("22", text: $port).accessibilityIdentifier(identifier + "Port") }
            SSHJumpPicker(jump: $jump, entries: store.jumpAliases.filter { $0.host != host || $0.user != user || $0.port != port })
            Toggle("Совместимость со старым SSH", isOn: $legacySSHCompatibility).toggleStyle(.switch)
                .help("Разрешает DH group14 с SHA‑1, подпись ключа сервера ssh-rsa и шифр aes128-cbc для этой записи.")
                .accessibilityIdentifier(identifier + "LegacySSHCompatibility")
            if legacySSHCompatibility {
                Text("Разрешены DH group14 с SHA‑1, подпись ключа сервера ssh-rsa и шифр aes128-cbc.").font(.caption).foregroundStyle(.secondary)
            }
        }.textFieldStyle(.roundedBorder)
            .onAppear { if keyOnly { keepPassword = true; removePassword = false } }
            .onChange(of: authentication) { _, mode in
                if mode == .key { keepPassword = true; removePassword = false }
                passwordCopied = false; copyError = nil
            }
            .onChange(of: user) { _, _ in passwordCopied = false; copyError = nil }
    }
    private func copyPassword() {
        guard !AppAccess.shared.locked else { return }
        let revision = AppAccess.shared.authorizationRevision, profile = store.profiles.active, config = store.config.url
        Task {
            do {
                let value: String?
                if usesExternalCredentials {
                    guard let passwordEntry else { return }
                    let prepared = try SSHPasswordStore.preparedEntry(for: passwordEntry, config: config)
                    value = try await SSHPasswordStore.resolvedPassword(for: prepared, config: prepared.credentialConfig(fallback: config))
                } else { value = password.isEmpty ? try savedPassword?() : password }
                guard !AppAccess.shared.locked, AppAccess.shared.authorizationRevision == revision, store.profiles.active == profile, store.config.url == config else { return }
                guard let value, !value.isEmpty else { copyError = "Сохранённого пароля нет"; return }
                let board = NSPasteboard.general; board.clearContents()
                guard board.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")), board.setString(value, forType: .string) else { board.clearContents(); copyError = "Не удалось скопировать пароль"; return }
                let stamp = board.changeCount
                DispatchQueue.main.asyncAfter(deadline: .now() + 30) { if board.changeCount == stamp { board.clearContents() } }
                passwordCopied = true; copyError = nil
                DispatchQueue.main.asyncAfter(deadline: .now() + 2) { passwordCopied = false }
            } catch is CancellationError {} catch { copyError = error.localizedDescription }
        }
    }
}
struct SSHJumpPicker: View {
    @Binding var jump: String
    var entries: [SSHAlias]
    private var names: [String] { Array(Set(entries.filter { $0.canSSH && SSHConfig.matches($0.name, "^[A-Za-z0-9_.-]+$") }.map(\.name))).sorted() }
    private var selection: Binding<String> { Binding(get: { jump.isEmpty ? "" : names.contains(jump) ? "alias:" + jump : "manual" }, set: { if $0.hasPrefix("alias:") { jump = String($0.dropFirst(6)) } else if $0.isEmpty { jump = "" } else if names.contains(jump) || jump.isEmpty { jump = " " } }) }
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            RecordFieldRow("SSH-шлюз") {
                Picker("SSH-шлюз", selection: selection) {
                    Text("Без SSH-шлюза").tag("")
                    ForEach(names, id: \.self) { Text($0).tag("alias:" + $0) }
                    Text("Указать вручную…").tag("manual")
                }.labelsHidden()
            }
            if selection.wrappedValue == "manual" { RecordFieldRow("ProxyJump") { TextField("user@host:port или цепочка алиасов", text: $jump).textFieldStyle(.roundedBorder) } }
            if !jump.trimmingCharacters(in: .whitespaces).isEmpty { Text("Шлюз использует параметры своего SSH-алиаса. Для выбора записи SSH Hub включи у неё «SSH-алиас».").font(.caption).foregroundStyle(.secondary) }
        }
    }
}
struct RecordSSHAliasFields: View {
    @Binding var enabled: Bool
    @Binding var name: String
    let identifier: String
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Toggle("SSH-алиас", isOn: $enabled).toggleStyle(.switch).accessibilityIdentifier(identifier + "Enabled")
            if enabled {
                TextField("Имя SSH-алиаса", text: $name, prompt: Text("my-server")).textFieldStyle(.roundedBorder).accessibilityIdentifier(identifier)
            }
        }
    }
}
struct RecordEditorShell<Content: View, Actions: View>: View {
    let title: String
    let subtitle: String
    let icon: String
    let sections: [RecordEditorSection]
    @Binding var selection: RecordEditorSection
    var back: (() -> Void)? = nil
    @ViewBuilder let content: () -> Content
    @ViewBuilder let actions: () -> Actions
    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                if let back { Button(action: back) { Image(systemName: "chevron.left") }.buttonStyle(.plain).help("Типы записей") }
                HubSheetHeader(title: title, subtitle: subtitle, icon: icon)
            }.padding(20)
            Divider()
            HStack(spacing: 0) {
                VStack(spacing: 5) {
                    ForEach(sections) { section in
                        HubSidebarItem(title: section.title, icon: section.icon, selected: selection == section) { selection = section }
                    }
                    Spacer(minLength: 0)
                }.padding(10).frame(width: 200).background(.bar)
                Divider()
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        if selection != .availability { Text(selection.title).font(.headline) }
                        content()
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(20)
                }
            }.frame(maxHeight: .infinity)
            Divider()
            actions().padding(16)
        }.frame(width: 760, height: 600)
    }
}

struct RecordEditorTarget: Identifiable {
    var id = UUID()
    var record: LocalConnectionRecord?
    var template: SSHAlias?
    var blueprint: RecordTemplate?
    var seed: LocalConnectionRecord?
}
struct LocalRecordChange {
    let before: [LocalConnectionRecord]
    let after: [LocalConnectionRecord]
    let ssh: ConfigChange?
    let appearances: [String: ConnectionAppearance]
    let groups: [String: String]
    let favorites: Set<String>
}

extension AliasStore {
    func aliasNameReservations(excluding recordID: UUID? = nil) -> [SSHAlias] {
        rawAliases + localRecords.filter { $0.id != recordID }.compactMap { record in
            if let alias = record.aliasName { return SSHAlias(name: alias, source: record.aliasSource ?? config.url, line: 0) }
            return record.originIdentity.map { SSHAlias(name: $0.name, source: $0.source, line: 0) }
        }
    }
    var jumpAliases: [SSHAlias] {
        if !PortableSecretBridge.active { return rawAliases }
        return aliases.filter(\.canSSH).compactMap { entry in
            guard let name = entry.recordAlias ?? entry.originIdentity?.name else { return nil }
            return SSHAlias(name: name, source: entry.source, line: 0, options: entry.options)
        }
    }
    var localRepository: LocalConnectionRepository { LocalConnectionRepository(config: config.url) }
    func commitRecord(_ record: LocalConnectionRecord, expected: [LocalConnectionRecord], appearance: ConnectionAppearance, group: String, ssh: ConfigChange?, template: SSHAlias?, prepare: (() throws -> Void)? = nil) throws {
        var records = expected
        if let index = records.firstIndex(where: { $0.id == record.id }) { records[index] = record } else { records.append(record) }
        let oldAppearances = appearances, oldGroups = groups
        if let prepare {
            guard PortableSecretBridge.active, portableVault?.unlocked == true else { throw VaultError.locked }
            // Credential import and record creation commit together; UI caches change only after commit.
            try PortableSecretBridge.atomic { try prepare(); try localRepository.write(records, expected: expected) }
        } else { try localRepository.write(records, expected: expected) }
        clearUndo(); localRecords = records; reload()
        guard let entry = aliases.first(where: { $0.localID == record.id }) else { return }
        setAppearance(appearance, for: entry); setGroup(group, for: entry)
        if let template, template.localID != entry.localID {
            documentation.copy(from: template.favoriteID, to: entry.favoriteID)
            savedCommands.copy(from: template.favoriteID, to: entry.favoriteID)
            copyRecordTools(from: template.favoriteID, to: entry.favoriteID)
            do { try attachmentsRepository.copy(from: template.favoriteID, to: entry.favoriteID) }
            catch { self.error = "Запись создана, но вложения не скопированы: " + error.localizedDescription }
        }
        undoRecordChange = LocalRecordChange(before: expected, after: records, ssh: ssh, appearances: oldAppearances, groups: oldGroups, favorites: favorites)
        query = ""; groupFilter = "all"; showDashboard(entry)
        notice = record.aliasName == nil ? "Запись сохранена в SSH Hub." : "Запись и SSH-алиас сохранены."
    }
    func duplicateCredentialSource(_ source: SSHAlias, target: SSHAlias, expected: RecordCredentialChoice) throws -> SSHAlias {
        guard !AppAccess.shared.locked, !endingWorkspace, portableVault?.unlocked == true else { throw VaultError.locked }
        guard source.favoriteID != target.favoriteID, RecordCredentialChoice.supports(target),
              let current = profileEntries.first(where: { $0.favoriteID == source.favoriteID }),
              SSHPasswordStore.sameEndpoint(source, current), SSHPasswordStore.sameLogin(current, target),
              credentialVault().document.choice(for: current.favoriteID) == expected else {
            throw ConfigError.message("Адрес или учётные данные исходной записи изменились. Создай копию заново или выбери её учётные данные вручную.")
        }
        return current
    }
    func copyRecordPassword(from source: SSHAlias, to target: SSHAlias) throws {
        let current = try duplicateCredentialSource(source, target: target, expected: .record)
        guard let password = try SSHPasswordStore.storedPassword(for: current, config: config.url) else {
            throw ConfigError.message("Пароль исходной записи больше не сохранён. Введи пароль для копии или отключи его сохранение.")
        }
        try SSHPasswordStore.importPassword(password, for: target, config: config.url)
    }
    func deleteRecord(_ entry: SSHAlias) {
        do {
            guard let id = entry.localID else { return }
            let before = try localRepository.load(), after = before.filter { $0.id != id }
            guard before.first(where: { $0.id == id }) == localRecords.first(where: { $0.id == id }), before.contains(where: { $0.id == id }) else { throw ConfigError.message("Запись уже удалена. Обнови список.") }
            let trashed = try captureTrash(entry)
            var ssh: ConfigChange?
            do {
            if !PortableSecretBridge.active, let name = entry.recordAlias, let alias = try config.load().aliases.first(where: { $0.name == name && $0.source == localRecords.first(where: { $0.id == id })?.aliasSource }) {
                ssh = try config.delete(config.editSnapshot(alias))
            }
            do { try localRepository.write(after, expected: before) }
            catch { if let ssh { _ = try config.undo(ssh) }; throw error }
            } catch { try? trashRepository.remove(trashed.id); throw error }
            clearUndo(); undoRecordChange = LocalRecordChange(before: before, after: after, ssh: ssh, appearances: appearances, groups: groups, favorites: favorites)
            ConsoleStore.shared.sessions.filter { $0.entry.localID == id }.forEach { ConsoleStore.shared.close($0) }
            TunnelManager.shared.stop(alias: entry); reload(); notice = "Запись перемещена в корзину. Можно отменить действие."
        } catch { self.error = error.localizedDescription }
    }
    func undoRecord(_ change: LocalRecordChange) {
        var credentialsReverted = false
        let credentialChange = undoCredentialChange
        do {
            guard try localRepository.load() == change.after else { throw ConfigError.message("Записи изменились после операции. Отмена недоступна.") }
            if let credentialChange { try credentialVault().rollbackBindings(credentialChange); credentialsReverted = true }
            if let ssh = change.ssh { _ = try config.undo(ssh) }
            do { try localRepository.write(change.before, expected: change.after) }
            catch {
                if let ssh = change.ssh { _ = try SSHConfig.replace(ssh.source, expected: ssh.before, with: ssh.after) }
                throw error
            }
            appearances = change.appearances; groups = change.groups; favorites = change.favorites
            HubPreferences.shared.set(Array(favorites).sorted(), forKey: "favoriteAliases.v1")
            HubPreferences.shared.set(try JSONEncoder().encode(appearances), forKey: "connectionAppearance.v1")
            HubPreferences.shared.set(groups, forKey: "aliasGroups.v1")
            clearUndo(); reload(); notice = "Изменение записи отменено."
        } catch {
            var detail = error.localizedDescription
            if credentialsReverted, let credentialChange { do { try credentialVault().replaceBindings(credentialChange.after, expected: credentialChange.before) } catch { detail += "\nНе удалось восстановить привязки: " + error.localizedDescription } }
            self.error = detail
        }
    }
}

struct RecordEditorView: View {
    let kind: RecordKind
    var original: LocalConnectionRecord?
    var template: SSHAlias?
    var blueprint: RecordTemplate?
    var initialGroup: String = ""
    var back: (() -> Void)?
    var seed: LocalConnectionRecord?
    var onSaved: ((SSHAlias) -> Void)?
    var beforeSave: (() throws -> Void)?
    @EnvironmentObject var store: AliasStore
    @Environment(\.dismiss) private var dismiss
    @StateObject private var licenseFiles = LicenseFileDrafts()
    @StateObject private var totp = RecordTOTPDraft()
    @State private var visualWebLogin = false
    @State private var advancedWebLogin = false
    @State private var credentialEdit = RecordCredentialEdit()
    @State private var inheritedCredential: RecordCredentialChoice?
    @State private var record = LocalConnectionRecord()
    @State private var appearance = ConnectionAppearance()
    @State private var group = ""
    @State private var expected: [LocalConnectionRecord] = []
    @State private var expectedConfig = Data()
    @State private var aliasSnapshot: AliasEditSnapshot?
    @State private var createAlias = false
    @State private var aliasName = ""
    @State private var editorSection: RecordEditorSection = .general
    @State private var advanced = false
    @State private var password = ""
    @State private var ahsPassPassword = ""
    @State private var ahsPassSave: Task<Void, Never>?
    @State private var keepPassword = true
    @State private var removePassword = false
    @State private var storedPassword = false
    @State private var ready = false
    @State private var monitorEnabled = false
    @State private var monitorInterval = 60.0
    @State private var error: String?
    private var candidate: LocalConnectionRecord {
        var value = record; value.title = appearance.trimmedName; value.aliasName = createAlias ? aliasName.trimmingCharacters(in: .whitespaces) : nil
        value.host = value.host.trimmingCharacters(in: .whitespaces); value.user = value.user.trimmingCharacters(in: .whitespaces)
        if kind.isWeb, value.user.isEmpty, let entry = savedEntry, store.sharedCredentials?.document.hasBinding(entry.favoriteID) == true, let prepared = try? SSHPasswordStore.preparedEntry(for: entry, config: store.config.url) { value.user = prepared.user }
        value.aliasSuggestion = aliasName.trimmingCharacters(in: .whitespaces)
        value.aliasSource = createAlias ? aliasSnapshot?.entry.source ?? store.config.url : nil
        return value
    }
    private var target: SSHAlias { candidate.entry(config: store.config.url, privateConfig: store.localRepository.privateConfig(candidate.id)) }
    private var savedEntry: SSHAlias? { original.flatMap { record in store.aliases.first { $0.localID == record.id } } }
    private var keyHistoryEntry: SSHAlias? {
        guard let entry = savedEntry, entry.host == candidate.host, entry.port == candidate.port, (entry.value("ProxyJump") ?? "") == candidate.jump else { return nil }
        return entry
    }
    private var installationEntry: SSHAlias? {
        guard let entry = keyHistoryEntry, entry.user == candidate.user else { return nil }
        return entry
    }
    private var duplicateLoginMatches: Bool {
        guard let template else { return false }
        let destination = candidate.entry(config: store.config.url, privateConfig: store.config.url)
        return SSHPasswordStore.sameLogin(template, destination)
    }
    private var reusePassword: Bool {
        guard storedPassword else { return false }
        if let original { return original.host.caseInsensitiveCompare(candidate.host) == .orderedSame && original.user == candidate.user && original.port == candidate.port && original.website == candidate.website && original.transport?.domain == candidate.transport?.domain }
        return duplicateLoginMatches
    }
    private var usesSharedCredential: Bool { credentialEdit.choice.isExternal }
    private var validation: String? {
        if !ready { return "Загрузка записи…" }; if let error = totp.validation { return error }
        if let inheritedCredential, credentialEdit.choice == inheritedCredential, !duplicateLoginMatches {
            return "Пользователь изменился. Выбери данные для входа в копию."
        }
        if kind == .ssh || kind.hasPassword || kind.isWeb {
            let vault = store.credentialVault()
            if let issue = credentialEdit.validation(vault: vault) ?? credentialEdit.passwordUpdateValidation(ahsPassPassword, vault: vault) { return issue }
        }
        if let error = appearance.validation ?? candidate.validation { return error }
        if !AliasTransfer.validGroup(group) { return "Путь папки — до 40 символов, без переносов строк." }
        if kind.isStream && candidate.transport?.streamAuthentication == true,
           kind.streamPlaybackURL(candidate.website, username: candidate.user, password: password) == nil {
            return "Проверь логин и пароль видеопотока. Допустимо до 127 байт после URL-кодирования."
        }
        if kind.isWeb && password.utf8.count > 16384 { return "Пароль сайта — до 16 КБ." }
        if kind.isWeb && record.transport?.webAutoLogin == true && !usesSharedCredential && (!keepPassword || removePassword || (password.isEmpty && !reusePassword)) { return "Для автоматического входа укажи и сохрани пароль сайта." }
        if password.contains(where: { $0.isNewline || $0 == "\0" }) { return "Пароль должен занимать одну строку." }
        if createAlias { return candidate.draft.validation(existing: store.aliasNameReservations(excluding: original?.id).filter { $0.id != aliasSnapshot?.entry.id }) }
        return nil
    }
    private var editorSections: [RecordEditorSection] {
        var sections: [RecordEditorSection] = [.general, .connection]
        if kind == .ssh { sections.append(.key) }
        if kind.isStream || [.ssh, .rdp, .vnc, .website, .web, .telnet, .ftp, .ftps, .webdav, .mosh, .adb].contains(kind) { sections.append(.availability) }
        if kind.isConsole { sections.append(.commands) }
        sections += [.mfa, .licenses, .payments]; if kind.isWeb { sections.append(.certificates) }
        return sections
    }
    var body: some View {
        RecordEditorShell(title: template != nil ? "Дублирование записи" : original == nil ? "Новая запись · " + kind.title : "Редактирование записи", subtitle: kind.title + " · параметры и материалы", icon: kind.icon, sections: editorSections, selection: $editorSection, back: back) {
            switch editorSection {
            case .general:
                ConnectionAppearanceFields(appearance: $appearance, fallback: "Название записи", website: record.website)
                RecordFieldRow("Папка") {
                    HStack {
                        TextField("Без папки", text: $group).textFieldStyle(.roundedBorder)
                        Menu { Button("Без папки") { group = "" }; ForEach(store.groupNames, id: \.self) { name in Button(name) { group = name } } } label: { Image(systemName: "folder") }.menuStyle(.borderlessButton).frame(width: 28)
                    }
                }
                EnvironmentPicker(setting: $appearance.environment, inherited: store.folderEnvironment(group))
                RecordNoteFields(appearance: $appearance)
            case .connection:
                if kind == .ssh || kind.hasPassword || kind.isWeb { credentialFields }
                if kind == .ssh {
                    fields
                    vpnFields
                    Divider()
                    RecordSSHAliasFields(enabled: $createAlias, name: $aliasName, identifier: "recordAlias")

                } else if kind == .serial { SerialSettingsFields(settings: Binding(get: { record.serial ?? SerialSettings() }, set: { record.serial = $0 })) }
                else if kind.isWeb { webFields }
                else if kind.isStream {
                    RecordFieldRow("Адрес потока") { TextField(kind.rawValue + "://camera.example.com/stream", text: $record.website).textFieldStyle(.roundedBorder).accessibilityIdentifier("recordStreamURL") }
                    Toggle("Вход по логину и паролю", isOn: Binding(
                        get: { settings.wrappedValue.streamAuthentication == true },
                        set: { settings.wrappedValue.streamAuthentication = $0 }
                    )).accessibilityIdentifier("recordStreamAuthentication")
                    if settings.wrappedValue.streamAuthentication == true {
                        RecordFieldRow("Логин") {
                            TextField("Имя пользователя", text: $record.user).textFieldStyle(.roundedBorder)
                                .accessibilityIdentifier("recordStreamUser")
                        }
                        RecordFieldRow("Пароль") {
                            PasswordEntryView(prompt: reusePassword && !removePassword ? "Пароль сохранён" : "Запросить при подключении",
                                              text: $password, changedAt: passwordDate, savedPassword: passwordReader)
                                .accessibilityIdentifier("recordStreamPassword")
                        }
                        Toggle("Сохранить пароль в базе", isOn: $keepPassword)
                        if reusePassword && !removePassword {
                            Button("Удалить сохранённый пароль") { removePassword = true }
                        }
                    }
                }
                else if kind.isSession { transportFields }
                else { Text("Добавь инструкции в документации и файлы во вложениях после сохранения записи.").foregroundStyle(.secondary) }
                if [.rdp, .vnc].contains(kind) || kind.isWeb { tunnelFields }
                if [.rdp, .vnc, .web, .website, .telnet, .ftp, .ftps, .webdav].contains(kind) { vpnFields }
            case .key: RecordSSHKeyFields(identity: $record.identity, user: $record.user, authentication: $record.authentication, entry: installationEntry, historyEntry: keyHistoryEntry, usesExternalCredentials: usesSharedCredential, password: usesSharedCredential ? "" : password).environmentObject(store)
            case .mfa: RecordTOTPFields(draft: totp, entry: savedEntry, config: store.config.url)
            case .certificates: RecordCertificateFields(appearance: $appearance, entry: savedEntry, monitor: store.certificates)
            case .availability: availabilityFields
            case .commands:
                if let entry = savedEntry { ConsoleCommandsSettingsLink(entry: entry) }
                else { Text("Сначала сохрани запись, затем назначь команды из общей библиотеки.").foregroundStyle(.secondary) }
            case .licenses: RecordReminderDraftFields(kind: .license, appearance: $appearance).environmentObject(licenseFiles)
            case .payments: RecordReminderDraftFields(kind: .payment, appearance: $appearance).environmentObject(licenseFiles)
            case .preview: EmptyView()
            }
        } actions: {
            HStack {
                if let message = error ?? validation { Text(message).font(.caption).foregroundStyle(error != nil ? .red : .secondary).lineLimit(2) }
                Spacer()
                if ahsPassSave != nil { ProgressView().controlSize(.small).accessibilityLabel("Сохранение пароля в AHS Pass") }
                Button("Отмена", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(original == nil ? "Создать запись" : "Сохранить") { save() }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(validation != nil)
            }
        }.disabled(ahsPassSave != nil).interactiveDismissDisabled(ahsPassSave != nil)
            .dismissOnOutsideClick(enabled: ahsPassSave == nil).onAppear { load() }
            .onDisappear { ahsPassSave?.cancel(); ahsPassPassword = ""; password = ""; totp.clear() }
            .onChange(of: credentialEdit.choice) { _, _ in ahsPassPassword = "" }
            .onChange(of: duplicateLoginMatches) { _, matches in
                guard !matches, let inheritedCredential else { return }
                if credentialEdit.choice == inheritedCredential { credentialEdit.choice = .record }
                self.inheritedCredential = nil
            }
        .sheet(isPresented: $visualWebLogin) {
            if let url = URL(string: target.website ?? ""), WebLoginOrigin(url) != nil {
                WebLoginPickerView(entry: target, config: store.config.url, gateway: store.profileEntries.first { $0.favoriteID == target.transport?.tunnel?.sshID && $0.canSSH }) { settings.wrappedValue.webLoginSelectors = $0 }
            }
        }
    }
    private var availabilityFields: some View {
        RecordAvailabilityFields(entry: savedEntry.flatMap { $0.availabilityEndpoint?.host == target.availabilityEndpoint?.host && $0.availabilityEndpoint?.port == target.availabilityEndpoint?.port ? $0 : nil }, enabled: $monitorEnabled, interval: $monitorInterval, monitor: store.availability)
    }
    private var settings: Binding<ConnectionSettings> { Binding(get: { record.transport ?? ConnectionSettings() }, set: { record.transport = $0 }) }
    private var webFields: some View {
        VStack(alignment: .leading, spacing: 14) {
            RecordFieldRow("Адрес сайта") { TextField("https://example.com", text: $record.website).textFieldStyle(.roundedBorder).accessibilityIdentifier("recordWebsite") }
            RecordAddressFields(address: $record.website, appearance: $appearance, isURL: true)
            RecordFieldRow("Логин") { TextField("Имя пользователя или email", text: $record.user).textFieldStyle(.roundedBorder).accessibilityIdentifier("recordWebUser") }
            RecordFieldRow("Пароль") { PasswordEntryView(prompt: reusePassword && !removePassword ? "Сохранён · оставь пустым" : "Пароль сайта", text: $password, changedAt: passwordDate, savedPassword: passwordReader).accessibilityIdentifier("recordWebPassword").disabled(usesSharedCredential) }
            Toggle("Сохранить пароль в базе", isOn: $keepPassword).disabled(usesSharedCredential)
            if reusePassword && !removePassword && !usesSharedCredential { Button("Удалить сохранённый пароль") { removePassword = true; settings.wrappedValue.webAutoLogin = false } }
            Divider()
            Toggle("Входить автоматически", isOn: Binding(get: { settings.wrappedValue.webAutoLogin == true }, set: { settings.wrappedValue.webAutoLogin = $0 })).accessibilityIdentifier("recordWebAutoLogin")
            Button("Выбрать поля на странице…", systemImage: "cursorarrow.click") { visualWebLogin = true }.disabled(!LocalConnectionRecord.validWebsite(record.website)).accessibilityIdentifier("visualWebLoginSetup")
            Toggle("Указать поля и кнопку входа вручную", isOn: Binding(get: { settings.wrappedValue.webLoginSelectors != nil }, set: { settings.wrappedValue.webLoginSelectors = $0 ? WebLoginSelectors() : nil; advancedWebLogin = $0 })).accessibilityIdentifier("manualWebLoginSelectors")
            if settings.wrappedValue.webLoginSelectors != nil {
                HubDisclosureGroup("CSS-селекторы", isExpanded: $advancedWebLogin) {
                    VStack(alignment: .leading, spacing: 10) {
                    Toggle("Логин и пароль на разных шагах", isOn: Binding(get: { settings.wrappedValue.webLoginSelectors?.isTwoStep == true }, set: { value in var choice = settings.wrappedValue.webLoginSelectors ?? WebLoginSelectors(); choice.next = value ? "" : nil; settings.wrappedValue.webLoginSelectors = choice }))
                    if settings.wrappedValue.webLoginSelectors?.isTwoStep == true { RecordFieldRow("Далее") { TextField("Например, #next", text: Binding(get: { settings.wrappedValue.webLoginSelectors?.next ?? "" }, set: { settings.wrappedValue.webLoginSelectors?.next = $0 })) } }
                    RecordFieldRow("Логин") { TextField("Например, #username", text: selectorBinding(\.username)).accessibilityIdentifier("webLoginUsernameSelector") }
                    RecordFieldRow("Пароль") { TextField("Например, #password", text: selectorBinding(\.password)).accessibilityIdentifier("webLoginPasswordSelector") }
                    RecordFieldRow("Кнопка") { TextField("Например, button[type='submit']", text: selectorBinding(\.submit)).accessibilityIdentifier("webLoginSubmitSelector") }
                    Text("CSS-селекторы должны указывать на одно видимое поле или кнопку: #id, input[name='login']. Поля одного шага должны принадлежать одной форме на этом сайте; кнопка JavaScript может быть вне формы. CAPTCHA и одноразовые коды вводятся вручную.").font(.caption).foregroundStyle(.secondary)
                    }.padding(.top, 8).textFieldStyle(.roundedBorder)
                }
                if settings.wrappedValue.webLoginSelectors?.validation == nil { Label("Поля входа настроены", systemImage: "checkmark.circle").font(.caption).foregroundStyle(.secondary) }
            }
            Text("Во встроенной вкладке: HTTP-авторизация и формы входа. Данные передаются только адресу этой записи; CAPTCHA, двухфакторный вход и внешние SSO подтверждаются вручную. Для автоматического входа сохрани пароль записи или выбери KeePass / общий набор.").font(.caption).foregroundStyle(.secondary)
        }
    }
    private func selectorBinding(_ path: WritableKeyPath<WebLoginSelectors, String>) -> Binding<String> {
        Binding(get: { settings.wrappedValue.webLoginSelectors?[keyPath: path] ?? "" }, set: { value in
            var selectors = settings.wrappedValue.webLoginSelectors ?? WebLoginSelectors(); selectors[keyPath: path] = value; settings.wrappedValue.webLoginSelectors = selectors
        })
    }
    @ViewBuilder private var transportFields: some View {
        if kind == .webdav {
            TextField("Адрес WebDAV", text: $record.website, prompt: Text("https://cloud.example.com/remote.php/dav/files/user/")).textFieldStyle(.roundedBorder)
            RecordAddressFields(address: $record.website, appearance: $appearance, isURL: true)
        }
        if [.rdp, .vnc, .telnet, .ftp, .ftps, .mosh, .adb].contains(kind) {
            if kind == .adb { Toggle("Подключение ADB по сети", isOn: settings.adbNetwork) }
            if kind != .adb || settings.wrappedValue.adbNetwork {
                RecordAddressFields(address: $record.host, appearance: $appearance)
                LabeledContent("Порт") { TextField(kind.defaultPort, text: $record.port).textFieldStyle(.roundedBorder) }
            }
        }
        if kind.hasPassword || kind == .mosh {
            LabeledContent("Пользователь") { TextField(kind == .ftp || kind == .ftps ? "anonymous" : "Имя пользователя", text: $record.user).textFieldStyle(.roundedBorder) }
        }
        if kind.hasPassword {
            PasswordEntryView(prompt: reusePassword && !removePassword ? "Сохранён · оставь пустым" : "Ввести при подключении", text: $password, changedAt: passwordDate, savedPassword: passwordReader).disabled(usesSharedCredential)
            Toggle("Сохранить в базе", isOn: $keepPassword).disabled(usesSharedCredential)
            if reusePassword && !removePassword && !usesSharedCredential { Button("Удалить сохранённый пароль") { removePassword = true } }
        }
        if kind == .rdp {
            TextField("Домен (необязательно)", text: settings.domain).textFieldStyle(.roundedBorder)
            HStack { Stepper("Ширина: \(settings.wrappedValue.width)", value: settings.width, in: 640...3840, step: 160); Stepper("Высота: \(settings.wrappedValue.height)", value: settings.height, in: 480...2160, step: 100) }
        }
        if kind == .rdp {
            Toggle("Общий текстовый буфер обмена", isOn: Binding(get: { settings.wrappedValue.rdpClipboard == true }, set: { settings.wrappedValue.rdpClipboard = $0 }))
            Toggle("Разрешение по размеру панели", isOn: Binding(get: { settings.wrappedValue.rdpAutoResize != false }, set: { settings.wrappedValue.rdpAutoResize = $0 }))
            Stepper("Мониторов: \(settings.wrappedValue.rdpMonitors ?? 1)", value: Binding(get: { settings.wrappedValue.rdpMonitors ?? 1 }, set: { settings.wrappedValue.rdpMonitors = $0 }), in: 1...4)
            HStack { Text(settings.wrappedValue.rdpSharedFolder ?? "Общая папка Mac не выбрана").font(.caption).lineLimit(2); Spacer(); Button("Выбрать папку…") { let panel = NSOpenPanel(); panel.canChooseDirectories = true; panel.canChooseFiles = false; panel.message = "Выбранная папка станет доступна Windows на чтение и запись как \\\\tsclient\\HubFiles. Для обмена файлами выбери отдельную папку."; if panel.runModal() == .OK { settings.wrappedValue.rdpSharedFolder = panel.url?.path } }; if settings.wrappedValue.rdpSharedFolder != nil { Button("Убрать") { settings.wrappedValue.rdpSharedFolder = nil } } }
            Text("Мониторы расположены рядом; во вкладке можно просматривать каждый экран или все вместе. Изменение разрешения требует поддержки сервером Display Control. Общая папка доступна в Windows как сетевой диск HubFiles.").font(.caption).foregroundStyle(.secondary)
        }
        if kind == .vnc {
            Toggle("Только просмотр при подключении", isOn: Binding(get: { settings.wrappedValue.vncViewOnly == true }, set: { settings.wrappedValue.vncViewOnly = $0 }))
            Toggle("Восстанавливать соединение при обрыве", isOn: Binding(get: { settings.wrappedValue.vncAutoReconnect != false }, set: { settings.wrappedValue.vncAutoReconnect = $0 }))
            Toggle("Буфер обмена в UTF-8", isOn: Binding(get: { settings.wrappedValue.vncClipboardUTF8 == true }, set: { settings.wrappedValue.vncClipboardUTF8 = $0 }))
            Text("Для кириллицы включи UTF-8, если сервер его поддерживает. По умолчанию используется Latin-1. Текст передаётся по команде в панели VNC.").font(.caption).foregroundStyle(.secondary)
            Text("Для macOS включи доступ VNC с паролем в настройках общего экрана. Поддерживается стандартная VNC-аутентификация.").font(.caption).foregroundStyle(.secondary)
        }
        if kind == .ftp || kind == .ftps { TextField("Начальная папка", text: settings.path).textFieldStyle(.roundedBorder) }
        if kind == .ftps { Toggle("Неявный TLS (обычно порт 990)", isOn: settings.ftpsImplicit).onChange(of: settings.wrappedValue.ftpsImplicit) { _, enabled in if record.port == "21" || record.port == "990" { record.port = enabled ? "990" : "21" } } }
        if kind == .ftps || kind == .webdav {
            HStack { TextField("Сертификат центра CA (PEM, необязательно)", text: settings.certificateAuthority).textFieldStyle(.roundedBorder); Button("Выбрать…") { let panel = NSOpenPanel(); panel.title = "Доверенный центр сертификации"; if panel.runModal() == .OK, let url = panel.url { do { settings.wrappedValue.certificateAuthority = PortableSecretBridge.active ? try VaultFileAssets.importFile(url) : url.path } catch { self.error = error.localizedDescription } } } }
        }
        if kind == .adb {
            TextField("ID устройства (пусто — единственное устройство)", text: settings.device).textFieldStyle(.roundedBorder)
            Text("Нужен adb из Android Platform Tools. Разреши отладку на Android; сетевое подключение запускается явно кнопкой подключения.").font(.caption).foregroundStyle(.secondary)
        }
        if kind == .docker || kind == .kubernetes {
            TextField(kind == .docker ? "Имя или ID контейнера" : "Имя pod", text: settings.container).textFieldStyle(.roundedBorder)
            if kind == .kubernetes {
                TextField("Namespace", text: settings.namespace).textFieldStyle(.roundedBorder)
                TextField("Контекст (пусто — текущий)", text: settings.context).textFieldStyle(.roundedBorder)
                TextField("Контейнер внутри pod (необязательно)", text: settings.device).textFieldStyle(.roundedBorder)
            }
            TextField("Оболочка контейнера", text: settings.containerShell).textFieldStyle(.roundedBorder)
            Text("Используется установленный на Mac CLI и его текущая авторизация. Docker — выбранный Docker context, Kubernetes — kubeconfig.").font(.caption).foregroundStyle(.secondary)
        }
        if kind == .localShell {
            Picker("Оболочка", selection: settings.shell) { Text("zsh").tag("/bin/zsh"); Text("bash").tag("/bin/bash"); Text("sh").tag("/bin/sh") }
            TextField("Рабочая папка (пусто — домашняя)", text: settings.workingDirectory).textFieldStyle(.roundedBorder)
        }
        if kind == .mosh { Text("Нужен mosh на Mac и mosh-server на сервере. Вход использует SSH с проверкой ключа; затем Mosh работает по UDP.").font(.caption).foregroundStyle(.secondary) }
        if kind == .telnet || kind == .ftp { Text("Этот протокол передаёт данные без шифрования. Используй в доверенной сети.").font(.caption).foregroundStyle(.secondary) }
    }
    private var vpnFields: some View {
        WireGuardProfilePicker(selected: Binding(get: { record.transport?.wireGuardID }, set: { value in var settings = record.transport ?? ConnectionSettings(); settings.wireGuardID = value; record.transport = settings }), workspace: store.wireGuardWorkspace())
    }
    private var tunnelFields: some View {
        VStack(alignment: .leading, spacing: 8) {
            Divider()
            RecordFieldRow("SSH-туннель") {
                Picker("SSH-туннель", selection: Binding(get: { settings.wrappedValue.tunnel?.sshID ?? "" }, set: { settings.wrappedValue.tunnel = $0.isEmpty ? nil : RecordTunnelSettings(sshID: $0) })) {
                    Text("Без SSH-туннеля").tag("")
                    ForEach(store.ordered.filter(\.canSSH)) { Text(store.title($0)).tag($0.favoriteID) }
                    if let id = settings.wrappedValue.tunnel?.sshID, !id.isEmpty, !store.ordered.contains(where: { $0.canSSH && $0.favoriteID == id }) { Text("Назначенная запись недоступна").tag(id) }
                }.labelsHidden()
            }
            if settings.wrappedValue.tunnel != nil {
                Text("Туннель запускается вместе с вкладкой и завершается при её закрытии. Сервер сервиса указывай так, как он доступен с SSH-сервера. Для веба весь трафик этой вкладки проходит через SSH; вход и cookies действуют в пределах сеанса.").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
    private var credentialFields: some View {
        RecordCredentialFields(vault: store.credentialVault(), workspace: store.kdbx!, choice: $credentialEdit.choice,
                               username: $record.user, replacementPassword: $ahsPassPassword)
    }
    private var passwordDate: Date? { savedEntry.flatMap { SSHPasswordStore.changedAt(for: $0, config: store.config.url) } }
    private var passwordReader: (() throws -> String?)? {
        guard reusePassword, !removePassword else { return nil }
        if let savedEntry { return { try SSHPasswordStore.storedPassword(for: savedEntry, config: store.config.url) } }
        guard let template else { return nil }
        return {
            let source = try store.duplicateCredentialSource(template, target: target, expected: .record)
            return try SSHPasswordStore.storedPassword(for: source, config: store.config.url)
        }
    }
    @ViewBuilder private var fields: some View {
        RecordSSHConnectionFields(host: $record.host, appearance: $appearance, user: $record.user, port: $record.port, jump: $record.jump, legacySSHCompatibility: $record.legacySSHCompatibility, authentication: $record.authentication, password: $password, keepPassword: $keepPassword, removePassword: $removePassword, reusePassword: reusePassword, identifier: "record", usesExternalCredentials: usesSharedCredential, changedAt: passwordDate, savedPassword: passwordReader, passwordEntry: credentialEdit.choice == credentialEdit.original ? installationEntry : nil)
    }
    private func load() {
        do {
            record = original ?? seed ?? LocalConnectionRecord(); record.kind = kind; group = initialGroup
            if original == nil && kind == .ssh { createAlias = true; if seed == nil && template == nil && blueprint == nil { record.authentication = .key } }
            monitorInterval = store.availability.interval
            if kind.hasPassword || kind.isWeb { record.authentication = .password }
            if original == nil { record.port = kind.defaultPort; if kind.hasPassword { record.authentication = .password; record.user = kind == .ftp || kind == .ftps ? "anonymous" : "" } }
            if original == nil && seed == nil && template == nil && blueprint == nil && kind.isWeb { record.user = "" }
            if kind.isSession && kind != .ssh && kind != .serial && record.transport == nil { record.transport = ConnectionSettings() }
            if kind == .serial && record.serial == nil { record.serial = SerialSettings() }
            expected = try store.localRepository.load(); expectedConfig = store.data
            if let original {
                if !PortableSecretBridge.active, let name = original.aliasName, let alias = try store.config.load().aliases.first(where: { $0.name == name && $0.source == original.aliasSource }) {
                    aliasSnapshot = try store.config.editSnapshot(alias)
                    if let aliasSnapshot { try record.preserveOptions(from: aliasSnapshot, draft: AliasDraft(entry: alias)) }
                    record.host = alias.host; record.user = alias.user; record.port = alias.port
                    record.identity = alias.value("IdentityFile") ?? ""; record.jump = alias.value("ProxyJump") ?? ""; record.authentication = alias.authentication
                }
                createAlias = original.aliasName != nil; aliasName = original.aliasName ?? original.aliasSuggestion ?? original.originIdentity?.name ?? ""
                let entry = store.aliases.first { $0.localID == original.id }
                appearance = entry.map(store.appearance) ?? ConnectionAppearance(name: original.title)
                if appearance.name.isEmpty { appearance.name = original.title }
                group = entry.map(store.group) ?? ""
                storedPassword = SSHPasswordStore.hasStoredPassword(for: target, config: store.config.url)
                monitorEnabled = entry.map { store.availability.selected.contains($0.favoriteID) } ?? false
            } else if let blueprint {
                appearance.name = blueprint.name; record.host = blueprint.host; record.user = blueprint.user
                record.port = blueprint.port; record.identity = blueprint.identity; record.jump = blueprint.jump; group = blueprint.group
            } else if let template {
                record.serial = template.serial
                record.transport = template.transport
                record.website = template.website ?? ""
                record.host = template.host; record.user = template.user; record.port = template.port
                record.identity = template.value("IdentityFile") ?? ""; record.jump = template.value("ProxyJump") ?? ""; record.authentication = template.authentication
                let known = Set(["hostname", "user", "port", "identityfile", "identitiesonly", "proxyjump", "pubkeyauthentication", "preferredauthentications", "passwordauthentication", "kbdinteractiveauthentication"])
                record.extraOptions = template.options.filter { !known.contains($0.key.lowercased()) && !["include", "host", "match"].contains($0.key.lowercased()) }
                appearance = store.appearance(template); appearance.name = store.title(template) + " · копия"; group = store.group(template)
                if kind == .ssh {
                    let sourceAlias = template.recordAlias ?? template.originIdentity?.name ?? (template.localID == nil ? template.name : nil)
                    createAlias = sourceAlias != nil
                    if let sourceAlias {
                        aliasName = AliasDraft.duplicateName(for: sourceAlias, existing: store.aliasNameReservations())
                    }
                }
            }
            if original == nil, let seed {
                appearance.name = seed.title; record.host = seed.host; record.user = seed.user; record.port = seed.port; record.website = seed.website
            }
            if kind.isStream, record.transport?.streamAuthentication == nil { record.user = "" }
            let vault = store.credentialVault()
            credentialEdit = RecordCredentialEdit(key: savedEntry?.favoriteID, document: vault.document, scope: vault.repository.scope)
            if let template, kind.isStream {
                storedPassword = SSHPasswordStore.hasStoredPassword(for: template, config: store.config.url)
            } else if let template, RecordCredentialChoice.supports(template) {
                let choice = vault.document.choice(for: template.favoriteID)
                if choice.isExternal {
                    inheritedCredential = choice
                    credentialEdit.choice = choice
                } else {
                    storedPassword = SSHPasswordStore.hasStoredPassword(for: template, config: store.config.url)
                }
            }
            ready = true
        } catch { self.error = error.localizedDescription }
    }
    private func chooseKey() {
        let panel = NSOpenPanel(); panel.title = "Приватный SSH-ключ"; panel.showsHiddenFiles = true; panel.canChooseDirectories = false
        panel.directoryURL = store.config.sshDirectory
        if panel.runModal() == .OK, let url = panel.url { do { record.identity = PortableSecretBridge.active ? try VaultSSHKeys.importFile(url) : url.path } catch { self.error = error.localizedDescription } }
    }
    private func save() {
        guard validation == nil, ahsPassSave == nil else { return }
        guard !ahsPassPassword.isEmpty else { saveLocal(); return }
        let context = AHSPassPasswordSave(store: store, edit: credentialEdit, target: target.favoriteID)
        let replacement = ahsPassPassword
        error = nil
        ahsPassSave = Task {
            defer { ahsPassSave = nil }
            do {
                try context.check()
                guard try store.localRepository.load() == expected else {
                    throw ConfigError.message("Список записей изменился. Открой редактор заново.")
                }
                try beforeSave?()
                if let template, let inheritedCredential, credentialEdit.choice == inheritedCredential {
                    _ = try store.duplicateCredentialSource(template, target: target, expected: inheritedCredential)
                }
                try await context.update(replacement)
            } catch is CancellationError { return }
            catch { self.error = error.localizedDescription; return }
            ahsPassPassword = ""
            do { try context.check() }
            catch {
                if !Task.isCancelled { self.error = "Пароль в AHS Pass обновлён. Изменения в SSH Hub не сохранены. " + error.localizedDescription }
                return
            }
            saveLocal(ahsPassUpdated: true)
        }
    }

    private func saveLocal(ahsPassUpdated: Bool = false) {
        let keyOnly = kind == .ssh && candidate.authentication == .key
        let keepPassword = keyOnly || self.keepPassword
        let removePassword = !keyOnly && self.removePassword
        var stagedTemplateURLs: [URL] = []
        var recordCommitted = false
        var ssh: ConfigChange?, credentialChanged = false, previousPassword: String?
        var undoTOTP: (() throws -> Void)?
        var bindingChange: CredentialBindingChange?
        do {
            try licenseFiles.prepare(appearance.reminders)
            undoTOTP = try totp.prepare(target: target, original: savedEntry, config: store.config.url)
            try beforeSave?()
            if let template, let inheritedCredential, credentialEdit.choice == inheritedCredential {
                _ = try store.duplicateCredentialSource(template, target: target, expected: inheritedCredential)
            }
            if kind == .ssh || kind.hasPassword || kind.isWeb { bindingChange = try store.applyCredentialEdit(credentialEdit, target: target.favoriteID) }
            let streamAuthentication = candidate.transport?.streamAuthentication == true
            let changePassword = (!kind.isStream || streamAuthentication) && !usesSharedCredential &&
                ((original != nil && (removePassword || (!keepPassword && reusePassword))) ||
                 ((kind.isWeb || kind == .ssh || kind.hasPassword || kind.isStream) && keepPassword && !removePassword && !password.isEmpty))
            if changePassword {
                previousPassword = try SSHPasswordStore.storedPassword(for: target, config: store.config.url)
                try SSHPasswordStore.set(keepPassword && !removePassword && !password.isEmpty ? password : nil, for: target, config: store.config.url); credentialChanged = true
            }
            if createAlias && !PortableSecretBridge.active {
                if let aliasSnapshot { ssh = try store.config.update(aliasSnapshot, draft: candidate.draft) }
                else { ssh = try store.config.importAliases([candidate.draft], expectedData: expectedConfig) }
            } else if !PortableSecretBridge.active, let aliasSnapshot { ssh = try store.config.delete(aliasSnapshot) }
            if let blueprint {
                let commandFile = store.savedCommands.repository.file(target.favoriteID), documentFile = DocumentationRepository().url(for: target.favoriteID)
                guard !FileManager.default.fileExists(atPath: commandFile.path), !FileManager.default.fileExists(atPath: documentFile.path) else { throw ConfigError.message("Материалы с таким ID уже существуют. Открой создание заново.") }
                stagedTemplateURLs = [commandFile, documentFile]
                try store.savedCommands.save(blueprint.commands, key: target.favoriteID)
                var document = ConnectionDocument(); document.draft = blueprint.documentation; document.save()
                try DocumentationRepository().write(document, for: target.favoriteID)
            }
            let copyPassword: (() throws -> Void)?
            if let template, reusePassword, keepPassword, !removePassword, !usesSharedCredential, password.isEmpty {
                copyPassword = { try store.copyRecordPassword(from: template, to: target) }
            } else { copyPassword = nil }
            try store.commitRecord(candidate, expected: expected, appearance: appearance, group: group, ssh: ssh, template: template, prepare: copyPassword)
            recordCommitted = true
            store.undoCredentialChange = bindingChange
            if let saved = store.aliases.first(where: { $0.localID == candidate.id }), saved.availabilityEndpoint != nil { store.availability.apply(entry: saved, enabled: monitorEnabled, interval: monitorInterval, available: store.aliases) }
            onSaved?(target)
            licenseFiles.finish(); dismiss()
        } catch {
            var detail = error.localizedDescription
            if !recordCommitted { do { try undoTOTP?() } catch { detail += "\nНе удалось откатить MFA: " + error.localizedDescription } }
            if !recordCommitted { for url in stagedTemplateURLs { try? FileManager.default.removeItem(at: url) } }
            if let ssh { do { _ = try store.config.undo(ssh) } catch { detail += "\nНе удалось откатить SSH-конфиг: " + error.localizedDescription } }
            if credentialChanged { do { try SSHPasswordStore.set(previousPassword, for: target, config: store.config.url) } catch { detail += "\nНе удалось восстановить пароль в базе." } }
            if !recordCommitted { do { try store.rollbackCredentialEdit(bindingChange) } catch { detail += "\nНе удалось откатить привязку учётных данных: " + error.localizedDescription } }
            self.error = ahsPassUpdated ? "Пароль в AHS Pass обновлён. " + detail : detail
        }
    }
}
