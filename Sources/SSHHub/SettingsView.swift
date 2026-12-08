import SwiftUI
import AppKit
import ServiceManagement

private enum AppSettingsSection: String, CaseIterable, Identifiable {
    case connections, appearance, wireGuard, keePass, workspace, mcp, startup, updates, transfer, security
    var id: String { rawValue }
    var title: String { switch self { case .mcp: return "MCP"; case .appearance: return "Внешний вид"; case .wireGuard: return "WireGuard и AmneziaWG"; case .keePass: return "KeePass"; case .security: return "Авторизация"; case .connections: return "Подключения"; case .workspace: return "Рабочая область"; case .startup: return "Запуск"; case .updates: return "Обновления"; case .transfer: return "Перенос данных" } }
    var icon: String { switch self { case .mcp: return "puzzlepiece.extension"; case .appearance: return "paintbrush"; case .wireGuard: return "network.badge.shield.half.filled"; case .keePass: return "lock.rectangle.stack"; case .security: return "lock.shield"; case .connections: return "network"; case .workspace: return "rectangle.split.2x1"; case .startup: return "power"; case .updates: return "arrow.triangle.2.circlepath"; case .transfer: return "externaldrive" } }
}

struct AppSettingsView: View {
    @EnvironmentObject var store: AliasStore
    @Environment(\.dismiss) private var dismiss
    @AppStorage(RecordSelectionDefaults.key, store: HubPreferences.shared) private var selectionColor = "gray"
    @AppStorage(InterfaceDensity.key, store: HubPreferences.shared) private var density = InterfaceDensity.normal.rawValue
    @AppStorage("consoleDestination.v1", store: HubPreferences.shared) private var consoleDestination = "embedded"
    @AppStorage("restoreWorkspace.v1", store: HubPreferences.shared) private var restoreWorkspace = true
    @AppStorage("terminalID", store: HubPreferences.shared) private var terminalID = "com.apple.Terminal"
    @AppStorage("startInMenuBar", store: HubPreferences.shared) private var startInMenuBar = false
    @AppStorage("checkUpdatesOnLaunch.v1", store: HubPreferences.shared) private var checkUpdates = true
    @ObservedObject private var updater = AppUpdater.shared
    @State private var loginEnabled = false
    @State private var requiresApproval = false
    @State private var error: String?
    @State private var showingActionTiles = false
    @State private var showingRowBadges = false
    @State private var customizingMenu: CustomMenuSurface?
    @State private var selectedSection: AppSettingsSection
    init(openAuthorization: Bool = false) {
        _selectedSection = State(initialValue: openAuthorization ? .security : .connections)
    }
    var body: some View {
        VStack(spacing: 0) {
            HubSheetHeader(title: "Настройки", subtitle: "Подключения, рабочая область и авторизация", icon: "gearshape").padding(20)
            Divider()
            HStack(spacing: 0) {
                ScrollView { VStack(spacing: 5) {
                    ForEach(AppSettingsSection.allCases) { section in
                        HubSidebarItem(title: section.title, icon: section.icon, selected: selectedSection == section) { selectedSection = section; error = nil }
                    }
                    Spacer(minLength: 0)
                }.padding(10) }.frame(width: 200).background(.bar)
                Divider()
                VStack(alignment: .leading, spacing: 0) {
                    Text(selectedSection.title).font(.headline).padding(.horizontal, 22).padding(.top, 20)
                    if selectedSection == .keePass {
                        keePassSettings
                    } else if selectedSection == .wireGuard {
                        WireGuardProfilesView(workspace: store.wireGuardWorkspace())
                    } else {
                    Form {
                        switch selectedSection {
                        case .keePass, .wireGuard: EmptyView()
                        case .mcp: MCPSettingsView(controller: store.mcpController())
                        case .security:
                            VaultAccessSettingsView(model: store.portableVault)
                            VaultSettingsView(model: store.portableVault)
                        case .connections:
                            Section {
                                Picker("Открывать SSH", selection: $consoleDestination) {
                                    Text("Внутри SSH Hub").tag("embedded")
                                    Text("Во внешнем терминале").tag("external")
                                }
                                Picker("Внешний терминал", selection: $terminalID) {
                                    ForEach(TerminalChoice.installed) { Text($0.name).tag($0.id) }
                                }
                                Text("iTerm2 появится в списке, если он установлен.").font(.caption).foregroundStyle(.secondary)
                            }
                            Section("Учётные данные и проверка") {
                                Button("Общие учётные данные…", systemImage: "person.badge.key.fill") { open { store.operationsPanel = .credentials } }
                                Button("Статус доступности…", systemImage: "waveform.path.ecg") { open { store.showingAvailability = true } }
                                Text("Общие логины и способы авторизации относятся к текущему профилю. Доступность настраивается отдельно для выбранных записей.").font(.caption).foregroundStyle(.secondary)
                            }
                        case .appearance:
                            Section {
                                Picker("Цвет выделения записей", selection: $selectionColor) { ForEach(RecordSelectionDefaults.colors, id: \.self) { Text($0 == "system" ? "Системный" : RecordActionStyle.colorTitle($0)).tag($0) } }
                                Picker("Плотность интерфейса", selection: $density) {
                                    ForEach(InterfaceDensity.allCases) { Text($0.title).tag($0.rawValue) }
                                }.pickerStyle(.segmented)
                                Text("Высота строк списка и размер плиток. Применяется сразу во всех профилях.").font(.caption).foregroundStyle(.secondary)
                                Button("Плитки всех записей…", systemImage: "square.grid.2x2") { showingActionTiles = true }
                                Button("Значки после названия записи…", systemImage: "tag") { showingRowBadges = true }
                                Text("Общий порядок, цвета и набор плиток. Индивидуальные настройки записей имеют приоритет.").font(.caption).foregroundStyle(.secondary)
                            }
                            Section("Панель и меню") {
                                ForEach(CustomMenuSurface.allCases) { surface in
                                    Button(surface.title + "…", systemImage: surface.icon) { customizingMenu = surface }
                                }
                                Text("Кнопки, пункты, порядок и разделители. Общие настройки для всех профилей.").font(.caption).foregroundStyle(.secondary)
                            }
                            Section("Консоль") {
                                ConsolePreferencesView()
                                Text("Шрифт, размер, цвета и цветовые схемы применяются ко всем встроенным консолям. Быстрый доступ из сеанса использует те же настройки.").font(.caption).foregroundStyle(.secondary)
                            }
                            GlobalReminderAppearanceSettings()
                        case .workspace:
                            Section {
                                Button("Профили…", systemImage: "person.crop.rectangle.stack") { open { store.showingProfiles = true } }
                                Button("Шаблоны записей…", systemImage: "square.stack") { open { store.showingTemplates = true } }
                                Toggle("Восстанавливать вкладки, панели и окна", isOn: $restoreWorkspace)
                                Text("Сохранённые SSH, Serial и SFTP-вкладки подключаются по кнопке.").font(.caption).foregroundStyle(.secondary)
                            }
                        case .startup:
                            Section {
                                Toggle("Запускать при входе в macOS", isOn: Binding(get: { loginEnabled }, set: setLoginEnabled))
                                Toggle("При запуске оставлять только иконку в строке меню", isOn: $startInMenuBar)
                                if requiresApproval {
                                    Button("Разрешить автозапуск в настройках macOS") { SMAppService.openSystemSettingsLoginItems() }
                                }
                                Text("Для автозапуска сначала перенеси приложение в «Программы».").font(.caption).foregroundStyle(.secondary)
                            }
                        case .updates:
                            Section {
                                Toggle("Проверять при запуске", isOn: $checkUpdates)
                                HStack {
                                    Text("Версия " + updater.installed).foregroundStyle(.secondary)
                                    Spacer()
                                    Button(updater.available == nil ? "Проверить обновления…" : "Доступна " + updater.available!.version.string) { dismiss(); DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { updater.check() } }
                                }
                                Text("GitHub Releases · проверка не чаще раза в сутки, установка по нажатию.").font(.caption).foregroundStyle(.secondary)
                            }
                            Section { SigningCertificateSettings() }
                        case .transfer:
                            Section {
                                Button("Резервное копирование с паролем…") { dismiss(); DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { store.showingBackup = true } }
                                HStack {
                                    Button("Импорт…", systemImage: "square.and.arrow.down") { dismiss(); DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { store.chooseImport() } }
                                    Button("Экспорт всех…", systemImage: "square.and.arrow.up") { store.export(entries: store.ordered) }.disabled(store.aliases.isEmpty)
                                }
                                Text("JSON: адреса, пользователи, порты, пути к ключам, ProxyJump, группы и избранное. Нестандартные параметры SSH переносятся отдельно.")
                                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }.formStyle(.grouped)
                    }
                }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
            Divider()
            HStack {
                if let error { Text(error).font(.caption).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
                Spacer()
                Button("Готово") { dismiss() }.keyboardShortcut(.defaultAction)
            }.padding(16)
        }.frame(width: 820, height: 600).dismissOnOutsideClick()
            .sheet(isPresented: $showingActionTiles) { GlobalRecordActionsEditor() }
            .sheet(isPresented: $showingRowBadges) { RecordRowBadgesEditor() }
            .sheet(item: $customizingMenu) { MenuCustomizationView(surface: $0) }
            .onAppear { refreshLoginStatus() }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in refreshLoginStatus() }
    }
    private var keePassSettings: some View {
        let vault = store.credentialVault()
        return KDBXVaultsView(vault: vault, workspace: store.kdbx!, embedded: true, profileName: store.profileName)
            .id(vault.repository.scope)
    }
    private func open(_ action: @escaping () -> Void) {
        dismiss()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25, execute: action)
    }
    private func refreshLoginStatus() {
        let status = SMAppService.mainApp.status
        loginEnabled = status == .enabled || status == .requiresApproval
        requiresApproval = status == .requiresApproval
    }
    private func setLoginEnabled(_ enabled: Bool) {
        do {
            if enabled {
                let path = Bundle.main.bundleURL.path
                guard path.hasPrefix("/Applications/") || path.hasPrefix(NSHomeDirectory() + "/Applications/") else {
                    throw ConfigError.message("Перенеси приложение в «Программы», открой его оттуда и включи автозапуск.")
                }
                try SMAppService.mainApp.register()
            } else { try SMAppService.mainApp.unregister() }
            error = nil
        } catch { self.error = error.localizedDescription }
        refreshLoginStatus()
    }
}

struct GroupAssignmentView: View {
    let entry: SSHAlias
    @EnvironmentObject var store: AliasStore
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            Label("Папка подключения", systemImage: "folder").font(.title2).bold()
            Text(entry.name).font(.system(.body, design: .monospaced)).foregroundStyle(.secondary)
            TextField("Путь к папке", text: $name, prompt: Text("Например, Дом/Серверы")).textFieldStyle(.roundedBorder)
            if !store.groupNames.isEmpty {
                Picker("Существующая", selection: $name) {
                    Text("Выбрать…").tag("")
                    if !store.groupNames.contains(name) && !name.isEmpty { Text(name).tag(name) }
                    ForEach(store.groupNames, id: \.self) { Text($0).tag($0) }
                }
            }
            Text("Вложенные папки разделяются /. Пустой путь оставляет запись в корне.").font(.caption).foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button("Отмена", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Сохранить") { store.setGroup(name, for: entry); dismiss() }
                    .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(!AliasTransfer.validGroup(name))
            }
        }.padding(24).frame(width: 430).dismissOnOutsideClick().onAppear { name = store.group(entry) }
    }
}
