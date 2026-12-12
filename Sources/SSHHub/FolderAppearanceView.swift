import SwiftUI
import AppKit
import UniformTypeIdentifiers

struct FolderStyleTarget: Identifiable { let path: String; var id: String { path } }
struct FolderIcon: View {
    let appearance: ConnectionAppearance
    var size: CGFloat = 18
    var body: some View {
        Group {
            if let data = appearance.logo, let image = NSImage(data: data) {
                Image(nsImage: image).resizable().interpolation(.high).scaledToFit()
            } else { Image(systemName: "folder.fill").resizable().scaledToFit().foregroundStyle(.yellow) }
        }.frame(width: size, height: size).clipShape(RoundedRectangle(cornerRadius: size * 0.15))
    }
}
struct FolderAppearanceView: View {
    let path: String
    @EnvironmentObject var store: AliasStore
    @Environment(\.dismiss) private var dismiss
    @State private var appearance = ConnectionAppearance()
    @State private var name = ""
    @State private var expectedProfiles: HubProfiles?
    @State private var expectedGroups: [String: String] = [:]
    @State private var error: String?
    @State private var confirmingRemoval = false
    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            Text("Редактирование папки").font(.title2).bold()
            Text(path).foregroundStyle(.secondary)
            TextField("Название папки", text: $name).textFieldStyle(.roundedBorder)
            FolderAppearanceFields(appearance: $appearance, inherited: store.folderEnvironment(ConnectionTree.components(path).dropLast().joined(separator: "/")))
            if let error { Text(error).font(.caption).foregroundStyle(.red) }
            HStack {
                Button("Удалить папку…", role: .destructive) { confirmingRemoval = true }
                Spacer(); Button("Отмена", role: .cancel) { dismiss() }; Button("Сохранить") {
                do {
                    guard !AppAccess.shared.locked, !store.endingWorkspace, expectedProfiles == store.profiles, expectedGroups == store.groups else { throw ConfigError.message("Папки изменились. Открой редактор заново.") }
                    let plan = try FolderRenamePlan(profiles: store.profiles, groups: store.groups, keys: Set(store.profileEntries.map(\.favoriteID)), old: path, name: name, appearance: appearance)
                    try store.applyFolderRename(plan); dismiss()
                } catch { self.error = error.localizedDescription }
            }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction) }
        }.padding(24).frame(width: 460).dismissOnOutsideClick().onAppear { appearance = store.folderAppearance(path); name = ConnectionTree.components(path).last ?? ""; expectedProfiles = store.profiles; expectedGroups = store.groups }
        .confirmationDialog("Удалить папку «\(path)»?", isPresented: $confirmingRemoval, titleVisibility: .visible) {
            Button("Удалить папку", role: .destructive) {
                do {
                    guard expectedProfiles == store.profiles, expectedGroups == store.groups else {
                        throw ConfigError.message("Папки изменились. Открой редактор заново.")
                    }
                    try store.removeFolder(path)
                    dismiss()
                } catch { self.error = error.localizedDescription }
            }
            Button("Отмена", role: .cancel) {}
        } message: { Text("Записи и подпапки поднимутся на уровень выше.") }
    }
}

struct EnvironmentPicker: View {
    @Binding var setting: RecordEnvironmentSetting?
    let inherited: RecordEnvironment?
    @EnvironmentObject private var store: AliasStore
    @State private var creating = false

    private var choices: [RecordEnvironment] {
        var choices = store.availableRecordEnvironments
        // An imported record can carry its own version of a label.
        if let current = setting?.label {
            if let index = choices.firstIndex(where: { $0.id == current.id }) { choices[index] = current }
            else { choices.append(current) }
        }
        return choices
    }

    private var selectionTitle: String {
        guard let setting else { return inherited.map { "Из папки · " + $0.badge } ?? "Из папки" }
        return setting.label?.menuTitle ?? "Без метки"
    }

    var body: some View {
        HStack(spacing: 8) {
            Text("Окружение")
            Menu {
                Picker("Окружение", selection: $setting) {
                    Text(inherited.map { "Из папки · " + $0.badge } ?? "Из папки").tag(nil as RecordEnvironmentSetting?)
                    Text("Без метки").tag(RecordEnvironmentSetting?.some(.init(label: nil)))
                    Divider()
                    ForEach(choices) { label in
                        Text(verbatim: label.menuTitle).tag(RecordEnvironmentSetting?.some(.init(label: label)))
                    }
                }.pickerStyle(.inline).labelsHidden()
                Divider()
                Button("Создать метку…", systemImage: "plus") { creating = true }
                    .accessibilityIdentifier("createEnvironment")
            } label: {
                Text(verbatim: selectionTitle).lineLimit(1).truncationMode(.tail)
            }
            .frame(maxWidth: 240)
            .accessibilityIdentifier("environmentPicker")
            .accessibilityLabel("Окружение")
            .accessibilityValue(selectionTitle)
            .help("Выбрать или создать метку окружения. «Из папки» наследует ближайшую метку по дереву.")
        }
        .sheet(isPresented: $creating) {
            CreateEnvironmentView { label in
                setting = .init(label: label)
            }.environmentObject(store)
        }
    }
}

private extension RecordEnvironment {
    var menuTitle: String { badge == title ? badge : badge + " · " + title }
}

struct CreateEnvironmentView: View {
    let onCreate: (RecordEnvironment) -> Void
    @EnvironmentObject private var store: AliasStore
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""
    @State private var name = ""
    @State private var color = RecordEnvironmentColor.blue
    @State private var saveError: String?
    @FocusState private var codeFocused: Bool

    private var draft: Result<RecordEnvironment, Error> {
        Result { try RecordEnvironment.makeCustom(badge: code, title: name, color: color) }
    }

    private var preview: RecordEnvironment? {
        if code.isEmpty { return try? RecordEnvironment.makeCustom(badge: "QA", title: name, color: color) }
        return try? draft.get()
    }

    private var validation: String? {
        guard !code.isEmpty else { return nil }
        switch draft {
        case .failure(let issue): return issue.localizedDescription
        case .success(let label):
            return store.availableRecordEnvironments.contains { $0.id == label.id }
                ? "Метка «" + label.badge + "» уже есть. Выбери её в списке или укажи другой код." : nil
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("Новая метка окружения", systemImage: "flag").font(.title2.bold())
            VStack(alignment: .leading, spacing: 5) {
                Text("Код метки").font(.headline)
                TextField("Например, QA", text: $code)
                    .textFieldStyle(.roundedBorder).focused($codeFocused)
                    .accessibilityLabel("Код метки").accessibilityIdentifier("environmentCode")
                Text("До 12 символов. Код будет виден в дереве и на вкладках.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            VStack(alignment: .leading, spacing: 5) {
                Text("Название (необязательно)").font(.headline)
                TextField("Например, Тестирование", text: $name)
                    .textFieldStyle(.roundedBorder).accessibilityLabel("Название метки")
                    .accessibilityIdentifier("environmentName")
            }
            HStack(spacing: 12) {
                Picker("Цвет", selection: $color) {
                    ForEach(RecordEnvironmentColor.allCases, id: \.self) { value in
                        Text(verbatim: value.title).tag(value)
                    }
                }.fixedSize().accessibilityIdentifier("environmentColor")
                Spacer()
                if let preview {
                    Text("Пример").font(.caption).foregroundStyle(.secondary)
                    RecordEnvironmentBadge(environment: preview)
                }
            }
            Text("Созданная метка будет доступна в этой базе. Чтобы назначить её, сохрани запись или папку.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let message = saveError ?? validation {
                Label(message, systemImage: "exclamationmark.circle").font(.callout)
                    .foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Отмена", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Создать и выбрать") {
                    do {
                        let label = try draft.get()
                        try store.createRecordEnvironment(label)
                        onCreate(label)
                        dismiss()
                    } catch { saveError = error.localizedDescription }
                }
                .disabled(code.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || validation != nil)
                .keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
                .accessibilityIdentifier("saveEnvironment")
            }
        }
        .padding(22).frame(width: 402)
        .onAppear { codeFocused = true }
        .onChange(of: code) { _, _ in saveError = nil }
        .onChange(of: name) { _, _ in saveError = nil }
        .onChange(of: color) { _, _ in saveError = nil }
    }
}

struct FolderAppearanceFields: View {
    @Binding var appearance: ConnectionAppearance
    let inherited: RecordEnvironment?
    @State private var error: String?
    @State private var choosingWebsite = false
    var body: some View {
        EnvironmentPicker(setting: $appearance.environment, inherited: inherited)
        HStack(spacing: 18) {
            Button(action: chooseLogo) {
                FolderIcon(appearance: appearance, size: 64).padding(12)
                    .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 14))
                    .overlay(alignment: .bottomTrailing) { Image(systemName: "pencil.circle.fill").symbolRenderingMode(.palette).foregroundStyle(.white, .blue) }
            }.buttonStyle(.plain).help("Выбрать логотип папки").accessibilityLabel("Выбрать логотип папки")
            VStack(alignment: .leading, spacing: 10) {
                Text("PNG, JPEG или WebP").font(.caption).foregroundStyle(.secondary)
                Button("Иконка с сайта…", systemImage: "globe") { choosingWebsite = true }.controlSize(.small)
                if appearance.logo != nil { Button("Убрать логотип") { appearance.logo = nil }.buttonStyle(.link) }
                if let error { Text(error).font(.caption).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            }
        }.sheet(isPresented: $choosingWebsite) {
            WebsiteIconView(address: "") { data in appearance.logo = data; error = nil }
        }
    }
    private func chooseLogo() {
        let panel = NSOpenPanel(); panel.title = "Логотип папки"; panel.allowedContentTypes = [.png, .jpeg, .webP]
        panel.canChooseDirectories = false; panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { appearance.logo = try ConnectionLogo.load(url); error = nil } catch { self.error = error.localizedDescription }
    }
}
