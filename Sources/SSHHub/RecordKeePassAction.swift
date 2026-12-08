import SwiftUI

struct RecordKeePassAction: View {
    let entry: SSHAlias
    let copy: KDBXRecordCopy?
    let style: RecordActionStyle
    let density: InterfaceDensity
    var header = false
    @ObservedObject var vault: SharedCredentialVault
    @ObservedObject var workspace: KDBXWorkspace
    let onTap: () -> Void
    private var reference: KDBXReference? { vault.document.preset(for: entry.favoriteID)?.kdbx ?? copy?.reference }
    private var state: KDBXRecordState {
        KDBXRecordState.resolve(reference: reference, databases: vault.document.kdbxDatabases ?? [], catalog: reference.flatMap { workspace.runtime.catalog($0.databaseID) }, changed: vault.document.preset(for: entry.favoriteID)?.kdbx == nil && copy.map { $0.fingerprint != KDBXRecordCopy.fingerprint(entry) } == true)
    }
    private var statusColor: Color { switch state { case .available: return .green; case .unlinked: return .secondary; case .locked, .expired, .changed: return .orange; case .databaseMissing, .missing: return .red } }
    var body: some View {
        if vault.document.activeServices.usesKeePass {
            Group {
                if header {
                    Button(action: onTap) {
                        Label("KeePass", systemImage: "key").font(.caption.weight(.medium)).lineLimit(1).padding(.horizontal, 8).padding(.vertical, 4)
                    }.buttonStyle(.plain).foregroundStyle(statusColor).background(.quaternary, in: Capsule()).fixedSize()
                } else {
                    RecordActionTile(title: "KeePass", detail: state.title, icon: "key", color: style.tint, density: density, action: onTap)
                        .overlay(alignment: .topTrailing) { Circle().fill(statusColor).frame(width: 7, height: 7).padding(10).allowsHitTesting(false) }
                }
            }.help("KeePass: " + state.title + "\n" + state.detail).accessibilityLabel("KeePass: " + state.title + ". " + state.detail)
        }
    }
}


struct AHSPassCredentialMenu: View {
    let entry: SSHAlias
    @ObservedObject var vault: SharedCredentialVault
    let transferred: Bool
    let run: (AHSPassRecordTarget.Action) -> Void
    let edit: () -> Void

    var body: some View {
        let bound = vault.document.recordAHSPass?[entry.favoriteID] != nil
        let enabled = vault.document.activeServices.usesAHSPass
        if (enabled && RecordCredentialChoice.supports(entry)) || bound || transferred {
            Menu {
                if enabled && RecordCredentialChoice.supports(entry) {
                    Button("Получить из AHS Pass…", systemImage: "square.and.arrow.down") { run(.receive) }
                    Button("Передать в AHS Pass…", systemImage: "square.and.arrow.up") { run(.send) }
                }
                if bound { Button("Изменить источник входа…", systemImage: "key", action: edit) }
            } label: {
                Label("AHS Pass", systemImage: bound || transferred ? "key.fill" : "key")
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 8).padding(.vertical, 4)
            }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                .disabled(!enabled && !bound)
                .foregroundStyle(!enabled ? Color.orange : (bound || transferred ? Color.green : Color.secondary))
                .background(.quaternary, in: Capsule())
                .help(enabled ? (bound ? "Вход через AHS Pass" : (transferred ? "Передано в AHS Pass" : "Действия AHS Pass")) : "AHS Pass отключён в настройках")
        }
    }
}
