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


struct AHSPassCredentialBadge: View {
    let entry: SSHAlias
    @ObservedObject var vault: SharedCredentialVault
    let edit: () -> Void

    var body: some View {
        if let reference = vault.document.recordAHSPass?[SharedCredentialRepository.recordKey(entry)] {
            let enabled = vault.document.activeServices.usesAHSPass
            Button(action: edit) {
                Label("AHS Pass", systemImage: "key")
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 8).padding(.vertical, 4)
            }.buttonStyle(.plain)
                .foregroundStyle(enabled ? Color.primary : Color.orange)
                .background(.quaternary, in: Capsule())
                .help(enabled ? reference.title : "AHS Pass отключён в настройках")
        }
    }
}
