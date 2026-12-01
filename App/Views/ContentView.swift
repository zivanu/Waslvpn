import SwiftUI
import NetworkExtension

struct ContentView: View {
    @EnvironmentObject private var store: VPNStore
    @State private var editing: EditTarget?

    var body: some View {
        NavigationStack {
            List {
                statusSection
                profilesSection
                Section {
                    NavigationLink("Help") { HelpView() }
                    HStack {
                        Text("Version")
                        Spacer()
                        Text(appVersion).foregroundStyle(.secondary)
                    }
                }
            }
            .navigationTitle("Wasl VPN")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button { editing = EditTarget(manager: nil) } label: { Image(systemName: "plus") }
                        .accessibilityLabel("Add Profile")
                }
            }
            .sheet(item: $editing) { target in
                ProfileEditView(manager: target.manager)
                    .environmentObject(store)
            }
            .refreshable { await store.reload() }
        }
    }

    // MARK: Sections

    @ViewBuilder private var statusSection: some View {
        Section("VPN Status") {
            if let manager = store.selected {
                Toggle(isOn: connectionBinding) {
                    Text(manager.localizedDescription ?? "")
                }
                .tint(.green)
                .disabled(store.status == .disconnecting)

                HStack {
                    Text(statusTitle)
                    Spacer()
                    if store.status == .connected, let date = store.connectedDate {
                        TimelineView(.periodic(from: .now, by: 1)) { context in
                            Text(duration(from: date, to: context.date))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                        }
                    } else if store.status == .connecting || store.status == .reasserting {
                        ProgressView()
                    }
                }

                if let message = store.errorMessage {
                    Label(message, systemImage: "exclamationmark.triangle.fill")
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
            } else {
                Text("Add a profile with the + button to get started.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private var profilesSection: some View {
        if !store.managers.isEmpty {
            Section("Profiles") {
                ForEach(store.managers, id: \.self) { manager in
                    let profile = store.profile(for: manager)
                    Button {
                        Task { await store.select(manager) }
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(manager.localizedDescription ?? profile.server)
                                    .foregroundStyle(.primary)
                                Text("SSTP - \(profile.username)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if manager == store.selected {
                                Image(systemName: "checkmark").foregroundStyle(.tint)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .swipeActions(edge: .trailing) {
                        Button(role: .destructive) {
                            Task { await store.delete(manager) }
                        } label: { Label("Delete", systemImage: "trash") }
                        Button {
                            editing = EditTarget(manager: manager)
                        } label: { Label("Edit", systemImage: "pencil") }
                        .tint(.blue)
                    }
                    .contextMenu {
                        Button { editing = EditTarget(manager: manager) } label: { Label("Edit", systemImage: "pencil") }
                        Button(role: .destructive) {
                            Task { await store.delete(manager) }
                        } label: { Label("Delete", systemImage: "trash") }
                    }
                }
            }
        }
    }

    // MARK: Helpers

    private var connectionBinding: Binding<Bool> {
        Binding(
            get: { [.connected, .connecting, .reasserting].contains(store.status) },
            set: { on in Task { await store.setConnected(on) } }
        )
    }

    private var statusTitle: LocalizedStringKey {
        switch store.status {
        case .connected: return "Connected"
        case .connecting: return "Connecting…"
        case .disconnecting: return "Disconnecting…"
        case .reasserting: return "Reconnecting…"
        case .disconnected: return "Not Connected"
        default: return "Not Configured"
        }
    }

    private func duration(from start: Date, to now: Date) -> String {
        let seconds = max(0, Int(now.timeIntervalSince(start)))
        let h = seconds / 3600, m = (seconds % 3600) / 60, s = seconds % 60
        return h > 0 ? String(format: "%d:%02d:%02d", h, m, s) : String(format: "%d:%02d", m, s)
    }

    private var appVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0"
    }
}

struct EditTarget: Identifiable {
    let id = UUID()
    let manager: NETunnelProviderManager?
}
