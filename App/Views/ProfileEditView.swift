import SwiftUI
import NetworkExtension

struct ProfileEditView: View {
    @EnvironmentObject private var store: VPNStore
    @Environment(\.dismiss) private var dismiss

    let manager: NETunnelProviderManager?

    @State private var profile = VPNProfile()
    @State private var password = ""
    @State private var portText = "443"
    @State private var mtuText = "1400"
    @State private var saving = false
    @State private var errorMessage: String?
    @State private var loaded = false

    private var isNew: Bool { manager == nil }

    private var canSave: Bool {
        !profile.server.trimmingCharacters(in: .whitespaces).isEmpty
            && !profile.username.isEmpty
            && (!isNew || !password.isEmpty)
            && !saving
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("Protocol") { Text("SSTP").foregroundStyle(.secondary) }
                }

                Section {
                    row("Description") { TextField("Optional", text: $profile.name) }
                    row("Server") {
                        TextField("vpn.example.com", text: $profile.server)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    row("Hostname") {
                        TextField("Optional (TLS SNI)", text: $profile.serverName)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    row("Port") {
                        TextField("443", text: $portText).keyboardType(.numberPad)
                    }
                    Toggle("Verify Server Certificate", isOn: $profile.verifyCertificate)
                } footer: {
                    if !profile.verifyCertificate {
                        Text("Without verification, anyone between you and the server could intercept the connection. Use only for self-signed certificates you trust.")
                    }
                }

                Section("Authentication") {
                    row("Username") {
                        TextField("Required", text: $profile.username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .textContentType(.username)
                    }
                    row("Password") {
                        SecureField(isNew ? "Required" : "Unchanged", text: $password)
                            .textContentType(.password)
                    }
                    Toggle("Allow PAP (Insecure)", isOn: $profile.allowPAP)
                }

                Section {
                    row("MTU") { TextField("1400", text: $mtuText).keyboardType(.numberPad) }
                } header: {
                    Text("Tunnel")
                } footer: {
                    Text("Authentication uses MS-CHAPv2. All traffic is routed through the VPN (IPv4).")
                }

                if let errorMessage {
                    Section { Text(errorMessage).foregroundStyle(.red) }
                }
            }
            .navigationTitle(isNew ? "Add Profile" : "Edit Profile")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { Task { await save() } }
                        .disabled(!canSave)
                }
            }
            .onAppear(perform: load)
        }
    }

    private func row<Content: View>(_ title: LocalizedStringKey, @ViewBuilder content: () -> Content) -> some View {
        HStack {
            Text(title)
            Spacer(minLength: 16)
            content().multilineTextAlignment(.trailing)
        }
    }

    private func load() {
        guard !loaded else { return }
        loaded = true
        if let manager {
            profile = store.profile(for: manager)
            portText = String(profile.port)
            mtuText = String(profile.mtu)
        }
    }

    private func save() async {
        guard let port = Int(portText), (1...65535).contains(port) else {
            errorMessage = String(localized: "Invalid port.")
            return
        }
        guard let mtu = Int(mtuText), (576...1500).contains(mtu) else {
            errorMessage = String(localized: "MTU must be between 576 and 1500.")
            return
        }
        profile.server = profile.server.trimmingCharacters(in: .whitespacesAndNewlines)
        profile.port = port
        profile.mtu = mtu
        saving = true
        defer { saving = false }
        do {
            try await store.save(profile, password: password.isEmpty ? nil : password, manager: manager)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
