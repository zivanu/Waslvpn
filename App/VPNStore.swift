import Foundation
import NetworkExtension

/// Owns the VPN configurations (one NETunnelProviderManager per profile).
@MainActor
final class VPNStore: ObservableObject {
    @Published private(set) var managers: [NETunnelProviderManager] = []
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published var errorMessage: String?

    private var observer: NSObjectProtocol?

    private var tunnelBundleID: String { (Bundle.main.bundleIdentifier ?? "") + ".tunnel" }

    init() {
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.statusChanged() }
        }
        Task { await reload() }
    }

    /// The profile that the main switch controls: the enabled one, or the first.
    var selected: NETunnelProviderManager? {
        managers.first(where: { $0.isEnabled }) ?? managers.first
    }

    var connectedDate: Date? { selected?.connection.connectedDate }

    func profile(for manager: NETunnelProviderManager) -> VPNProfile {
        let proto = manager.protocolConfiguration as? NETunnelProviderProtocol
        var profile = VPNProfile(providerConfiguration: proto?.providerConfiguration) ?? VPNProfile()
        if profile.name.isEmpty { profile.name = manager.localizedDescription ?? "" }
        return profile
    }

    func reload() async {
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            managers = all.sorted {
                ($0.localizedDescription ?? "").localizedCaseInsensitiveCompare($1.localizedDescription ?? "") == .orderedAscending
            }
            statusChanged()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func statusChanged() {
        let newStatus = selected?.connection.status ?? .invalid
        if newStatus == .disconnected, status != .disconnected, status != .invalid,
           let message = SharedState.lastError, !message.isEmpty {
            errorMessage = message
        }
        status = newStatus
        objectWillChange.send()
    }

    func save(_ profile: VPNProfile, password: String?, manager existing: NETunnelProviderManager?) async throws {
        if let password, !password.isEmpty {
            guard Keychain.setPassword(password, account: profile.id) else {
                throw SimpleError("Could not save the password to the keychain.")
            }
        }
        let manager = existing ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = tunnelBundleID
        proto.serverAddress = profile.server
        proto.username = profile.username
        proto.passwordReference = Keychain.persistentReference(account: profile.id)
        proto.providerConfiguration = profile.providerConfiguration
        proto.disconnectOnSleep = false
        manager.protocolConfiguration = proto
        manager.localizedDescription = profile.displayName
        if existing == nil, managers.isEmpty { manager.isEnabled = true }
        try await manager.saveToPreferences()
        await reload()
    }

    func select(_ manager: NETunnelProviderManager) async {
        guard !manager.isEnabled else { return }
        if let current = selected, current.connection.status != .disconnected {
            current.connection.stopVPNTunnel()
        }
        do {
            manager.isEnabled = true
            try await manager.saveToPreferences()
        } catch {
            errorMessage = error.localizedDescription
        }
        await reload()
    }

    func delete(_ manager: NETunnelProviderManager) async {
        let id = profile(for: manager).id
        manager.connection.stopVPNTunnel()
        do {
            try await manager.removeFromPreferences()
            Keychain.delete(account: id)
        } catch {
            errorMessage = error.localizedDescription
        }
        await reload()
    }

    func setConnected(_ on: Bool) async {
        guard let manager = selected else { return }
        errorMessage = nil
        if on {
            do {
                if !manager.isEnabled {
                    manager.isEnabled = true
                    try await manager.saveToPreferences()
                }
                try await manager.loadFromPreferences()
                SharedState.lastError = nil
                try manager.connection.startVPNTunnel()
            } catch {
                errorMessage = error.localizedDescription
            }
        } else {
            manager.connection.stopVPNTunnel()
        }
    }
}

struct SimpleError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}
