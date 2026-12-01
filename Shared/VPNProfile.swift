import Foundation

/// A single SSTP VPN profile. Stored inside the NETunnelProviderProtocol's
/// `providerConfiguration`; the password lives in the shared keychain.
struct VPNProfile: Equatable {
    var id = UUID().uuidString
    var name = ""
    var server = ""
    /// Optional TLS server name (SNI / certificate host). Empty = use `server`.
    var serverName = ""
    var port = 443
    var verifyCertificate = true
    var username = ""
    var allowPAP = false
    var mtu = 1400

    var effectiveServerName: String {
        let trimmed = serverName.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? server : trimmed
    }

    var displayName: String { name.isEmpty ? server : name }

    var providerConfiguration: [String: Any] {
        [
            "id": id,
            "name": name,
            "server": server,
            "serverName": serverName,
            "port": port,
            "verifyCertificate": verifyCertificate,
            "username": username,
            "allowPAP": allowPAP,
            "mtu": mtu,
        ]
    }

    init() {}

    init?(providerConfiguration c: [String: Any]?) {
        guard let c, let id = c["id"] as? String, let server = c["server"] as? String else { return nil }
        self.id = id
        self.server = server
        name = c["name"] as? String ?? ""
        serverName = c["serverName"] as? String ?? ""
        port = c["port"] as? Int ?? 443
        verifyCertificate = c["verifyCertificate"] as? Bool ?? true
        username = c["username"] as? String ?? ""
        allowPAP = c["allowPAP"] as? Bool ?? false
        mtu = c["mtu"] as? Int ?? 1400
    }
}

/// Small state shared between the app and the tunnel extension (App Group).
enum SharedState {
    private static var defaults: UserDefaults? {
        let group = Bundle.main.object(forInfoDictionaryKey: "WaslAppGroup") as? String ?? ""
        return group.isEmpty ? nil : UserDefaults(suiteName: group)
    }

    /// Human readable reason of the last failed / dropped connection.
    static var lastError: String? {
        get { defaults?.string(forKey: "lastError") }
        set { defaults?.set(newValue, forKey: "lastError") }
    }
}
