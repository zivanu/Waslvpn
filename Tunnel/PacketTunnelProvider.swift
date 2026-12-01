import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var client: SSTPClient?
    private var startCompletion: ((Error?) -> Void)?
    private var stopCompletion: (() -> Void)?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        SharedState.lastError = nil
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let profile = VPNProfile(providerConfiguration: proto.providerConfiguration) else {
            report(SSTPError("Invalid VPN configuration."), completionHandler)
            return
        }
        guard let password = Keychain.password(account: profile.id) else {
            report(SSTPError("Password not found. Edit the profile and enter the password again."), completionHandler)
            return
        }

        let client = SSTPClient(configuration: .init(
            host: profile.server,
            serverName: profile.effectiveServerName,
            port: profile.port,
            verifyCertificate: profile.verifyCertificate,
            username: profile.username,
            password: password,
            allowPAP: profile.allowPAP,
            mtu: profile.mtu))
        self.client = client
        startCompletion = completionHandler

        client.onUp = { [weak self] info in self?.applySettings(info, mtu: profile.mtu) }
        client.onPacket = { [weak self] packet in
            self?.packetFlow.writePackets([Data(packet)], withProtocols: [NSNumber(value: AF_INET)])
        }
        client.onClose = { [weak self] error in self?.clientClosed(error) }
        client.start()
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        guard let client else { completionHandler(); return }
        stopCompletion = completionHandler
        client.stop()
    }

    // MARK: - Private

    private func report(_ error: Error, _ completion: (Error?) -> Void) {
        SharedState.lastError = error.localizedDescription
        completion(error)
    }

    private func applySettings(_ info: SSTPClient.TunnelInfo, mtu: Int) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: info.remoteAddress)
        let ipv4 = NEIPv4Settings(addresses: [info.localAddress], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        if !info.remoteAddress.contains(":"), info.remoteAddress.split(separator: ".").count == 4 {
            ipv4.excludedRoutes = [NEIPv4Route(destinationAddress: info.remoteAddress, subnetMask: "255.255.255.255")]
        }
        settings.ipv4Settings = ipv4
        let dnsServers = info.dnsServers.isEmpty ? ["1.1.1.1", "8.8.8.8"] : info.dnsServers
        let dns = NEDNSSettings(servers: dnsServers)
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: mtu)

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                self.client?.stop()
                self.finishStart(error)
                return
            }
            self.finishStart(nil)
            self.readPackets()
        }
    }

    private func finishStart(_ error: Error?) {
        guard let completion = startCompletion else { return }
        startCompletion = nil
        if let error { SharedState.lastError = error.localizedDescription }
        completion(error)
    }

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, let client = self.client else { return }
            for (packet, proto) in zip(packets, protocols) where proto.int32Value == AF_INET {
                client.send(ipv4: packet)
            }
            self.readPackets()
        }
    }

    private func clientClosed(_ error: Error?) {
        let stop = stopCompletion
        stopCompletion = nil
        client = nil
        if stop == nil, let error { SharedState.lastError = error.localizedDescription }
        if startCompletion != nil {
            finishStart(error ?? SSTPError("The connection was cancelled."))
        } else if stop == nil {
            cancelTunnelWithError(error)
        }
        stop?()
    }
}
