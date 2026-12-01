import Foundation
import Network
import Security

/// SSTP client: TLS → HTTP SSTP_DUPLEX_POST → SSTP control/data → PPP.
final class SSTPClient {
    struct Configuration {
        var host: String
        var serverName: String
        var port: Int
        var verifyCertificate: Bool
        var username: String
        var password: String
        var allowPAP: Bool
        var mtu: Int
    }

    struct TunnelInfo {
        var localAddress: String
        var dnsServers: [String]
        var remoteAddress: String
    }

    var onUp: ((TunnelInfo) -> Void)?
    var onPacket: (([UInt8]) -> Void)?
    var onClose: ((Error?) -> Void)?

    private let config: Configuration
    private let queue = DispatchQueue(label: "wasl.sstp")
    private var connection: NWConnection?
    private var ppp: PPPSession?
    private var buffer: [UInt8] = []
    private var httpDone = false
    private var certificateHash: [UInt8]?
    private var nonce: [UInt8]?
    private var remoteAddress = ""
    private var closed = false
    private var connectTimeout: DispatchWorkItem?

    init(configuration: Configuration) {
        self.config = configuration
    }

    // MARK: - Public (thread safe)

    func start() { queue.async { self.open() } }

    func stop() { queue.async { self.disconnect() } }

    func send(ipv4 packet: Data) {
        queue.async { self.ppp?.sendIPv4([UInt8](packet)) }
    }

    // MARK: - Connection

    private func open() {
        let tls = NWProtocolTLS.Options()
        let sec = tls.securityProtocolOptions
        let serverName = config.serverName
        let verify = config.verifyCertificate
        sec_protocol_options_set_tls_server_name(sec, serverName)
        sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv12)
        sec_protocol_options_set_verify_block(sec, { [weak self] _, trust, complete in
            let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
            // The server certificate hash is needed for SSTP crypto binding.
            if let chain = SecTrustCopyCertificateChain(secTrust) as? [SecCertificate], let leaf = chain.first {
                self?.certificateHash = Crypto.sha256([UInt8](SecCertificateCopyData(leaf) as Data))
            }
            guard verify else { complete(true); return }
            SecTrustSetPolicies(secTrust, SecPolicyCreateSSL(true, serverName as CFString))
            var error: CFError?
            complete(SecTrustEvaluateWithError(secTrust, &error))
        }, queue)

        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.connectionTimeout = 15
        let parameters = NWParameters(tls: tls, tcp: tcp)

        guard let port = NWEndpoint.Port(rawValue: UInt16(clamping: config.port)), config.port > 0 else {
            finish(SSTPError("Invalid port."))
            return
        }
        let connection = NWConnection(host: NWEndpoint.Host(config.host), port: port, using: parameters)
        self.connection = connection
        connection.stateUpdateHandler = { [weak self] state in self?.handle(state) }
        connection.start(queue: queue)

        let timeout = DispatchWorkItem { [weak self] in
            self?.finish(SSTPError("Connection timed out."))
        }
        connectTimeout = timeout
        queue.asyncAfter(deadline: .now() + 30, execute: timeout)
    }

    private func handle(_ state: NWConnection.State) {
        guard !closed else { return }
        switch state {
        case .ready:
            if case .hostPort(let host, _)? = connection?.currentPath?.remoteEndpoint {
                switch host {
                case .ipv4(let address): remoteAddress = "\(address)"
                case .ipv6(let address): remoteAddress = "\(address)"
                default: remoteAddress = config.host
                }
            } else {
                remoteAddress = config.host
            }
            sendRaw(SSTPCodec.httpRequest(host: config.serverName))
            receive()
        case .waiting(let error), .failed(let error):
            finish(describe(error))
        default:
            break
        }
    }

    private func describe(_ error: NWError) -> Error {
        if case .tls(let status) = error {
            if status == errSSLBadCert || status == errSSLXCertChainInvalid || status == errSSLUnknownRootCert
                || status == errSSLNoRootCert || status == errSSLCertExpired || status == errSSLHostNameMismatch
                || status == errSSLPeerBadCert || status == errSSLPeerCertUnknown {
                return SSTPError("The server certificate is not trusted (\(status)). "
                                 + "Check the hostname, or turn off server certificate verification.")
            }
            return SSTPError("TLS error \(status).")
        }
        return SSTPError("Could not connect to the server: \(error.localizedDescription)")
    }

    private func receive() {
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty {
                self.buffer.append(contentsOf: data)
                self.process()
            }
            if self.closed { return }
            if let error { self.finish(self.describe(error)); return }
            if isComplete { self.finish(SSTPError("The server closed the connection.")); return }
            self.receive()
        }
    }

    private func sendRaw(_ bytes: [UInt8], completion: (() -> Void)? = nil) {
        connection?.send(content: Data(bytes), completion: .contentProcessed { [weak self] error in
            if let error { self?.finish(self?.describe(error)) }
            completion?()
        })
    }

    private func disconnect() {
        guard !closed else { return }
        guard httpDone else { finish(nil); return }
        ppp?.shutdown()
        sendRaw(SSTPCodec.control(.callDisconnect)) { [weak self] in self?.finish(nil) }
        queue.asyncAfter(deadline: .now() + 1) { [weak self] in self?.finish(nil) }
    }

    private func finish(_ error: Error?) {
        guard !closed else { return }
        closed = true
        connectTimeout?.cancel()
        ppp = nil
        connection?.stateUpdateHandler = nil
        connection?.cancel()
        connection = nil
        onClose?(error)
    }

    // MARK: - Incoming data

    private func process() {
        if !httpDone {
            guard let end = buffer.index(ofSequence: [13, 10, 13, 10]) else {
                if buffer.count > 16384 { finish(SSTPError("Invalid HTTP response from the server.")) }
                return
            }
            let header = String(decoding: buffer[0..<end], as: UTF8.self)
            buffer.removeFirst(end + 4)
            let statusLine = header.components(separatedBy: "\r\n").first ?? ""
            let parts = statusLine.split(separator: " ")
            guard parts.count >= 2, parts[1] == "200" else {
                finish(SSTPError("The server refused SSTP (\(statusLine)). Is this an SSTP server?"))
                return
            }
            httpDone = true
            sendRaw(SSTPCodec.callConnectRequest())
        }

        while buffer.count >= 4 {
            let length = buffer.uint16(at: 2) & 0x0FFF
            guard buffer[0] == SSTPCodec.version, length >= 4 else {
                finish(SSTPError("Invalid SSTP packet from the server."))
                return
            }
            guard buffer.count >= length else { break }
            let isControl = buffer[1] & 0x01 == 1
            let body = Array(buffer[4..<length])
            buffer.removeFirst(length)
            if isControl {
                handleControl(body)
            } else {
                ppp?.handleFrame(body)
            }
            if closed { return }
        }
    }

    private func handleControl(_ body: [UInt8]) {
        guard let message = SSTPCodec.parseControl(body), let type = message.type else { return }
        switch type {
        case .callConnectAck:
            guard let attribute = message.attributes.first(where: { $0.id == SSTPCodec.attrCryptoBindingRequest }),
                  attribute.value.count >= 36 else {
                finish(SSTPError("Invalid Call Connect Ack from the server."))
                return
            }
            guard attribute.value[3] & SSTPCodec.hashSHA256 != 0 else {
                finish(SSTPError("The server does not support SHA-256 crypto binding."))
                return
            }
            nonce = Array(attribute.value[4..<36])
            startPPP()
        case .callConnectNak:
            finish(SSTPError("The server refused the SSTP call."))
        case .echoRequest:
            sendRaw(SSTPCodec.control(.echoResponse))
        case .callAbort:
            finish(SSTPError("The server aborted the connection."))
        case .callDisconnect:
            sendRaw(SSTPCodec.control(.callDisconnectAck)) { [weak self] in
                self?.finish(SSTPError("The server disconnected."))
            }
        case .callDisconnectAck:
            finish(nil)
        default:
            break
        }
    }

    // MARK: - PPP

    private func startPPP() {
        let session = PPPSession(configuration: .init(username: config.username, password: config.password,
                                                      allowPAP: config.allowPAP, mtu: config.mtu),
                                 queue: queue)
        session.sendFrame = { [weak self] frame in self?.sendRaw(SSTPCodec.data(frame)) }
        session.onFailure = { [weak self] error in self?.finish(error) }
        session.onIPv4Packet = { [weak self] packet in self?.onPacket?(packet) }
        session.onAuthenticated = { [weak self] hlak in self?.sendCallConnected(hlak: hlak) }
        session.onNetworkUp = { [weak self] address, dns in
            guard let self else { return }
            self.connectTimeout?.cancel()
            self.onUp?(TunnelInfo(localAddress: address, dnsServers: dns, remoteAddress: self.remoteAddress))
        }
        ppp = session
        session.start()
    }

    private func sendCallConnected(hlak: [UInt8]) {
        guard let nonce, let certificateHash else {
            finish(SSTPError("Missing data for SSTP crypto binding."))
            return
        }
        let cmk = SSTPCodec.compoundMACKey(hlak: hlak)
        sendRaw(SSTPCodec.callConnected(nonce: nonce, certificateHash: certificateHash, cmk: cmk))
    }
}
