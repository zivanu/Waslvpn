import Foundation

/// Minimal PPP client running over SSTP: LCP, PAP / MS-CHAPv2 and IPCP (IPv4).
/// All methods must be called on `queue`.
final class PPPSession {
    struct Configuration {
        var username: String
        var password: String
        var allowPAP: Bool
        var mtu: Int
    }

    private enum Phase { case establish, authenticate, network, opened, dead }

    private static let protoIPv4: UInt16 = 0x0021
    private static let protoLCP: UInt16 = 0xC021
    private static let protoPAP: UInt16 = 0xC023
    private static let protoCHAP: UInt16 = 0xC223
    private static let protoIPCP: UInt16 = 0x8021

    private typealias Option = (type: UInt8, value: [UInt8])

    // Callbacks
    var sendFrame: (([UInt8]) -> Void)?
    var onAuthenticated: ((_ hlak: [UInt8]) -> Void)?
    var onNetworkUp: ((_ address: String, _ dns: [String]) -> Void)?
    var onIPv4Packet: (([UInt8]) -> Void)?
    var onFailure: ((Error) -> Void)?

    private let config: Configuration
    private let queue: DispatchQueue
    private var phase = Phase.establish
    private var lastID: UInt8 = 0

    // LCP
    private var lcpOptions: [Option] = []
    private var lcpRequestID: UInt8 = 0
    private var lcpOurAcked = false
    private var lcpPeerAcked = false
    private var lcpNakCount = 0
    private let magic = UInt32.random(in: 1...UInt32.max)
    private var authProtocol: UInt16 = 0

    // Authentication
    private var papRequestID: UInt8 = 0
    private var chapPasswordHash: [UInt8] = []
    private var chapNTResponse: [UInt8] = []
    private var chapPeerChallenge: [UInt8] = []
    private var chapAuthChallenge: [UInt8] = []
    private var chapHashUsername = ""

    // IPCP
    private var ipcpOptions: [Option] = []
    private var ipcpRequestID: UInt8 = 0
    private var ipcpOurAcked = false
    private var ipcpPeerAcked = false

    init(configuration: Configuration, queue: DispatchQueue) {
        self.config = configuration
        self.queue = queue
    }

    // MARK: - Public

    func start() {
        var mru: [UInt8] = []
        mru.appendUInt16(config.mtu)
        var magicBytes: [UInt8] = []
        magicBytes.appendUInt32(magic)
        lcpOptions = [(1, mru), (5, magicBytes)]
        sendLCPRequest()
    }

    func sendIPv4(_ packet: [UInt8]) {
        guard phase == .opened else { return }
        send(Self.protoIPv4, packet)
    }

    func shutdown() {
        guard phase != .dead else { return }
        send(Self.protoLCP, packet(code: 5, id: nextID(), data: []))  // Terminate-Request
        phase = .dead
    }

    func handleFrame(_ frame: [UInt8]) {
        guard phase != .dead else { return }
        var i = 0
        if frame.count >= 2, frame[0] == 0xFF, frame[1] == 0x03 { i = 2 }
        guard i < frame.count else { return }
        let proto: UInt16
        if frame[i] & 0x01 == 1 {  // compressed protocol field
            proto = UInt16(frame[i]); i += 1
        } else {
            guard i + 2 <= frame.count else { return }
            proto = (UInt16(frame[i]) << 8) | UInt16(frame[i + 1]); i += 2
        }
        let payload = Array(frame[i...])

        switch proto {
        case Self.protoIPv4: if phase == .opened { onIPv4Packet?(payload) }
        case Self.protoLCP: handleLCP(payload)
        case Self.protoPAP: handlePAP(payload)
        case Self.protoCHAP: handleCHAP(payload)
        case Self.protoIPCP: handleIPCP(payload)
        default:
            // CCP, IPv6CP, ... are not supported: Protocol-Reject
            guard phase != .establish else { return }
            var data: [UInt8] = []
            data.appendUInt16(Int(proto))
            data.append(contentsOf: payload.prefix(max(0, config.mtu - 10)))
            send(Self.protoLCP, packet(code: 8, id: nextID(), data: data))
        }
    }

    // MARK: - Helpers

    private func nextID() -> UInt8 {
        lastID = lastID &+ 1
        return lastID
    }

    private func send(_ proto: UInt16, _ payload: [UInt8]) {
        var frame: [UInt8] = [0xFF, 0x03, UInt8(proto >> 8), UInt8(proto & 0xFF)]
        frame.append(contentsOf: payload)
        sendFrame?(frame)
    }

    private func packet(code: UInt8, id: UInt8, data: [UInt8]) -> [UInt8] {
        var p: [UInt8] = [code, id]
        p.appendUInt16(4 + data.count)
        p.append(contentsOf: data)
        return p
    }

    private func parsePacket(_ p: [UInt8]) -> (code: UInt8, id: UInt8, data: [UInt8])? {
        guard p.count >= 4 else { return nil }
        let length = p.uint16(at: 2)
        guard length >= 4, length <= p.count else { return nil }
        return (p[0], p[1], Array(p[4..<length]))
    }

    private func encode(_ options: [Option]) -> [UInt8] {
        var out: [UInt8] = []
        for option in options {
            out.append(option.type)
            out.append(UInt8(2 + option.value.count))
            out.append(contentsOf: option.value)
        }
        return out
    }

    private func parseOptions(_ data: [UInt8]) -> [Option]? {
        var options: [Option] = []
        var i = 0
        while i < data.count {
            guard i + 2 <= data.count else { return nil }
            let length = Int(data[i + 1])
            guard length >= 2, i + length <= data.count else { return nil }
            options.append((data[i], Array(data[(i + 2)..<(i + length)])))
            i += length
        }
        return options
    }

    private func fail(_ message: String) {
        guard phase != .dead else { return }
        phase = .dead
        onFailure?(SSTPError(message))
    }

    // MARK: - LCP

    private func sendLCPRequest(newID: Bool = true, attempt: Int = 0) {
        if newID { lcpRequestID = nextID() }
        let id = lcpRequestID
        send(Self.protoLCP, packet(code: 1, id: id, data: encode(lcpOptions)))
        queue.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let self, self.phase == .establish, !self.lcpOurAcked, self.lcpRequestID == id else { return }
            if attempt >= 9 { self.fail("No response from the server (LCP).") ; return }
            self.sendLCPRequest(newID: false, attempt: attempt + 1)
        }
    }

    private func handleLCP(_ p: [UInt8]) {
        guard let parsed = parsePacket(p) else { return }
        let (code, id, data) = parsed
        switch code {
        case 1:  // Configure-Request
            handleLCPConfigureRequest(id: id, data: data)
        case 2:  // Configure-Ack
            guard id == lcpRequestID, phase == .establish else { return }
            lcpOurAcked = true
            checkLCPOpened()
        case 3, 4:  // Configure-Nak / Configure-Reject
            guard id == lcpRequestID, phase == .establish, let options = parseOptions(data) else { return }
            for option in options {
                if code == 3, option.type == 1, option.value.count == 2,
                   let index = lcpOptions.firstIndex(where: { $0.type == 1 }) {
                    lcpOptions[index].value = option.value  // accept server's MRU
                } else {
                    lcpOptions.removeAll { $0.type == option.type }
                }
            }
            sendLCPRequest()
        case 5:  // Terminate-Request
            send(Self.protoLCP, packet(code: 6, id: id, data: []))
            fail("The server closed the PPP session.")
        case 8:  // Protocol-Reject
            if data.count >= 2, UInt16(data.uint16(at: 0)) == Self.protoIPCP {
                fail("The server rejected IPv4 (IPCP).")
            }
        case 9:  // Echo-Request
            guard phase != .establish else { return }
            var reply: [UInt8] = []
            reply.appendUInt32(magic)
            if data.count > 4 { reply.append(contentsOf: data[4...]) }
            send(Self.protoLCP, packet(code: 10, id: id, data: reply))
        case 6, 7, 10, 11:
            break
        default:  // Code-Reject
            send(Self.protoLCP, packet(code: 7, id: nextID(), data: p))
        }
    }

    private func handleLCPConfigureRequest(id: UInt8, data: [UInt8]) {
        guard let options = parseOptions(data) else { return }
        var rejected: [Option] = []
        var naked: [Option] = []
        var chosenAuth: UInt16 = 0

        for option in options {
            switch option.type {
            case 1, 2, 5:  // MRU, ACCM, Magic-Number
                break
            case 3:  // Authentication-Protocol
                let v = option.value
                let proto: UInt16 = v.count >= 2 ? (UInt16(v[0]) << 8) | UInt16(v[1]) : 0
                if proto == Self.protoCHAP, v.count == 3, v[2] == 0x81 {
                    chosenAuth = Self.protoCHAP
                } else if proto == Self.protoPAP, config.allowPAP {
                    chosenAuth = Self.protoPAP
                } else {
                    naked.append((3, [0xC2, 0x23, 0x81]))  // ask for MS-CHAPv2
                }
            default:  // PFC, ACFC, callback, ...
                rejected.append(option)
            }
        }

        if !rejected.isEmpty {
            send(Self.protoLCP, packet(code: 4, id: id, data: encode(rejected)))
        } else if !naked.isEmpty {
            lcpNakCount += 1
            if lcpNakCount > 5 {
                fail(config.allowPAP
                     ? "The server requires an unsupported authentication method (only MS-CHAPv2 and PAP are supported)."
                     : "The server requires an unsupported authentication method. Try enabling PAP.")
                return
            }
            send(Self.protoLCP, packet(code: 3, id: id, data: encode(naked)))
        } else {
            authProtocol = chosenAuth
            send(Self.protoLCP, packet(code: 2, id: id, data: data))
            lcpPeerAcked = true
            checkLCPOpened()
        }
    }

    private func checkLCPOpened() {
        guard phase == .establish, lcpOurAcked, lcpPeerAcked else { return }
        phase = .authenticate
        switch authProtocol {
        case Self.protoPAP: sendPAPRequest()
        case Self.protoCHAP: break  // wait for the server's challenge
        default: authenticationSucceeded(hlak: .zeros(32))
        }
    }

    // MARK: - PAP

    private func sendPAPRequest(attempt: Int = 0) {
        let user = Array(config.username.utf8.prefix(255))
        let pass = Array(config.password.utf8.prefix(255))
        papRequestID = nextID()
        let id = papRequestID
        var data: [UInt8] = [UInt8(user.count)]
        data.append(contentsOf: user)
        data.append(UInt8(pass.count))
        data.append(contentsOf: pass)
        send(Self.protoPAP, packet(code: 1, id: id, data: data))
        queue.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let self, self.phase == .authenticate, self.papRequestID == id else { return }
            if attempt >= 4 { self.fail("No response from the server (PAP).") ; return }
            self.sendPAPRequest(attempt: attempt + 1)
        }
    }

    private func handlePAP(_ p: [UInt8]) {
        guard phase == .authenticate, let parsed = parsePacket(p) else { return }
        let (code, _, _) = parsed
        switch code {
        case 2: authenticationSucceeded(hlak: .zeros(32))
        case 3: fail("Wrong username or password.")
        default: break
        }
    }

    // MARK: - MS-CHAPv2

    private func handleCHAP(_ p: [UInt8]) {
        guard phase == .authenticate || phase == .establish, let parsed = parsePacket(p) else { return }
        let (code, id, data) = parsed
        switch code {
        case 1:  // Challenge
            guard data.count >= 17, data[0] == 16 else { fail("Invalid MS-CHAPv2 challenge."); return }
            chapAuthChallenge = Array(data[1..<17])
            chapPeerChallenge = .random(16)
            // The challenge hash uses the user name without any "DOMAIN\" prefix.
            chapHashUsername = config.username.split(separator: "\\").last.map(String.init) ?? config.username
            chapPasswordHash = MSCHAPv2.ntPasswordHash(config.password)
            let challenge = MSCHAPv2.challengeHash(peerChallenge: chapPeerChallenge,
                                                   authChallenge: chapAuthChallenge,
                                                   username: chapHashUsername)
            chapNTResponse = MSCHAPv2.challengeResponse(challenge: challenge, passwordHash: chapPasswordHash)

            var response: [UInt8] = [49]
            response.append(contentsOf: chapPeerChallenge)
            response.append(contentsOf: [UInt8].zeros(8))
            response.append(contentsOf: chapNTResponse)
            response.append(0)  // flags
            response.append(contentsOf: Array(config.username.utf8))
            send(Self.protoCHAP, packet(code: 2, id: id, data: response))

        case 3:  // Success
            guard !chapNTResponse.isEmpty else { return }
            let message = String(decoding: data, as: UTF8.self).uppercased()
            let expected = MSCHAPv2.authenticatorResponse(passwordHash: chapPasswordHash,
                                                          ntResponse: chapNTResponse,
                                                          peerChallenge: chapPeerChallenge,
                                                          authChallenge: chapAuthChallenge,
                                                          username: chapHashUsername)
            guard message.hasPrefix(expected) else {
                fail("The server failed MS-CHAPv2 mutual authentication.")
                return
            }
            let keys = MSCHAPv2.masterKeys(passwordHash: chapPasswordHash, ntResponse: chapNTResponse)
            // Client side HLAK = MasterReceiveKey | MasterSendKey
            authenticationSucceeded(hlak: keys.receive + keys.send)

        case 4:  // Failure
            let message = String(decoding: data, as: UTF8.self)
            if message.contains("E=691") {
                fail("Wrong username or password.")
            } else if message.contains("E=649") {
                fail("This account is not allowed to dial in.")
            } else {
                fail("Authentication failed (\(message)).")
            }
        default:
            break
        }
    }

    private func authenticationSucceeded(hlak: [UInt8]) {
        guard phase == .authenticate else { return }
        phase = .network
        onAuthenticated?(hlak)
        ipcpOptions = [(3, .zeros(4)), (129, .zeros(4)), (131, .zeros(4))]
        sendIPCPRequest()
    }

    // MARK: - IPCP

    private func sendIPCPRequest(newID: Bool = true, attempt: Int = 0) {
        if newID { ipcpRequestID = nextID() }
        let id = ipcpRequestID
        send(Self.protoIPCP, packet(code: 1, id: id, data: encode(ipcpOptions)))
        queue.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let self, self.phase == .network, !self.ipcpOurAcked, self.ipcpRequestID == id else { return }
            if attempt >= 9 { self.fail("No response from the server (IPCP).") ; return }
            self.sendIPCPRequest(newID: false, attempt: attempt + 1)
        }
    }

    private func handleIPCP(_ p: [UInt8]) {
        guard phase == .network || phase == .opened, let parsed = parsePacket(p) else { return }
        let (code, id, data) = parsed
        switch code {
        case 1:  // Configure-Request from server
            guard let options = parseOptions(data) else { return }
            let rejected = options.filter { $0.type != 3 }
            if !rejected.isEmpty {
                send(Self.protoIPCP, packet(code: 4, id: id, data: encode(rejected)))
            } else {
                send(Self.protoIPCP, packet(code: 2, id: id, data: data))
                ipcpPeerAcked = true
                checkIPCPOpened()
            }
        case 2:  // Configure-Ack
            guard id == ipcpRequestID, phase == .network else { return }
            ipcpOurAcked = true
            checkIPCPOpened()
        case 3:  // Configure-Nak: take the values the server proposes
            guard id == ipcpRequestID, phase == .network, let options = parseOptions(data) else { return }
            for option in options where option.value.count == 4 {
                if let index = ipcpOptions.firstIndex(where: { $0.type == option.type }) {
                    ipcpOptions[index].value = option.value
                } else if [3, 129, 131].contains(option.type) {
                    ipcpOptions.append(option)
                }
            }
            sendIPCPRequest()
        case 4:  // Configure-Reject
            guard id == ipcpRequestID, phase == .network, let options = parseOptions(data) else { return }
            if options.contains(where: { $0.type == 3 }) {
                fail("The server did not assign an IP address.")
                return
            }
            for option in options { ipcpOptions.removeAll { $0.type == option.type } }
            sendIPCPRequest()
        case 5:  // Terminate-Request
            send(Self.protoIPCP, packet(code: 6, id: id, data: []))
            fail("The server closed the IP session.")
        default:
            break
        }
    }

    private func checkIPCPOpened() {
        guard phase == .network, ipcpOurAcked, ipcpPeerAcked else { return }
        func dotted(_ b: [UInt8]) -> String { b.map(String.init).joined(separator: ".") }
        guard let address = ipcpOptions.first(where: { $0.type == 3 })?.value,
              address != [0, 0, 0, 0] else {
            fail("The server did not assign an IP address.")
            return
        }
        let dns = ipcpOptions
            .filter { ($0.type == 129 || $0.type == 131) && $0.value != [0, 0, 0, 0] }
            .map { dotted($0.value) }
        phase = .opened
        onNetworkUp?(dotted(address), dns)
    }
}
