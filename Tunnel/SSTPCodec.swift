import Foundation

/// MS-SSTP message types.
enum SSTPMessageType: Int {
    case callConnectRequest = 1, callConnectAck, callConnectNak, callConnected,
         callAbort, callDisconnect, callDisconnectAck, echoRequest, echoResponse
}

struct SSTPAttribute {
    let id: UInt8
    let value: [UInt8]
}

enum SSTPCodec {
    static let version: UInt8 = 0x10
    static let attrEncapsulatedProtocol: UInt8 = 1
    static let attrCryptoBinding: UInt8 = 3
    static let attrCryptoBindingRequest: UInt8 = 4
    static let hashSHA256: UInt8 = 0x02

    static let httpPath = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"

    static func httpRequest(host: String) -> [UInt8] {
        let request = "SSTP_DUPLEX_POST \(httpPath) HTTP/1.1\r\n"
            + "Host: \(host)\r\n"
            + "Content-Length: 18446744073709551615\r\n"
            + "SSTPCORRELATIONID: {\(UUID().uuidString)}\r\n"
            + "\r\n"
        return Array(request.utf8)
    }

    /// Wrap a PPP frame in an SSTP data packet.
    static func data(_ frame: [UInt8]) -> [UInt8] {
        var packet: [UInt8] = [version, 0x00]
        packet.appendUInt16(4 + frame.count)
        packet.append(contentsOf: frame)
        return packet
    }

    static func control(_ type: SSTPMessageType, _ attributes: [SSTPAttribute] = []) -> [UInt8] {
        var body: [UInt8] = []
        body.appendUInt16(type.rawValue)
        body.appendUInt16(attributes.count)
        for attribute in attributes {
            body.append(0)
            body.append(attribute.id)
            body.appendUInt16(4 + attribute.value.count)
            body.append(contentsOf: attribute.value)
        }
        var packet: [UInt8] = [version, 0x01]
        packet.appendUInt16(4 + body.count)
        return packet + body
    }

    static func callConnectRequest() -> [UInt8] {
        // Encapsulated protocol = PPP (1)
        control(.callConnectRequest, [SSTPAttribute(id: attrEncapsulatedProtocol, value: [0x00, 0x01])])
    }

    /// Call Connected with the crypto binding attribute (SHA-256).
    static func callConnected(nonce: [UInt8], certificateHash: [UInt8], cmk: [UInt8]) -> [UInt8] {
        var value: [UInt8] = [0, 0, 0, hashSHA256]
        value.append(contentsOf: nonce)
        value.append(contentsOf: certificateHash)
        value.append(contentsOf: [UInt8].zeros(32))  // compound MAC placeholder
        var message = control(.callConnected, [SSTPAttribute(id: attrCryptoBinding, value: value)])
        let mac = Crypto.hmacSHA256(key: cmk, message)
        message.replaceSubrange((message.count - 32)..<message.count, with: mac)
        return message
    }

    /// CMK = HMAC-SHA256(HLAK, "SSTP inner method derived CMK" | LEN(32, LE) | 0x01)
    static func compoundMACKey(hlak: [UInt8]) -> [UInt8] {
        var seed = Array("SSTP inner method derived CMK".utf8)
        seed.append(contentsOf: [32, 0, 1])
        return Crypto.hmacSHA256(key: hlak, seed)
    }

    /// Parse the body (after the 4-byte header) of a control packet.
    static func parseControl(_ body: [UInt8]) -> (type: SSTPMessageType?, attributes: [SSTPAttribute])? {
        guard body.count >= 4 else { return nil }
        let type = SSTPMessageType(rawValue: body.uint16(at: 0))
        let count = body.uint16(at: 2)
        var attributes: [SSTPAttribute] = []
        var i = 4
        for _ in 0..<count {
            guard i + 4 <= body.count else { break }
            let length = body.uint16(at: i + 2) & 0x0FFF
            guard length >= 4, i + length <= body.count else { break }
            attributes.append(SSTPAttribute(id: body[i + 1], value: Array(body[(i + 4)..<(i + length)])))
            i += length
        }
        return (type, attributes)
    }
}
