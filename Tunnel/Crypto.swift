import Foundation
import CryptoKit
import CommonCrypto

enum Crypto {
    static func sha1(_ parts: [UInt8]...) -> [UInt8] {
        var hasher = Insecure.SHA1()
        for part in parts { hasher.update(data: part) }
        return hasher.finalize().withUnsafeBytes { Array($0) }
    }

    static func sha256(_ data: [UInt8]) -> [UInt8] {
        SHA256.hash(data: data).withUnsafeBytes { Array($0) }
    }

    static func hmacSHA256(key: [UInt8], _ data: [UInt8]) -> [UInt8] {
        HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
            .withUnsafeBytes { Array($0) }
    }

    static func md4(_ data: [UInt8]) -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: Int(CC_MD4_DIGEST_LENGTH))
        _ = CC_MD4(data, CC_LONG(data.count), &digest)
        return digest
    }

    /// DES-ECB encrypt one 8-byte block with a 7-byte key (RFC 2759 DesEncrypt).
    static func desEncrypt(block: [UInt8], key7 k: [UInt8]) -> [UInt8] {
        var key = [UInt8](repeating: 0, count: 8)
        key[0] = k[0]
        key[1] = (k[0] << 7) | (k[1] >> 1)
        key[2] = (k[1] << 6) | (k[2] >> 2)
        key[3] = (k[2] << 5) | (k[3] >> 3)
        key[4] = (k[3] << 4) | (k[4] >> 4)
        key[5] = (k[4] << 3) | (k[5] >> 5)
        key[6] = (k[5] << 2) | (k[6] >> 6)
        key[7] = k[6] << 1
        for i in 0..<8 {  // odd parity in the low bit
            let high = key[i] & 0xFE
            key[i] = high | (high.nonzeroBitCount % 2 == 0 ? 1 : 0)
        }
        var out = [UInt8](repeating: 0, count: 8 + kCCBlockSizeDES)
        var moved = 0
        let status = CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES),
                             CCOptions(kCCOptionECBMode), key, kCCKeySizeDES, nil,
                             block, block.count, &out, out.count, &moved)
        guard status == CCCryptorStatus(kCCSuccess) else { return .zeros(8) }
        return Array(out.prefix(8))
    }
}

/// MS-CHAPv2 (RFC 2759) and MPPE key derivation (RFC 3079).
enum MSCHAPv2 {
    static func ntPasswordHash(_ password: String) -> [UInt8] {
        var unicode: [UInt8] = []
        for unit in password.utf16 {
            unicode.append(UInt8(unit & 0xFF))
            unicode.append(UInt8(unit >> 8))
        }
        return Crypto.md4(unicode)
    }

    static func challengeHash(peerChallenge: [UInt8], authChallenge: [UInt8], username: String) -> [UInt8] {
        Array(Crypto.sha1(peerChallenge, authChallenge, Array(username.utf8)).prefix(8))
    }

    static func challengeResponse(challenge: [UInt8], passwordHash: [UInt8]) -> [UInt8] {
        let z = passwordHash + [UInt8].zeros(21 - passwordHash.count)
        return Crypto.desEncrypt(block: challenge, key7: Array(z[0..<7]))
            + Crypto.desEncrypt(block: challenge, key7: Array(z[7..<14]))
            + Crypto.desEncrypt(block: challenge, key7: Array(z[14..<21]))
    }

    static func authenticatorResponse(passwordHash: [UInt8], ntResponse: [UInt8],
                                      peerChallenge: [UInt8], authChallenge: [UInt8],
                                      username: String) -> String {
        let magic1 = Array("Magic server to client signing constant".utf8)
        let magic2 = Array("Pad to make it do more than one iteration".utf8)
        let digest = Crypto.sha1(Crypto.md4(passwordHash), ntResponse, magic1)
        let challenge = challengeHash(peerChallenge: peerChallenge, authChallenge: authChallenge, username: username)
        return "S=" + Crypto.sha1(digest, challenge, magic2).hexUppercased
    }

    /// Client-side MPPE master send / receive keys (16 bytes each).
    static func masterKeys(passwordHash: [UInt8], ntResponse: [UInt8]) -> (send: [UInt8], receive: [UInt8]) {
        let masterKey = Array(Crypto.sha1(Crypto.md4(passwordHash), ntResponse,
                                          Array("This is the MPPE Master Key".utf8)).prefix(16))
        func startKey(_ magic: String) -> [UInt8] {
            Array(Crypto.sha1(masterKey, .zeros(40), Array(magic.utf8),
                              [UInt8](repeating: 0xF2, count: 40)).prefix(16))
        }
        let send = startKey("On the client side, this is the send key; on the server side, it is the receive key.")
        let receive = startKey("On the client side, this is the receive key; on the server side, it is the send key.")
        return (send, receive)
    }
}
