import Foundation
import Security

struct SSTPError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

extension Array where Element == UInt8 {
    static func zeros(_ count: Int) -> [UInt8] { [UInt8](repeating: 0, count: count) }

    static func random(_ count: Int) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        if SecRandomCopyBytes(kSecRandomDefault, count, &bytes) != errSecSuccess {
            for i in 0..<count { bytes[i] = UInt8.random(in: 0...255) }
        }
        return bytes
    }

    mutating func appendUInt16(_ value: Int) {
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    mutating func appendUInt32(_ value: UInt32) {
        append(UInt8((value >> 24) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    func uint16(at index: Int) -> Int {
        (Int(self[index]) << 8) | Int(self[index + 1])
    }

    /// Index of the first occurrence of `pattern`, or nil.
    func index(ofSequence pattern: [UInt8]) -> Int? {
        guard !pattern.isEmpty, count >= pattern.count else { return nil }
        outer: for i in 0...(count - pattern.count) {
            for j in 0..<pattern.count where self[i + j] != pattern[j] { continue outer }
            return i
        }
        return nil
    }

    var hexUppercased: String { map { String(format: "%02X", $0) }.joined() }
}
