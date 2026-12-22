import Foundation

/// Experimental NTLMSSP message codec only. A parsed challenge is not an authenticated identity.
/// MS-NLMP 2.2.1.1, 2.2.1.2, 2.2.2.1 and 2.2.2.5.
enum NTLMWireError: Error, Equatable {
    case malformedChallenge, unsupportedFlags, malformedTargetInfo
}

struct NTLMNegotiationFlags: OptionSet, Sendable {
    let rawValue: UInt32
    static let unicode = Self(rawValue: 0x00000001)
    static let requestTarget = Self(rawValue: 0x00000004)
    static let sign = Self(rawValue: 0x00000010)
    static let ntlm = Self(rawValue: 0x00000200)
    static let alwaysSign = Self(rawValue: 0x00008000)
    static let extendedSessionSecurity = Self(rawValue: 0x00080000)
    static let targetInfo = Self(rawValue: 0x00800000)
    static let version = Self(rawValue: 0x02000000)
    static let key128 = Self(rawValue: 0x20000000)

    // Restricted candidate profile: connection-oriented NTLMv2, signing, no RC4 key exchange.
    static let offered: Self = [.unicode, .requestTarget, .sign, .ntlm, .alwaysSign,
                                .extendedSessionSecurity, .key128]
    static let required: Self = [.unicode, .sign, .ntlm, .alwaysSign,
                                 .extendedSessionSecurity, .targetInfo, .key128]
    // Reject alternate key exchanges, sealing, datagram, LM keys, anonymous and non-NT key requests.
    static let unsupported: Self = .init(rawValue: 0x404008e0)
}

struct NTLMNegotiateMessage {
    static let signature = Data([0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0])
    static func encode() -> Data {
        var writer = WireWriter(data: signature)
        writer.put(UInt32(1))
        writer.put(NTLMNegotiationFlags.offered.rawValue)
        // No workstation/domain disclosure in the negotiate token.
        for _ in 0..<2 {
            writer.put(UInt16(0)); writer.put(UInt16(0)); writer.put(UInt32(40))
        }
        writer.put(UInt64(0)) // Version omitted (all-zero field).
        return writer.data
    }
}

struct NTLMServerChallenge: Sendable {
    struct AVPair: Equatable, Sendable {
        let id: UInt16
        let value: Data
    }
    let flags: NTLMNegotiationFlags
    let challenge: Data
    let targetName: String?
    let targetInfo: [AVPair]
    /// Untrusted transcript bytes, retained for a future MIC implementation.
    let transcript: Data

    init(decoding message: Data) throws {
        let bytes = WireReader(message)
        guard (48...65_535).contains(bytes.count),
              bytes.data.prefix(8) == NTLMNegotiateMessage.signature,
              bytes.le(8, as: UInt32.self) == 2 else { throw NTLMWireError.malformedChallenge }
        let flags = NTLMNegotiationFlags(rawValue: bytes.le(20))
        guard flags.contains(.required), flags.intersection(.unsupported).isEmpty,
              flags.rawValue & 0x00030000 != 0x00030000 else { throw NTLMWireError.unsupportedFlags }
        let minimumOffset = flags.contains(.version) ? 56 : 48
        guard bytes.count >= minimumOffset else { throw NTLMWireError.malformedChallenge }
        func payload(_ field: Int) throws -> Range<Int>? {
            let length = Int(bytes.le(field, as: UInt16.self))
            let offset = Int(bytes.le(field + 4, as: UInt32.self))
            if length == 0 { return nil }
            // MaxLen is ignored on receipt per MS-NLMP.
            guard offset >= minimumOffset, offset <= bytes.count, length <= bytes.count - offset
            else { throw NTLMWireError.malformedChallenge }
            return offset..<(offset + length)
        }
        let nameRange = flags.contains(.requestTarget) ? try payload(12) : nil
        guard let infoRange = try payload(40), !infoRange.isEmpty,
              nameRange.map({ !$0.overlaps(infoRange) }) ?? true
        else { throw NTLMWireError.malformedChallenge }
        if let nameRange {
            targetName = try Self.decodeName(bytes.data.subdata(in: nameRange))
        } else { targetName = nil }
        challenge = bytes.data.subdata(in: 24..<32)
        guard challenge.contains(where: { $0 != 0 }) else { throw NTLMWireError.malformedChallenge }
        let info = WireReader(bytes.data.subdata(in: infoRange))
        var cursor = 0
        var seen = Set<UInt16>()
        var entries: [AVPair] = []
        var terminated = false
        while cursor < info.count {
            guard info.count - cursor >= 4 else { throw NTLMWireError.malformedTargetInfo }
            let id = info.le(cursor, as: UInt16.self)
            let length = Int(info.le(cursor + 2, as: UInt16.self))
            cursor += 4
            guard length <= info.count - cursor else { throw NTLMWireError.malformedTargetInfo }
            if id == 0 {
                guard length == 0, cursor == info.count else { throw NTLMWireError.malformedTargetInfo }
                terminated = true
                break
            }
            guard seen.insert(id).inserted, id <= 10 else { throw NTLMWireError.malformedTargetInfo }
            let value = info.data.subdata(in: cursor..<(cursor + length))
            switch id {
            case 1...5, 9: _ = try Self.decodeName(value)
            case 6: guard length == 4 else { throw NTLMWireError.malformedTargetInfo }
            case 7: guard length == 8 else { throw NTLMWireError.malformedTargetInfo }
            case 8: guard length == 48 else { throw NTLMWireError.malformedTargetInfo }
            case 10: guard length == 16 else { throw NTLMWireError.malformedTargetInfo }
            default: throw NTLMWireError.malformedTargetInfo
            }
            entries.append(.init(id: id, value: value))
            cursor += length
        }
        guard terminated, seen.contains(1), seen.contains(2) else { throw NTLMWireError.malformedTargetInfo }
        self.flags = flags
        targetInfo = entries
        transcript = bytes.data
    }

    private static func decodeName(_ data: Data) throws -> String {
        guard data.count.isMultiple(of: 2), let name = String(data: data, encoding: .utf16LittleEndian),
              !name.contains("\0") else { throw NTLMWireError.malformedTargetInfo }
        return name
    }
}
