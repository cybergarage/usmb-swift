// SPDX-License-Identifier: Apache-2.0
import Foundation

/// MS-NLMP 2.2.2.1 AV_PAIR array with one exact terminal EOL.
struct NTLMTargetInfo: Sendable, Equatable {
    struct Pair: Equatable, Sendable {
        let id: UInt16
        let value: Data
    }

    // Leave room for the fixed NTLMv2 response bytes in the UInt16-sized field.
    static let maximumLength = 65_487
    let pairs: [Pair]

    init(decoding data: Data) throws {
        guard (4...Self.maximumLength).contains(data.count)
        else { throw NTLMWireError.malformedTargetInfo }
        let bytes = WireReader(data)
        var cursor = 0
        var seen = Set<UInt16>()
        var pairs: [Pair] = []
        while bytes.count - cursor >= 4 {
            let id = bytes.le(cursor, as: UInt16.self)
            let length = Int(bytes.le(cursor + 2, as: UInt16.self))
            cursor += 4
            guard length <= bytes.count - cursor else { throw NTLMWireError.malformedTargetInfo }
            if id == 0 {
                guard length == 0, cursor == bytes.count else { throw NTLMWireError.malformedTargetInfo }
                self.pairs = pairs
                return
            }
            guard seen.insert(id).inserted else { throw NTLMWireError.malformedTargetInfo }
            let value = bytes.data.subdata(in: cursor..<(cursor + length))
            switch id {
            case 1...5, 9:
                _ = try NTLMServerChallenge.decodeName(value)
            case 6: guard length == 4 else { throw NTLMWireError.malformedTargetInfo }
            case 7: guard length == 8 else { throw NTLMWireError.malformedTargetInfo }
            case 8: guard length == 48 else { throw NTLMWireError.malformedTargetInfo }
            case 10: guard length == 16 else { throw NTLMWireError.malformedTargetInfo }
            default: throw NTLMWireError.malformedTargetInfo
            }
            pairs.append(Pair(id: id, value: value))
            cursor += length
        }
        throw NTLMWireError.malformedTargetInfo
    }

    var timestamp: UInt64? {
        pairs.first(where: { $0.id == 7 }).map { WireReader($0.value).le(0) }
    }

    func requiringMIC() throws -> Data {
        let flags = pairs.first(where: { $0.id == 6 }).map {
            WireReader($0.value).le(0, as: UInt32.self)
        } ?? 0
        // This profile cannot honor constrained authentication, an untrusted
        // target SPN, SingleHost, or an actual channel binding.
        guard flags & ~UInt32(2) == 0,
              !pairs.contains(where: {
                  $0.id == 8 || ($0.id == 10 && $0.value.contains(where: { $0 != 0 }))
              })
        else { throw NTLMWireError.unsupportedFlags }
        var encoded = WireWriter(data: Data())
        for pair in pairs where pair.id != 6 {
            encoded.put(pair.id)
            encoded.put(UInt16(pair.value.count))
            encoded.data.append(pair.value)
        }
        encoded.put(UInt16(6))
        encoded.put(UInt16(4))
        encoded.put(flags | 2)
        encoded.put(UInt32(0))
        guard encoded.data.count <= Self.maximumLength else { throw NTLMWireError.malformedTargetInfo }
        return encoded.data
    }
}
