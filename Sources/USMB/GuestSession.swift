// SPDX-License-Identifier: Apache-2.0
import Foundation

/// Observed session protection and server-declared type, if any. Unsigned sessions cannot
/// authenticate the peer, sign SMB messages, or encrypt traffic.
public enum SMB21SessionAccess: Sendable, Equatable {
    case signedAuthenticated
    case unsignedGuest
    case unsignedAnonymous
    /// Anonymous request succeeded unsigned; peer did not set guest/null flag.
    case unsignedUnclassified
}

public enum SMB21GuestError: Error, Sendable, Equatable {
    case invalidLocalIPv4, signingRequired, unexpectedAuthentication
}

enum GuestIPv4 {
    /// Canonical literal RFC 1918 or link-local address; IPv4 loopback is
    /// limited to 127.0.0.1 for disposable local fixtures. No DNS/rebinding.
    static func isAllowed(_ text: String) -> Bool {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        let bytes = parts.compactMap { part -> UInt8? in
            guard let n = UInt8(part), String(n) == part else { return nil }
            return n
        }
        guard bytes.count == 4, bytes[3] != 0, bytes[3] != 255 else { return false }
        return bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1])) ||
            (bytes[0] == 192 && bytes[1] == 168) ||
            (bytes[0] == 169 && bytes[1] == 254 && (1...254).contains(bytes[2])) ||
            bytes == [127, 0, 0, 1]
    }
}

/// MS-NLMP 3.3.2 anonymous special case: an empty NT response, one
/// zero LM byte, no user/domain/workstation/session key. No password hash,
/// guest account name, MIC or credential is ever computed or transmitted.
enum NTLMAnonymousMessage {
    private static let offer: UInt32 = 0x2008_0205
    static func negotiate() -> Data {
        var w = WireWriter(data: NTLMNegotiateMessage.signature)
        w.put(UInt32(1)); w.put(offer)
        for _ in 0..<2 { w.put(UInt16(0)); w.put(UInt16(0)); w.put(UInt32(40)) }
        w.put(UInt64(0))
        return w.data
    }

    static func authenticate(challenge: Data) throws -> Data {
        let r = WireReader(challenge)
        guard (48...65_535).contains(r.count), r.data.prefix(8) == NTLMNegotiateMessage.signature,
              r.le(8, as: UInt32.self) == 2 else { throw NTLMWireError.malformedChallenge }
        let flags: UInt32 = r.le(20)
        // Unicode and NTLM required. No sealing, signing, LM/session-key
        // negotiation, datagram, or exchanged key. Other advertised flags
        // are never echoed unless offered.
        guard flags & 0x201 == 0x201, flags & 0x4040_08f0 == 0,
              r.count >= (flags & 0x0200_0000 != 0 ? 56 : 48)
        else { throw NTLMWireError.unsupportedFlags }
        let minimum = flags & 0x0200_0000 != 0 ? 56 : 48
        var ranges = [Range<Int>]()
        for field in [12, 40] {
            let length = Int(r.le(field, as: UInt16.self))
            if length == 0 { continue }
            let offset = Int(r.le(field + 4, as: UInt32.self))
            guard offset >= minimum, offset <= r.count, length <= r.count - offset,
                  !ranges.contains(where: { $0.overlaps(offset..<(offset + length)) })
            else { throw NTLMWireError.malformedChallenge }
            ranges.append(offset..<(offset + length))
        }
        guard r.data[24..<32].contains(where: { $0 != 0 }) else { throw NTLMWireError.malformedChallenge }
        var w = WireWriter(data: NTLMNegotiateMessage.signature)
        w.put(UInt32(3))
        w.put(UInt16(1)); w.put(UInt16(1)); w.put(UInt32(72))
        for _ in 0..<5 { w.put(UInt16(0)); w.put(UInt16(0)); w.put(UInt32(0)) }
        w.put((flags & offer) | UInt32(0x800))
        w.put(UInt64(0)); w.put(UInt8(0))
        return w.data
    }
}

#if canImport(CryptoKit)
/// Internal option selected exactly once at fresh session establishment.
/// All codecs retain their existing correlation, bounds and read-only checks.
protocol SMB21WireProtection: Sendable {
    var responseFlags: UInt32 { get }
    func sign(_ packet: Data) throws -> Data
    func verify(_ packet: Data) throws
}

extension SMB21SigningKey: SMB21WireProtection {
    var responseFlags: UInt32 { 9 }
}

/// This is deliberately not a signing key and cannot masquerade as one.
/// Only accept zero signatures on unsigned, correlated wire replies.
struct SMB21GuestWireProtection: SMB21WireProtection {
    let responseFlags: UInt32 = 1

    func sign(_ packet: Data) throws -> Data {
        let h = try SMB2Header(decoding: packet)
        guard h.flags == 0, h.nextCommand == 0, h.sessionID != 0,
              [.treeConnect, .treeDisconnect, .create, .read, .close, .queryDirectory, .ioctl, .logoff].contains(h.command),
              packet.count <= DirectTCP.defaultMaximumPayload,
              Data(packet)[48..<64].allSatisfy({ $0 == 0 }) else { throw USMBError.invalidSignature }
        return packet
    }

    func verify(_ packet: Data) throws {
        let h = try SMB2Header(decoding: packet)
        guard h.flags == 1 || h.flags == 3, h.nextCommand == 0, h.sessionID != 0,
              packet.count <= DirectTCP.defaultMaximumPayload,
              Data(packet)[48..<64].allSatisfy({ $0 == 0 }) else { throw USMBError.invalidSignature }
    }
}
#endif
