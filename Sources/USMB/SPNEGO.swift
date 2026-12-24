import Foundation

/// Narrow DER/SPNEGO wire profile, RFC 4178 §4 and MS-SPNG §2.2.1.
/// Mechanism advertisement and successful negotiation tokens are untrusted
/// until the authenticated SMB response is verified. No alternate mechanism or
/// unverified mechListMIC fallback is supported.
enum SPNEGOError: Error, Equatable {
    case malformedToken, unsupportedMechanism, unsupportedMIC, rejected
}

enum SPNEGO {
    private static let spnegoOID = Data([0x2b, 0x06, 0x01, 0x05, 0x05, 0x02])
    private static let ntlmOID = Data([0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a])
    private static let maxToken = 65_000
    static var ntlmMechanismList: Data { tlv(0x30, tlv(0x06, ntlmOID)) }

    /// Only offer NTLM, without negotiation flags, MIC or alternate mechanisms.
    static func initial(mechanismToken: Data) throws -> Data {
        try checkMechanismToken(mechanismToken)
        return tlv(0x60, tlv(0x06, spnegoOID) + tlv(0xa0, tlv(0x30,
            tlv(0xa0, ntlmMechanismList) + tlv(0xa2, tlv(0x04, mechanismToken)))))
    }

    /// Include the mechanism-list MIC with the final NTLM token, rather than
    /// requiring another SESSION_SETUP exchange (RFC 4178 section 5(c)).
    static func response(mechanismToken: Data, mic: Data) throws -> Data {
        try checkMechanismToken(mechanismToken)
        guard mic.count == 16 else { throw SPNEGOError.malformedToken }
        return tlv(0xa1, tlv(0x30, tlv(0xa2, tlv(0x04, mechanismToken)) + tlv(0xa3, tlv(0x04, mic))))
    }

    /// Inspect the SMB NEGOTIATE security blob (server-first NegTokenInit2).
    /// Hint and optimistic tokens are never used as credentials or target identity.
    static func requireNTLM(inOffer offer: Data) throws {
        var outer = try Reader(offer)
        var wrapped = try Reader(outer.read(0x60)); try outer.end()
        guard try wrapped.read(0x06) == spnegoOID else { throw SPNEGOError.unsupportedMechanism }
        var choice = try Reader(wrapped.read(0xa0)); try wrapped.end()
        var seq = try Reader(choice.read(0x30)); try choice.end()
        var list = try Reader(try unwrap(0x30, in: seq.read(0xa0)))
        var found = false
        var count = 0
        while !list.finished {
            let oid = try list.read(0x06)
            guard !oid.isEmpty, oid.count <= 64, count < 32 else { throw SPNEGOError.malformedToken }
            found = found || oid == ntlmOID
            count += 1
        }
        // ReqFlags is ignored; an optimistic token is not an NTLM challenge.
        if seq.nextTag == 0xa1 { _ = try unwrap(0x03, in: seq.read(0xa1)) }
        if seq.nextTag == 0xa2 { _ = try unwrap(0x04, in: seq.read(0xa2)) }
        if seq.nextTag == 0xa3 {
            // MS-SPNG NegHints, not RFC 4178's MIC. Never trust the supplied name.
            // An OCTET STRING here would be a MIC we cannot yet verify.
            var field = try Reader(seq.read(0xa3))
            guard field.nextTag == 0x30 else { throw SPNEGOError.unsupportedMIC }
            var hints = try Reader(field.read(0x30)); try field.end()
            if hints.nextTag == 0xa0 { _ = try unwrap(0x1b, in: hints.read(0xa0)) }
            try hints.end()
        }
        if seq.nextTag == 0xa4 { throw SPNEGOError.unsupportedMIC }
        try seq.end()
        guard found else { throw SPNEGOError.unsupportedMechanism }
    }

    static func challenge(from token: Data) throws -> Data {
        var seq = try responseSequence(token)
        let state = try unwrap(0x0a, in: seq.read(0xa0))
        if state == Data([2]) { throw SPNEGOError.rejected }
        if state == Data([3]) { throw SPNEGOError.unsupportedMIC }
        guard state == Data([1]) else { throw SPNEGOError.malformedToken }
        guard try unwrap(0x06, in: seq.read(0xa1)) == ntlmOID else { throw SPNEGOError.unsupportedMechanism }
        let responseToken = try unwrap(0x04, in: seq.read(0xa2))
        try checkMechanismToken(responseToken)
        if seq.nextTag == 0xa3 { throw SPNEGOError.unsupportedMIC }
        try seq.end()
        return responseToken
    }

    /// After supplying our MIC with the last mechanism token, require the
    /// peer MIC in the completed response. The provider validates that MIC,
    /// and the enclosing SMB SESSION_SETUP signature must still verify.
    static func acceptCompleteMIC(_ token: Data) throws -> Data {
        var seq = try responseSequence(token)
        let state = try unwrap(0x0a, in: seq.read(0xa0))
        if state == Data([2]) { throw SPNEGOError.rejected }
        if state == Data([3]) { throw SPNEGOError.unsupportedMIC }
        guard state == Data([0]) else { throw SPNEGOError.malformedToken }
        if seq.nextTag == 0xa1 {
            guard try unwrap(0x06, in: seq.read(0xa1)) == ntlmOID
            else { throw SPNEGOError.unsupportedMechanism }
        }
        let mic = try unwrap(0x04, in: seq.read(0xa3))
        try seq.end()
        guard mic.count == 16 else { throw SPNEGOError.malformedToken }
        return mic
    }

    // No credentials, signing key, or MIC for this explicitly unsigned context.
    static func anonymousResponse(mechanismToken: Data) throws -> Data {
        try checkMechanismToken(mechanismToken)
        return tlv(0xa1, tlv(0x30, tlv(0xa2, tlv(0x04, mechanismToken))))
    }

    static func requireAnonymousComplete(_ token: Data) throws {
        // Some implementations end GSS negotiation without a final token.
        // SMB's exact non-authenticated session flag is still mandatory.
        guard !token.isEmpty else { return }
        var seq = try responseSequence(token)
        let state = try unwrap(0x0a, in: seq.read(0xa0))
        guard state == Data([0]) else { throw SPNEGOError.rejected }
        if seq.nextTag == 0xa1 {
            guard try unwrap(0x06, in: seq.read(0xa1)) == ntlmOID else {
                throw SPNEGOError.unsupportedMechanism
            }
        }
        try seq.end() // No unverified tokens or MIC.
    }

    private static func checkMechanismToken(_ value: Data) throws {
        guard !value.isEmpty, value.count <= maxToken else { throw SPNEGOError.malformedToken }
    }

    private static func responseSequence(_ token: Data) throws -> Reader {
        var choice = try Reader(try unwrap(0xa1, in: token))
        let seq = try Reader(choice.read(0x30)); try choice.end()
        return seq
    }

    private static func unwrap(_ tag: UInt8, in value: Data) throws -> Data {
        var reader = try Reader(value)
        let body = try reader.read(tag); try reader.end()
        return body
    }

    private static func tlv(_ tag: UInt8, _ data: Data) -> Data {
        let n = data.count
        var prefix = Data([tag])
        switch n {
        case 0..<128: prefix.append(UInt8(n))
        case 128..<256: prefix.append(contentsOf: [0x81, UInt8(n)])
        default: prefix.append(contentsOf: [0x82, UInt8(n >> 8), UInt8(truncatingIfNeeded: n)])
        }
        return prefix + data
    }

    /// DER subset: definite and minimally encoded lengths, one-byte tags,
    /// fixed nesting from caller, no indefinite/constructed strings or trailing bytes.
    private struct Reader {
        private let bytes: Data
        private var offset = 0
        init(_ input: Data) throws {
            guard input.count <= 65_535 else { throw SPNEGOError.malformedToken }
            bytes = Data(input)
        }
        var finished: Bool { offset == bytes.count }
        var nextTag: UInt8? { finished ? nil : bytes[offset] }
        mutating func read(_ expected: UInt8) throws -> Data {
            guard bytes.count - offset >= 2, bytes[offset] == expected else { throw SPNEGOError.malformedToken }
            let first = bytes[offset + 1]
            offset += 2
            let length: Int
            if first < 0x80 { length = Int(first) }
            else if first == 0x81, bytes.count - offset >= 1 {
                length = Int(bytes[offset]); offset += 1
                guard length >= 128 else { throw SPNEGOError.malformedToken }
            } else if first == 0x82, bytes.count - offset >= 2 {
                length = Int(bytes[offset]) << 8 | Int(bytes[offset + 1]); offset += 2
                guard length >= 256 else { throw SPNEGOError.malformedToken }
            } else { throw SPNEGOError.malformedToken }
            guard length <= bytes.count - offset else { throw SPNEGOError.malformedToken }
            let value = bytes.subdata(in: offset..<(offset + length)); offset += length
            return value
        }
        func end() throws { guard finished else { throw SPNEGOError.malformedToken } }
    }
}
