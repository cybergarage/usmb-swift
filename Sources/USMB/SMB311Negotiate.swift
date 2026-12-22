// SPDX-License-Identifier: Apache-2.0
#if canImport(CryptoKit)
import CryptoKit
import Foundation

enum SMB311NegotiateError: Error, Equatable {
    case invalidSalt, malformedContext, duplicateContext(UInt16), missingContext(UInt16)
    case unsupportedSelection(context: UInt16, algorithm: UInt16)
}

/// Explicit internal wire-only signing profiles. The caller selects exactly one;
/// no automatic retry or fallback is permitted. CMAC is not implemented yet.
enum SMB311SigningProfile: UInt16, Sendable {
    case aes128CMAC = 1
    case aes128GMAC = 2
}

/// Strict internal 3.1.1 profile. The chosen algorithms are identifiers only;
/// this codec neither authenticates nor encrypts any SMB operation.
struct SMB311NegotiateRequest: Sendable {
    static let dialect: UInt16 = 0x0311
    static let preauth: UInt16 = 1
    static let encryption: UInt16 = 2
    static let signing: UInt16 = 8
    static let sha512: UInt16 = 1
    static let aes128GCM: UInt16 = 2
    static let aes128GMAC: UInt16 = 2
    static let maximumMessageSize = 131_072

    let clientID: UUID
    let messageID: UInt64
    let signingProfile: SMB311SigningProfile
    let packet: Data

    init(clientID: UUID = UUID(), messageID: UInt64 = 0, signingProfile: SMB311SigningProfile = .aes128GMAC) {
        var entropy = SystemRandomNumberGenerator()
        let salt = Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &entropy) })
        self.init(clientID: clientID, messageID: messageID, fixedSizeSalt: salt, signingProfile: signingProfile)
    }

    init(clientID: UUID, messageID: UInt64, salt: Data, signingProfile: SMB311SigningProfile = .aes128GMAC) throws {
        guard salt.count == 32 else { throw SMB311NegotiateError.invalidSalt }
        self.init(clientID: clientID, messageID: messageID, fixedSizeSalt: salt, signingProfile: signingProfile)
    }

    private init(clientID: UUID, messageID: UInt64, fixedSizeSalt: Data, signingProfile: SMB311SigningProfile) {
        self.clientID = clientID
        self.messageID = messageID
        self.signingProfile = signingProfile
        var bytes = WireWriter(data: SMB2Header.negotiateRequest(messageID: messageID))
        bytes.put(UInt16(36)); bytes.put(UInt16(1))
        bytes.put(UInt16(3)); bytes.put(UInt16(0)) // Signing enabled and required.
        bytes.put(UInt32(0x0000_0044)) // Large MTU and encryption capability.
        let id = clientID.uuid
        bytes.data.append(contentsOf: [id.3, id.2, id.1, id.0, id.5, id.4, id.7, id.6,
                                      id.8, id.9, id.10, id.11, id.12, id.13, id.14, id.15])
        bytes.put(UInt32(104)); bytes.put(UInt16(3)); bytes.put(UInt16(0))
        bytes.put(Self.dialect)
        func context(_ type: UInt16, _ body: Data) {
            bytes.data.append(Data(repeating: 0, count: (8 - bytes.data.count % 8) % 8))
            bytes.put(type); bytes.put(UInt16(body.count)); bytes.put(UInt32(0))
            bytes.data.append(body)
        }
        var hashes = WireWriter()
        hashes.put(UInt16(1)); hashes.put(UInt16(32)); hashes.put(Self.sha512)
        hashes.data.append(fixedSizeSalt)
        context(Self.preauth, hashes.data)
        var ciphers = WireWriter()
        ciphers.put(UInt16(1)); ciphers.put(Self.aes128GCM)
        context(Self.encryption, ciphers.data)
        var signing = WireWriter()
        signing.put(UInt16(1)); signing.put(signingProfile.rawValue)
        context(Self.signing, signing.data)
        packet = bytes.data
    }
}

struct SMB311Negotiation: Sendable {
    typealias Profile = SMB311NegotiateRequest
    let securityMode: SMB2SecurityMode
    let capabilities: SMB2Capabilities
    let serverID: UUID
    let maxTransactionSize: UInt32
    let maxReadSize: UInt32
    let maxWriteSize: UInt32
    let creditsGranted: UInt16
    let securityBlob: Data
    let preauthenticationHash: Data
    let signingProfile: SMB311SigningProfile
    let explicitSigningSelection: Bool

    init(decoding packet: Data, request: Profile) throws {
        guard packet.count <= Profile.maximumMessageSize else { throw USMBError.malformedNegotiate }
        let header = try SMB2Header(decoding: packet)
        guard header.command == .negotiate, header.messageID == request.messageID,
              header.flags == 1, header.nextCommand == 0, header.treeID == 0, header.sessionID == 0
        else { throw USMBError.correlationMismatch }
        guard header.status == .success else { throw USMBError.serverStatus(header.status) }
        let bytes = WireReader(packet)
        guard bytes.count >= 128, bytes.le(64, as: UInt16.self) == 65, header.credits > 0
        else { throw USMBError.malformedNegotiate }
        let dialect = bytes.le(68, as: UInt16.self)
        guard dialect == Profile.dialect else { throw USMBError.unsupportedDialect(dialect) }
        let mode = SMB2SecurityMode(rawValue: bytes.le(66))
        guard mode.contains(.signingEnabled), mode.subtracting([.signingEnabled, .signingRequired]).isEmpty
        else { throw USMBError.malformedNegotiate }
        securityMode = mode
        let id = Array(bytes.data[72..<88])
        serverID = UUID(uuid: (id[3], id[2], id[1], id[0], id[5], id[4], id[7], id[6],
                               id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15]))
        capabilities = SMB2Capabilities(rawValue: bytes.le(88))
        maxTransactionSize = bytes.le(92)
        maxReadSize = bytes.le(96)
        maxWriteSize = bytes.le(100)
        creditsGranted = header.credits
        guard maxTransactionSize > 0, maxReadSize > 0, maxWriteSize > 0 else { throw USMBError.malformedNegotiate }

        let contexts = Int(bytes.le(70, as: UInt16.self))
        let offset = Int(bytes.le(124, as: UInt32.self))
        let securityStart = Int(bytes.le(120, as: UInt16.self))
        let securityLength = Int(bytes.le(122, as: UInt16.self))
        guard (1...32).contains(contexts), offset >= 128, offset.isMultiple(of: 8), offset <= bytes.count - 8
        else { throw SMB311NegotiateError.malformedContext }
        if securityLength == 0 {
            securityBlob = Data()
        } else {
            guard securityStart >= 128, securityStart <= offset, securityLength <= offset - securityStart
            else { throw SMB311NegotiateError.malformedContext }
            securityBlob = bytes.data.subdata(in: securityStart..<(securityStart + securityLength))
        }
        var seen = Set<UInt16>()
        var cursor = offset
        for index in 0..<contexts {
            guard bytes.count - cursor >= 8 else { throw SMB311NegotiateError.malformedContext }
            let type = bytes.le(cursor, as: UInt16.self)
            let length = Int(bytes.le(cursor + 2, as: UInt16.self))
            let start = cursor + 8
            guard length <= bytes.count - start else { throw SMB311NegotiateError.malformedContext }
            switch type {
            case Profile.preauth, Profile.encryption, Profile.signing:
                guard seen.insert(type).inserted else { throw SMB311NegotiateError.duplicateContext(type) }
                if type == Profile.preauth {
                    guard length >= 6, bytes.le(start, as: UInt16.self) == 1,
                          Int(bytes.le(start + 2, as: UInt16.self)) == length - 6
                    else { throw SMB311NegotiateError.malformedContext }
                    try Self.require(bytes.le(start + 4), equals: Profile.sha512, context: type)
                } else {
                    guard length == 4, bytes.le(start, as: UInt16.self) == 1
                    else { throw SMB311NegotiateError.malformedContext }
                    try Self.require(bytes.le(start + 2),
                                     equals: type == Profile.encryption ? Profile.aes128GCM : request.signingProfile.rawValue,
                                     context: type)
                }
            default:
                // MS-SMB2 §3.2.5.2 ignores unrecognized contexts. They confer no
                // capabilities here, but remain in the hashed wire transcript.
                break
            }
            let end = start + length
            cursor = index == contexts - 1 ? end : (end + 7) & ~7
            guard cursor <= bytes.count else { throw SMB311NegotiateError.malformedContext }
        }
        guard bytes.count - cursor < 8 else { throw SMB311NegotiateError.malformedContext }
        for required in [Profile.preauth, Profile.encryption] where !seen.contains(required) {
            throw SMB311NegotiateError.missingContext(required)
        }

        explicitSigningSelection = seen.contains(Profile.signing)
        // If no signing context is returned, MS-SMB2 §3.1.4.1 uses AES-CMAC.
        // Accept that protocol default only when the caller explicitly offered
        // CMAC as the sole profile. A GMAC request must still fail closed.
        guard explicitSigningSelection || request.signingProfile == .aes128CMAC
        else { throw SMB311NegotiateError.missingContext(Profile.signing) }
        signingProfile = request.signingProfile

        // MS-SMB2 §3.2.5.2: zero seed, then the exact serialized SMB messages.
        // Direct TCP length prefixes are not included.
        let requestHash = SHA512.hash(data: Data(repeating: 0, count: 64) + request.packet)
        preauthenticationHash = Data(SHA512.hash(data: Data(requestHash) + packet))
    }

    private static func require(_ algorithm: UInt16, equals expected: UInt16, context: UInt16) throws {
        guard algorithm == expected else { throw SMB311NegotiateError.unsupportedSelection(context: context, algorithm: algorithm) }
    }
}

enum SMB311Negotiator {
    // Probe only: consuming and closing the transport prevents accidental use
    // as a signed/encrypted session before SMB3 authentication exists.
    static func probe(over transport: any SMB2Transport, signingProfile: SMB311SigningProfile = .aes128GMAC) async throws -> SMB311Negotiation {
        do {
            try Task.checkCancellation()
            let request = SMB311NegotiateRequest(signingProfile: signingProfile)
            let packet = try await transport.exchange(request.packet)
            try Task.checkCancellation()
            let result = try SMB311Negotiation(decoding: packet, request: request)
            await transport.close()
            return result
        } catch {
            await transport.close()
            throw error
        }
    }
}
#endif
