import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

/// One SESSION_SETUP token envelope. An authentication provider, not this
/// codec, is responsible for creating and accepting mechanism tokens.
public struct SMB2SessionSetupRequest: Sendable {
    public let messageID: UInt64
    public let sessionID: UInt64
    private let token: Data
    private let supportsMultiCredit: Bool
    private let requireSigning: Bool

    public init(messageID: UInt64, sessionID: UInt64 = 0, token: Data, supportsMultiCredit: Bool = false) throws {
        try self.init(messageID: messageID, sessionID: sessionID, token: token, supportsMultiCredit: supportsMultiCredit, requireSigning: true)
    }

    init(messageID: UInt64, sessionID: UInt64 = 0, token: Data, supportsMultiCredit: Bool = false, requireSigning: Bool) throws {
        guard messageID != 0, !token.isEmpty, token.count <= 65_536 - 88
        else { throw USMBError.malformedSessionSetup }
        self.messageID = messageID
        self.sessionID = sessionID
        self.token = token
        self.supportsMultiCredit = supportsMultiCredit
        self.requireSigning = requireSigning
    }

    public func encode() -> Data {
        var writer = WireWriter(data: SMB2Header.synchronousRequest(
            command: .sessionSetup, messageID: messageID, sessionID: sessionID, creditCharge: supportsMultiCredit ? 1 : 0))
        writer.put(UInt16(25))
        writer.put(UInt8(0)) // No channel binding.
        writer.put(UInt8((requireSigning ? SMB2SecurityMode.signingRequired : .signingEnabled).rawValue))
        writer.put(UInt32(0)) // No DFS.
        writer.put(UInt32(0))
        writer.put(UInt16(88)); writer.put(UInt16(token.count))
        writer.put(UInt64(0)) // No prior session reconnect.
        writer.data.append(token)
        return writer.data
    }
}

/// Structural parse only; both challenge and success tokens are unverified.
/// A signed success must be verified after the provider has accepted the
/// token and obtained the correct key. This is not a session establishment API.
public struct SMB2SessionSetupReply: Sendable {
    public let header: SMB2Header
    public let token: Data
    private let packet: Data
    let sessionFlags: UInt16

    public init(decoding packet: Data, request: SMB2SessionSetupRequest) throws {
        try self.init(decoding: packet, request: request, allowEncryptedSuccess: false)
    }

    init(decoding packet: Data, request: SMB2SessionSetupRequest, allowEncryptedSuccess: Bool, allowGuestSuccess: Bool = false) throws {
        let header = try SMB2Header(decoding: packet)
        // Allow the server-to-client bit and, where present, the signed bit.
        guard header.command == .sessionSetup, header.messageID == request.messageID,
              header.flags == 1 || header.flags == 9, header.nextCommand == 0,
              header.treeID == 0,
              request.sessionID == 0 || header.sessionID == request.sessionID
        else { throw USMBError.correlationMismatch }
        guard header.status == .success || header.status == .moreProcessingRequired
        else { throw USMBError.serverStatus(header.status) }
        let bytes = WireReader(packet)
        guard bytes.count >= 72, bytes.le(64, as: UInt16.self) == 9, header.sessionID != 0,
              bytes.count <= DirectTCP.defaultMaximumPayload
        else { throw USMBError.malformedSessionSetup }
        let flags = bytes.le(66, as: UInt16.self)
        // The public and signed paths reject guest/null/unknown flags. Explicit
        // internal proof/guest paths may accept only their exact final flags.
        guard flags == 0 || (allowEncryptedSuccess && header.status == .success && flags == 4) ||
              (allowGuestSuccess && header.status == .success && (flags == 1 || flags == 2))
        else { throw USMBError.unsupportedSessionFlags(flags) }
        sessionFlags = flags
        let offset = Int(bytes.le(68, as: UInt16.self))
        let length = Int(bytes.le(70, as: UInt16.self))
        if length == 0 {
            guard header.status == .success else { throw USMBError.malformedSessionSetup }
            token = Data()
        } else {
            guard offset >= 72, offset <= bytes.count, length <= bytes.count - offset
            else { throw USMBError.malformedSessionSetup }
            token = bytes.data.subdata(in: offset..<(offset + length))
        }
        self.header = header
        self.packet = packet
    }

    #if canImport(CryptoKit)
    /// Refuse unsigned/forged success, even if its structural fields are valid.
    /// Does not authenticate the mechanism or create a transport/session handle.
    public func verifySuccess(using key: SMB21SigningKey) throws {
        guard header.status == .success, header.flags == 9 else { throw USMBError.invalidSignature }
        try key.verify(packet)
    }
    #endif
}

#if canImport(CryptoKit)
/// The 16-byte SMB 2.1 session signing key supplied by a future mechanism
/// adapter. Does not derive keys, handle credentials, or negotiate algorithms.
public struct SMB21SigningKey: Sendable {
    private let key: SymmetricKey

    public init(_ bytes: Data) throws {
        guard bytes.count == 16 else { throw USMBError.invalidSigningKey }
        key = SymmetricKey(data: bytes)
    }

    /// Sign one complete, non-compound SMB2 message, excluding Direct TCP framing.
    public func sign(_ packet: Data) throws -> Data {
        var unsigned = try canonicalPacket(packet)
        let mac = HMAC<SHA256>.authenticationCode(for: unsigned, using: key)
        unsigned.replaceSubrange(48..<64, with: Array(mac).prefix(16))
        return unsigned
    }

    public func verify(_ packet: Data) throws {
        let header = try SMB2Header(decoding: packet)
        guard header.flags & 8 != 0 else { throw USMBError.invalidSignature }
        let unsigned = try canonicalPacket(packet)
        let received = Data(packet).subdata(in: 48..<64)
        // CryptoKit validates full HMACs. Complete the candidate with the
        // locally computed suffix so its comparison covers the wire prefix.
        var candidate = received
        candidate.append(contentsOf: Array(HMAC<SHA256>.authenticationCode(for: unsigned, using: key)).suffix(16))
        guard HMAC<SHA256>.isValidAuthenticationCode(candidate, authenticating: unsigned, using: key)
        else { throw USMBError.invalidSignature }
    }

    private func canonicalPacket(_ packet: Data) throws -> Data {
        let header = try SMB2Header(decoding: packet)
        guard header.nextCommand == 0, header.sessionID != 0, header.command != .negotiate,
              packet.count <= DirectTCP.defaultMaximumPayload else { throw USMBError.malformedHeader }
        var data = Data(packet)
        data[16] |= 8
        data.replaceSubrange(48..<64, with: Data(repeating: 0, count: 16))
        return data
    }
}

/// Deliberately narrow boundary for a caller-bound mechanism provider. The
/// provider must authenticate the peer and bind tokens to the intended
/// server before exporting a signing key. No default provider is included.
public protocol SMB2AuthenticationProvider: Sendable {
    /// Return the outgoing token, or nil when there is no further token.
    func step(serverToken: Data?) async throws -> Data?
    /// Only available for a completed, mutually authenticated context.
    func completedSigningKey() async throws -> SMB21SigningKey
    /// Destroy mechanism state after a connection attempt, whether successful or not.
    func discard() async
}
#endif
