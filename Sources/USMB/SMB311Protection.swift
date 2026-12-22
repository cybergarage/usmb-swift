// SPDX-License-Identifier: Apache-2.0
#if canImport(CryptoKit)
import CryptoKit
import Foundation

enum SMB311ProtectionError: Error, Equatable {
    case invalidKeyInput, invalidFrame, wrongSession, invalidMessage, badTag
    case replay, busy, noRequest, exhausted, closed
}

/// MS-SMB2 3.1.4.2 and 3.2.5.3: AES-128 suite only.
struct SMB311TrafficKeys: Sendable {
    let signing: SymmetricKey
    let clientToServer: SymmetricKey
    let serverToClient: SymmetricKey

    init(sessionKey: Data, sessionPreauthenticationHash: Data) throws {
        guard sessionKey.count == 16, sessionPreauthenticationHash.count == 64 else {
            throw SMB311ProtectionError.invalidKeyInput
        }
        let key = SymmetricKey(data: sessionKey)
        func derive(_ label: String) -> SymmetricKey {
            // Counter r=32; MS-SMB2 passes a NUL-terminated label, followed by
            // the SP800-108 label/context separator and the BE output size in bits.
            let input = Data([0, 0, 0, 1]) + Data(label.utf8) + Data([0, 0])
                + sessionPreauthenticationHash + Data([0, 0, 0, 128])
            return SymmetricKey(data: Data(HMAC<SHA256>.authenticationCode(for: input, using: key).prefix(16)))
        }
        signing = derive("SMBSigningKey")
        clientToServer = derive("SMBC2SCipherKey")
        serverToClient = derive("SMBS2CCipherKey")
    }
}

/// Produced only after AEAD and request/session verification, not by parsing
/// raw or signed-only bytes.
struct SMB311AuthenticatedReply: Sendable {
    let packet: Data
    fileprivate init(_ packet: Data) { self.packet = packet }
}

/// Internal client-side protection for a single synchronous request in flight.
/// An instance must own its keys exclusively for the lifetime of one session;
/// it is not wired to a real session or negotiated default yet.
actor SMB311Protection {
    enum Mode: Sendable { case signed, encrypted }

    private struct Pending {
        let command: SMB2Command
        let messageID: UInt64
        let mode: Mode
    }

    private static let transformSize = 52
    private static let maxMessages = 65_536
    private let keys: SMB311TrafficKeys
    private let sessionID: UInt64
    private let noncePrefix: Data
    private let maximumPacketSize: Int
    private var outgoingCount = 0
    private var lastSent: UInt64?
    private var receivedNonces = Set<Data>()
    private var pending: Pending?
    private var closed = false

    init(keys: SMB311TrafficKeys, sessionID: UInt64,
         maximumPacketSize: Int = 1_048_576, noncePrefix: Data? = nil) throws {
        guard sessionID > 0, (64...0xff_ff_cb).contains(maximumPacketSize),
              noncePrefix.map({ $0.count == 4 }) ?? true
        else { throw SMB311ProtectionError.invalidFrame }
        self.keys = keys
        self.sessionID = sessionID
        self.maximumPacketSize = maximumPacketSize
        var random = SystemRandomNumberGenerator()
        self.noncePrefix = noncePrefix ?? Data((0..<4).map { _ in
            UInt8.random(in: .min ... .max, using: &random)
        })
    }

    func protectRequest(_ packet: Data, mode: Mode) throws -> Data {
        guard !closed else { throw SMB311ProtectionError.closed }
        guard pending == nil else { throw SMB311ProtectionError.busy }
        let header = try checkedHeader(packet, response: false, signed: false)
        guard lastSent.map({ header.messageID > $0 }) ?? true
        else { throw SMB311ProtectionError.replay }
        guard outgoingCount < Self.maxMessages else {
            closed = true
            throw SMB311ProtectionError.exhausted
        }
        outgoingCount += 1
        lastSent = header.messageID
        do {
            let result: Data
            switch mode {
            case .signed:
                var canonical = Data(packet)
                canonical[16] |= 8
                canonical.resetBytes(in: 48..<64)
                let nonce = try Self.signingNonce(messageID: header.messageID, response: false)
                let tag = try AES.GCM.seal(Data(), using: keys.signing, nonce: nonce,
                                           authenticating: canonical).tag
                canonical.replaceSubrange(48..<64, with: tag)
                result = canonical
            case .encrypted:
                var nonce = WireWriter(data: noncePrefix)
                nonce.put(UInt64(outgoingCount))
                result = try seal(packet, nonce: nonce.data)
            }
            pending = Pending(command: header.command, messageID: header.messageID, mode: mode)
            return result
        } catch {
            closed = true
            throw error
        }
    }

    func verifyEncryptedReply(_ packet: Data) throws -> SMB311AuthenticatedReply {
        guard !closed else { throw SMB311ProtectionError.closed }
        guard let pending else { throw SMB311ProtectionError.noRequest }
        guard case .encrypted = pending.mode else { throw SMB311ProtectionError.invalidMessage }
        return SMB311AuthenticatedReply(try verifyReply(packet))
    }

    /// No plaintext or packet is returned before authentication and exact
    /// request/session correlation. Invalid replies irreversibly close the context.
    func verifyReply(_ packet: Data) throws -> Data {
        guard !closed else { throw SMB311ProtectionError.closed }
        guard let pending else { throw SMB311ProtectionError.noRequest }
        do {
            let plaintext: Data
            let nonce: Data?
            switch pending.mode {
            case .signed:
                let header = try checkedHeader(packet, response: true, signed: true)
                guard header.messageID == pending.messageID, header.command == pending.command
                else { throw SMB311ProtectionError.invalidMessage }
                var canonical = Data(packet)
                let tag = canonical.subdata(in: 48..<64)
                canonical.resetBytes(in: 48..<64)
                let gmacNonce = try Self.signingNonce(messageID: header.messageID, response: true)
                let box = try AES.GCM.SealedBox(nonce: gmacNonce, ciphertext: Data(), tag: tag)
                do { _ = try AES.GCM.open(box, using: keys.signing, authenticating: canonical) }
                catch { throw SMB311ProtectionError.badTag }
                plaintext = packet
                nonce = nil
            case .encrypted:
                let opened = try open(packet)
                let inner = try checkedHeader(opened.plaintext, response: true, signed: false)
                guard inner.messageID == pending.messageID, inner.command == pending.command
                else { throw SMB311ProtectionError.invalidMessage }
                plaintext = opened.plaintext
                nonce = opened.nonce
            }
            if let nonce { receivedNonces.insert(nonce) }
            self.pending = nil
            return plaintext
        } catch {
            self.pending = nil
            closed = true
            throw error
        }
    }

    private func checkedHeader(_ packet: Data, response: Bool, signed: Bool) throws -> SMB2Header {
        guard (64...maximumPacketSize).contains(packet.count) else { throw SMB311ProtectionError.invalidFrame }
        let header = try SMB2Header(decoding: packet)
        guard header.sessionID == sessionID else { throw SMB311ProtectionError.wrongSession }
        let flags: UInt32 = (response ? 1 : 0) | (signed ? 8 : 0)
        guard header.flags == flags, header.nextCommand == 0,
              header.status != .pending, header.status != .moreProcessingRequired,
              response || header.status == .success,
              ![.cancel, .oplockBreak, .negotiate, .sessionSetup].contains(header.command)
        else { throw SMB311ProtectionError.invalidMessage }
        if !signed {
            guard packet.dropFirst(48).prefix(16).allSatisfy({ $0 == 0 })
            else { throw SMB311ProtectionError.invalidMessage }
        }
        return header
    }

    private static func signingNonce(messageID: UInt64, response: Bool) throws -> AES.GCM.Nonce {
        // MS-SMB2 3.1.4.1: direction in bit zero of the LE suffix.
        // CANCEL and async / repeated completions are deliberately unavailable.
        var bytes = WireWriter()
        bytes.put(messageID)
        bytes.put(UInt32(response ? 1 : 0))
        return try AES.GCM.Nonce(data: bytes.data)
    }

    private func seal(_ packet: Data, nonce: Data) throws -> Data {
        var aad = WireWriter(data: nonce)
        aad.put(UInt32(0))
        aad.put(UInt32(packet.count)); aad.put(UInt16(0)); aad.put(UInt16(1)); aad.put(sessionID)
        let gcmNonce = try AES.GCM.Nonce(data: nonce)
        let box = try AES.GCM.seal(packet, using: keys.clientToServer, nonce: gcmNonce, authenticating: aad.data)
        var wire = WireWriter()
        wire.put(UInt32(0x424d_53fd))
        wire.data.append(box.tag)
        wire.data.append(aad.data)
        wire.data.append(box.ciphertext)
        return wire.data
    }

    private func open(_ packet: Data) throws -> (plaintext: Data, nonce: Data) {
        let size = Self.transformSize
        guard (size + 64...size + maximumPacketSize).contains(packet.count)
        else { throw SMB311ProtectionError.invalidFrame }
        let wire = WireReader(packet)
        guard wire.le(0, as: UInt32.self) == 0x424d_53fd,
              wire.le(32, as: UInt32.self) == 0, wire.le(40, as: UInt16.self) == 0,
              wire.le(42, as: UInt16.self) == 1, Int(wire.le(36, as: UInt32.self)) == wire.count - size
        else { throw SMB311ProtectionError.invalidFrame }
        guard wire.le(44, as: UInt64.self) == sessionID else { throw SMB311ProtectionError.wrongSession }
        let nonce = wire.data.subdata(in: 20..<32)
        guard !receivedNonces.contains(nonce) else { throw SMB311ProtectionError.replay }
        let sealed = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
            ciphertext: wire.data.dropFirst(size), tag: wire.data.subdata(in: 4..<20))
        do {
            return (try AES.GCM.open(sealed, using: keys.serverToClient,
                                     authenticating: wire.data.subdata(in: 20..<size)), nonce)
        } catch { throw SMB311ProtectionError.badTag }
    }
}
#endif
