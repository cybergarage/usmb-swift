#if canImport(CryptoKit)
import Foundation

/// A validated SMB 2.1 session over one transport. Only signed LOGOFF is
/// currently exposed; share and file operations are not yet implemented.
public actor SMB21SignedSession {
    public nonisolated let negotiation: SMB2Negotiation
    public nonisolated let sessionID: UInt64
    private let transport: any SMB2Transport
    private let key: SMB21SigningKey
    private let nextMessageID: UInt64
    private let remainingCredits: Int
    private enum State: Equatable, Sendable { case open, loggingOff, closed }
    private var state = State.open

    private init(negotiation: SMB2Negotiation, sessionID: UInt64, transport: any SMB2Transport,
                 key: SMB21SigningKey, nextMessageID: UInt64, remainingCredits: Int) {
        self.negotiation = negotiation
        self.sessionID = sessionID
        self.transport = transport
        self.key = key
        self.nextMessageID = nextMessageID
        self.remainingCredits = remainingCredits
    }

    deinit {
        guard state != .closed else { return }
        let transport = self.transport
        Task { await transport.close() }
    }

    /// Consumes the fresh transport and provider. The provider must already
    /// be bound to the caller's intended server and must finish peer
    /// authentication before returning a key. No default mechanism is used.
    /// The mechanism must cooperate with cancellation and enforce its own
    /// deadlines. Network transport deadlines apply per wire exchange.
    public static func establish(over transport: any SMB2Transport,
                                 authenticatingWith provider: any SMB2AuthenticationProvider,
                                 clientID: UUID = UUID()) async throws -> SMB21SignedSession {
        var discarded = false
        do {
            try Task.checkCancellation()
            let packet = try await transport.exchange(SMB2NegotiateRequest(clientID: clientID).encode())
            try Task.checkCancellation()
            let negotiated = try SMB2Negotiation(decoding: packet, messageID: 0)
            var token = try await provider.step(serverToken: negotiated.securityBlob.isEmpty ? nil : negotiated.securityBlob)
            var credits = Int(negotiated.creditsGranted)
            var sessionID: UInt64 = 0
            for messageID in UInt64(1)...8 {
                try Task.checkCancellation()
                guard let outgoing = token else { throw USMBError.authenticationIncomplete }
                guard credits > 0 else { throw USMBError.creditExhausted }
                let request = try SMB2SessionSetupRequest(
                    messageID: messageID, sessionID: sessionID, token: outgoing,
                    supportsMultiCredit: negotiated.capabilities.contains(.largeMTU))
                let rawReply = try await transport.exchange(request.encode())
                try Task.checkCancellation()
                let reply = try SMB2SessionSetupReply(decoding: rawReply, request: request)
                sessionID = reply.header.sessionID
                credits = credits - 1 + Int(reply.header.credits)

                switch reply.header.status {
                case .moreProcessingRequired:
                    // No established signing key exists yet. Accept only the
                    // standard unsigned challenge, never an unsigned success.
                    guard reply.header.flags == 1 else { throw USMBError.invalidSignature }
                    guard messageID < 8 else { throw USMBError.authenticationRoundLimit }
                    token = try await provider.step(serverToken: reply.token)
                case .success:
                    guard reply.header.flags == 9 else { throw USMBError.invalidSignature }
                    if !reply.token.isEmpty,
                       try await provider.step(serverToken: reply.token) != nil {
                        throw USMBError.authenticationIncomplete
                    }
                    try Task.checkCancellation()
                    let key = try await provider.completedSigningKey()
                    try reply.verifySuccess(using: key)
                    discarded = true
                    await provider.discard()
                    try Task.checkCancellation()
                    return SMB21SignedSession(negotiation: negotiated, sessionID: sessionID,
                                              transport: transport, key: key, nextMessageID: messageID + 1,
                                              remainingCredits: credits)
                default:
                    throw USMBError.serverStatus(reply.header.status)
                }
            }
            throw USMBError.authenticationRoundLimit
        } catch {
            await transport.close()
            if !discarded { await provider.discard() }
            throw error
        }
    }

    /// Send and verify LOGOFF, then close even when the exchange fails.
    public func logoff() async throws {
        switch state {
        case .open: state = .loggingOff
        case .loggingOff: throw USMBError.transportBusy
        case .closed: throw USMBError.transportClosed
        }
        do {
            try Task.checkCancellation()
            guard remainingCredits > 0 else { throw USMBError.creditExhausted }
            var writer = WireWriter(data: SMB2Header.synchronousRequest(
                command: .logoff, messageID: nextMessageID, sessionID: sessionID,
                creditCharge: negotiation.capabilities.contains(.largeMTU) ? 1 : 0))
            writer.put(UInt16(4))
            writer.put(UInt16(0))
            let packet = try await transport.exchange(key.sign(writer.data))
            try Task.checkCancellation()
            guard state == .loggingOff else { throw USMBError.transportClosed }
            let header = try SMB2Header(decoding: packet)
            guard header.command == .logoff, header.messageID == nextMessageID,
                  header.sessionID == sessionID, header.treeID == 0, header.nextCommand == 0
            else { throw USMBError.correlationMismatch }
            guard header.flags == 9 else { throw USMBError.invalidSignature }
            try key.verify(packet)
            guard header.status == .success else { throw USMBError.serverStatus(header.status) }
            let bytes = WireReader(packet)
            guard bytes.count == 68, bytes.le(64, as: UInt16.self) == 4
            else { throw USMBError.malformedLogoff }
        } catch {
            await close()
            throw error
        }
        await close()
    }

    public func close() async {
        guard state != .closed else { return }
        state = .closed
        await transport.close()
    }
}
#endif
