// SPDX-License-Identifier: Apache-2.0
#if canImport(CryptoKit)
import Foundation

/// Supplied directly by the caller for one connection; never persisted or logged.
struct ExplicitNTLMCredentials: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    let user: String
    let domain: String
    fileprivate let password: String

    init(user: String, domain: String, password: String) throws {
        try NTLMv2.validate(user: user, domain: domain, password: password)
        self.user = user; self.domain = domain; self.password = password
    }

    var description: String { "ExplicitNTLMCredentials(<redacted>)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: [:]) }
}

struct ExplicitNTLMEndpoint: Sendable {
    enum Trust: Sendable {
        /// Caller controls or otherwise trusts this exact host, port and share.
        case callerTrustsThisEndpoint
        /// NTLM alone cannot satisfy independent server-identity verification.
        case requireIndependentServerIdentity
    }
    let path: SMB2SharePath
    let port: UInt16

    init(host: String, port: UInt16, share: String, trust: Trust) throws {
        guard case .callerTrustsThisEndpoint = trust else { throw ExplicitNTLMError.unsupportedTrust }
        guard port > 0 else { throw ExplicitNTLMError.invalidPort }
        path = try SMB2SharePath(server: host, share: share)
        self.port = port
    }
}

enum ExplicitNTLMError: Error, Equatable {
    case unexpectedToken, wrongState, invalidTimestamp, unsupportedTrust, invalidPort, wrongShare
    case spnegoOffer(SPNEGOError), spnegoChallenge(SPNEGOError), spnegoCompletion(SPNEGOError)
}

/// This mechanism confirms receipt of an NTLM context, not independent peer
/// identity. Only the explicit endpoint entry point is authorized to use it.
actor ExplicitNTLMProvider: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    nonisolated var description: String { "ExplicitNTLMProvider(<redacted>)" }
    nonisolated var debugDescription: String { description }
    nonisolated var customMirror: Mirror { Mirror(self, children: [:]) }
    private enum State {
        case initial(ExplicitNTLMCredentials)
        case challenge(ExplicitNTLMCredentials, Data)
        case completion(Data)
        case afterMIC(Data)
        case completed(Data)
        case closed
    }

    private var state: State

    init(credentials: ExplicitNTLMCredentials) { state = .initial(credentials) }

    func step(serverToken: Data?) async throws -> Data? {
        do { return try consume(serverToken: serverToken) }
        catch {
            state = .closed
            throw error
        }
    }

    private func consume(serverToken: Data?) throws -> Data? {
        try Task.checkCancellation()
        guard let serverToken, !serverToken.isEmpty else { throw ExplicitNTLMError.unexpectedToken }
        switch state {
        case .initial(let credentials):
            do { try SPNEGO.requireNTLM(inOffer: serverToken) }
            catch let error as SPNEGOError { throw ExplicitNTLMError.spnegoOffer(error) }
            let negotiate = NTLMNegotiateMessage.encode()
            state = .challenge(credentials, negotiate)
            return try SPNEGO.initial(mechanismToken: negotiate)
        case .challenge(let credentials, let negotiate):
            // Consume the challenge at most once, even if encoding fails.
            state = .closed
            let challenge: NTLMServerChallenge
            do { challenge = try NTLMServerChallenge(decoding: SPNEGO.challenge(from: serverToken)) }
            catch let error as SPNEGOError { throw ExplicitNTLMError.spnegoChallenge(error) }
            var random = SystemRandomNumberGenerator()
            var nonce: Data
            repeat {
                nonce = Data((0..<8).map { _ in UInt8.random(in: 0...255, using: &random) })
            } while nonce.allSatisfy({ $0 == 0 })
            let ticks = (Date().timeIntervalSince1970 + 11_644_473_600) * 10_000_000
            guard let timestamp = UInt64(exactly: ticks.rounded(.down)) else { throw ExplicitNTLMError.invalidTimestamp }
            let response = try NTLMAuthenticateMessage.encode(
                negotiate: negotiate, challenge: challenge, user: credentials.user, domain: credentials.domain,
                password: credentials.password, clientChallenge: nonce, timestamp: timestamp)
            let result = try SPNEGO.response(mechanismToken: response.token)
            state = .completion(response.sessionBaseKey)
            return result
        case .completion(let base):
            state = .closed
            do {
                try SPNEGO.requireComplete(serverToken)
                state = .completed(base)
                return nil
            } catch SPNEGOError.malformedToken {
                let mic = try SPNEGO.acceptIncompleteMIC(serverToken)
                try NTLMMechListMIC.requireServerMIC(mic, exportedKey: base)
                state = .afterMIC(base)
                return try SPNEGO.micResponse(NTLMMechListMIC.clientResponse(base))
            }
        case .afterMIC(let base):
            state = .closed
            do { try SPNEGO.requireComplete(serverToken) }
            catch let error as SPNEGOError { throw ExplicitNTLMError.spnegoCompletion(error) }
            state = .completed(base)
            return nil
        case .completed, .closed:
            throw ExplicitNTLMError.wrongState
        }
    }

    func completedSigningKey() async throws -> SMB21SigningKey {
        try SMB21SigningKey(completedSessionKey())
    }

    func completedSessionKey() throws -> Data {
        try Task.checkCancellation()
        guard case .completed(let key) = state else { throw ExplicitNTLMError.wrongState }
        return key
    }

    func discard() async { state = .closed }
}

#endif
