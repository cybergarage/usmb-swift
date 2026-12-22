// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation

/// Internal NTLMSSP Type 3 encoder, not a provider. Only the matching Type 1
/// profile is accepted. See MS-NLMP 2.2.1.3, 3.1.5.1.2, 3.3.2 and 3.4.5.
enum NTLMAuthenticateMessage {
    enum EncodingError: Error, Equatable {
        case wrongTranscript, emptyClientChallenge, tokenTooLarge
    }

    struct Result: Sendable {
        let token: Data
        let sessionBaseKey: Data
    }

    static func encode(
        negotiate: Data, challenge: NTLMServerChallenge, user: String, domain: String,
        password: String, clientChallenge: Data, timestamp: UInt64
    ) throws -> Result {
        guard negotiate == NTLMNegotiateMessage.encode() else { throw EncodingError.wrongTranscript }
        guard clientChallenge.count == 8, clientChallenge.contains(where: { $0 != 0 })
        else { throw EncodingError.emptyClientChallenge }

        let targetInfo = try challenge.targetInfo.requiringMIC()
        let response = try NTLMv2.compute(
            user: user, domain: domain, password: password,
            serverChallenge: challenge.challenge, clientChallenge: clientChallenge,
            timestamp: timestamp, targetInfo: targetInfo)
        let flags = challenge.flags.intersection(.offered)
        // Place UTF-16 payloads first, keeping both string offsets even.
        let domainBytes = NTLMv2.utf16LE(domain)
        let userBytes = NTLMv2.utf16LE(user)
        let payloadOffset = 88
        let userOffset = payloadOffset + domainBytes.count
        let lmOffset = userOffset + userBytes.count
        let ntOffset = lmOffset + response.lmChallengeResponse.count
        let endOffset = ntOffset + response.ntChallengeResponse.count
        guard endOffset <= Int(UInt16.max) else { throw EncodingError.tokenTooLarge }
        var writer = WireWriter(data: NTLMNegotiateMessage.signature)
        writer.put(UInt32(3))
        func field(_ size: Int, _ offset: Int) {
            writer.put(UInt16(size))
            writer.put(UInt16(size))
            writer.put(UInt32(offset))
        }
        field(response.lmChallengeResponse.count, lmOffset)
        field(response.ntChallengeResponse.count, ntOffset)
        field(domainBytes.count, payloadOffset)
        field(userBytes.count, userOffset)
        field(0, endOffset) // Workstation omitted.
        field(0, endOffset) // No key exchange in the offered profile.
        writer.put(flags.rawValue)
        writer.put(UInt64(0)) // No Version flag.
        writer.data.append(Data(repeating: 0, count: 16)) // Zero MIC field while hashing.
        writer.data.append(domainBytes)
        writer.data.append(userBytes)
        writer.data.append(response.lmChallengeResponse)
        writer.data.append(response.ntChallengeResponse)

        // Without key exchange, ExportedSessionKey equals SessionBaseKey for NTLMv2.
        let mic = NTLMv2.hmac(key: SymmetricKey(data: response.sessionBaseKey),
                              data: negotiate + challenge.transcript + writer.data)
        writer.data.replaceSubrange(72..<88, with: mic)
        return Result(token: writer.data, sessionBaseKey: response.sessionBaseKey)
    }
}
