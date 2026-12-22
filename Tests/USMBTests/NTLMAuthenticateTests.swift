// SPDX-License-Identifier: Apache-2.0
import Foundation
import Testing
@testable import USMB

private let syntheticChallenge = hex(
    "4e544c4d5353500002000000000000003000000015828820010203040506070800000000000000003000300030000000" +
    "01000c0053006500720076006500720002000c0044006f006d00610069006e0007000800080706050403020100000000"
)

private func authenticate(
    _ challenge: Data = syntheticChallenge, negotiate: Data = NTLMNegotiateMessage.encode(),
    nonce: Data = hex("aaaaaaaaaaaaaaaa")
) throws -> NTLMAuthenticateMessage.Result {
    try NTLMAuthenticateMessage.encode(
        negotiate: negotiate, challenge: NTLMServerChallenge(decoding: challenge),
        user: "User", domain: "Domain", password: "Password", clientChallenge: nonce, timestamp: 42)
}

@Test func ntlmAuthenticateWireAndMIC() throws {
    // Independent Python HMAC fixture using the MS-NLMP published synthetic ResponseKeyNT.
    let expected = hex(
        "4e544c4d5353500003000000180018006c00000068006800840000000c000c0058000000080008006400000000000000" +
        "ec00000000000000ec0000001582082000000000000000004b823cfc850ffede18c9276ecf1bf42e44006f006d0061" +
        "0069006e00550073006500720000000000000000000000000000000000000000000000000088554f370c052e3a7af8" +
        "d66c91c9e24f01010000000000000807060504030201aaaaaaaaaaaaaaaa0000000001000c0053006500720076006500" +
        "720002000c0044006f006d00610069006e0007000800080706050403020106000400020000000000000000000000"
    )
    let result = try authenticate()
    #expect(result.token == expected)
    #expect(result.sessionBaseKey == hex("d879d30268394c1543d1d3446228ecde"))
    #expect(result.token[108..<132] == Data(repeating: 0, count: 24))
    var changed = syntheticChallenge
    // The target-info contents and nonce are unchanged; changing a padding byte
    // changes only the transcript MIC, not the NTLMv2 key/response.
    changed.append(1)
    let updated = try authenticate(changed)
    #expect(updated.sessionBaseKey == result.sessionBaseKey)
    #expect(updated.token[72..<88] != result.token[72..<88])
    #expect(updated.token[88...] == result.token[88...])
}

@Test func ntlmAuthenticateRejectsUnsupportedProfile() {
    #expect(throws: NTLMAuthenticateMessage.EncodingError.wrongTranscript) {
        try authenticate(negotiate: Data())
    }
    #expect(throws: NTLMAuthenticateMessage.EncodingError.emptyClientChallenge) {
        try authenticate(nonce: Data(repeating: 0, count: 8))
    }
    for entry in [hex("0600040001000000"), hex("0600040004000000"),
                  hex("0a00100001000000000000000000000000000000")] {
        var challenge = Data(syntheticChallenge.dropLast(4))
        challenge.append(entry)
        challenge.append(Data(repeating: 0, count: 4))
        let size = UInt8(challenge.count - 48)
        challenge[40] = size
        challenge[42] = size
        #expect(throws: NTLMWireError.unsupportedFlags) { try authenticate(challenge) }
    }
}

@Test func ntlmTargetInfoRoundTripAndMICFlag() throws {
    let info = try NTLMTargetInfo(decoding: hex("060004000200000007000800010203040506070800000000"))
    let modified = try NTLMTargetInfo(decoding: info.requiringMIC())
    #expect(modified.timestamp == info.timestamp)
    #expect(modified.pairs.filter { $0.id == 6 }.map(\.value) == [hex("02000000")])
}
