// SPDX-License-Identifier: Apache-2.0
import Foundation
import Testing
@testable import USMB

private func hex(_ str: String) -> Data {
    let bytes = Array(str.utf8)
    return Data(stride(from: 0, to: bytes.count, by: 2).map {
        UInt8(String(decoding: bytes[$0..<$0 + 2], as: UTF8.self), radix: 16)!
    })
}

@Test func msNLMPNTLMv2Response() throws {
    // MS-NLMP 4.2.4.1.2 and 4.2.4.2.2, public synthetic inputs.
    let targetInfo = hex("02000c0044006f006d00610069006e0001000c0053006500720076006500720000000000")
    let response = try NTLMv2.compute(user: "User", domain: "Domain", password: "Password",
                                      serverChallenge: hex("0123456789abcdef"),
                                      clientChallenge: hex("aaaaaaaaaaaaaaaa"),
                                      timestamp: 0, targetInfo: targetInfo)
    #expect(response.ntChallengeResponse.prefix(16) == hex("68cd0ab851e51c96aabc927bebef6a1c"))
    #expect(response.ntChallengeResponse.dropFirst(16) == hex("01010000000000000000000000000000aaaaaaaaaaaaaaaa00000000") + targetInfo + hex("00000000"))
    #expect(response.lmChallengeResponse == hex("86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"))
    #expect(response.sessionBaseKey == hex("8de40ccadbc14a82f15cb0ad0de95ca3"))
}

@Test func ntlmv2TimestampAndUnicodeInputs() throws {
    let targetInfo = hex("07000800080706050403020100000000")
    func response(_ password: String) throws -> NTLMv2.Response {
        try NTLMv2.compute(user: "Account", domain: "東京", password: password,
                          serverChallenge: Data(repeating: 1, count: 8),
                          clientChallenge: Data(repeating: 2, count: 8),
                          timestamp: 0, targetInfo: targetInfo)
    }
    let actual = try response("仮🌙e\u{301}")
    let differentEncoding = try response("仮🌙é")
    #expect(actual.ntChallengeResponse[24..<32] == hex("0807060504030201"))
    #expect(actual.lmChallengeResponse == Data(repeating: 0, count: 24))
    #expect(actual.sessionBaseKey != differentEncoding.sessionBaseKey)
}

@Test func ntlmv2RejectsMalformedOrOutOfScopeInputs() {
    func compute(user: String = "Test", password: String = "Synthetic",
                 serverChallenge: Data = Data(repeating: 0, count: 8),
                 targetInfo: Data = Data(repeating: 0, count: 4)) throws -> NTLMv2.Response {
        try NTLMv2.compute(user: user, domain: "", password: password,
                          serverChallenge: serverChallenge, clientChallenge: Data(repeating: 0, count: 8),
                          timestamp: 0, targetInfo: targetInfo)
    }
    #expect(throws: NTLMv2.InputError.invalidIdentity) { try compute(user: "ß") }
    #expect(throws: NTLMv2.InputError.invalidPassword) { try compute(password: "x\0y") }
    #expect(throws: NTLMv2.InputError.invalidChallenge) { try compute(serverChallenge: Data()) }
    for malformed in ["0100080000000000", "0000000000", "01000000", "070001000100000000",
                      "07000800000000000000000007000800000000000000000000000000"] {
        #expect(throws: NTLMv2.InputError.invalidTargetInfo) { try compute(targetInfo: hex(malformed)) }
    }
    #expect(throws: NTLMv2.InputError.invalidTargetInfo) {
        try compute(targetInfo: Data(repeating: 0, count: 65_488))
    }
}
