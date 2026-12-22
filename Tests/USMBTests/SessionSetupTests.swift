import Foundation
import XCTest
@testable import USMB

final class SessionSetupTests: XCTestCase {
    func testTokenRequestEncodingVector() throws {
        let request = try SMB2SessionSetupRequest(messageID: 7, sessionID: 17, token: Data([0xa1, 0xb2]))
        XCTAssertEqual(request.encode(), hex("""
            fe534d42 40000000 00000000 01000100
            00000000 00000000 0700000000000000
            00000000 00000000 1100000000000000
            00000000000000000000000000000000
            19000002 00000000 00000000 58000200 0000000000000000 a1b2
            """))
        let multiCredit = try SMB2SessionSetupRequest(messageID: 7, token: Data([1]), supportsMultiCredit: true)
        XCTAssertEqual(multiCredit.encode().subdata(in: 6..<8), Data([1, 0]))
        XCTAssertThrowsError(try SMB2SessionSetupRequest(messageID: 0, token: Data([1])))
        XCTAssertThrowsError(try SMB2SessionSetupRequest(messageID: 7, token: Data()))
        XCTAssertThrowsError(try SMB2SessionSetupRequest(messageID: 7, token: Data(repeating: 1, count: 65_536)))
    }

    func testChallengeMayAssignSessionButContinuationCannotChangeIt() throws {
        let first = try SMB2SessionSetupRequest(messageID: 7, token: Data([1]))
        let continuation = try SMB2SessionSetupRequest(messageID: 7, sessionID: 18, token: Data([1]))
        var challenge = reply()
        challenge.replaceSubrange(8..<12, with: hex("160000c0"))
        let decoded = try SMB2SessionSetupReply(decoding: challenge, request: first)
        XCTAssertEqual(decoded.header.sessionID, 17)
        XCTAssertEqual(decoded.header.status, .moreProcessingRequired)
        XCTAssertEqual(decoded.token, Data([0xa1, 0xb2]))
        XCTAssertThrowsError(try SMB2SessionSetupReply(decoding: challenge, request: continuation)) {
            XCTAssertEqual($0 as? USMBError, .correlationMismatch)
        }
    }

    func testReplyOffsetsStatusAndGuestDowngrade() throws {
        let request = try SMB2SessionSetupRequest(messageID: 7, token: Data([1]))
        for offset: UInt8 in [0, 71, 73, 255] {
            var bad = reply()
            bad[68] = offset
            XCTAssertThrowsError(try SMB2SessionSetupReply(decoding: bad, request: request)) {
                XCTAssertEqual($0 as? USMBError, .malformedSessionSetup)
            }
        }
        for flags: UInt8 in [1, 2, 4] {
            var bad = reply()
            bad[66] = flags
            XCTAssertThrowsError(try SMB2SessionSetupReply(decoding: bad, request: request)) {
                XCTAssertEqual($0 as? USMBError, .unsupportedSessionFlags(UInt16(flags)))
            }
        }
        var denied = reply()
        denied.replaceSubrange(8..<12, with: hex("220000c0"))
        XCTAssertThrowsError(try SMB2SessionSetupReply(decoding: denied.prefix(64), request: request)) {
            XCTAssertEqual($0 as? USMBError, .serverStatus(.accessDenied))
        }
    }

    #if canImport(CryptoKit)
    func testSignedResponseKnownAnswerAndTamperRejection() throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let request = try SMB2SessionSetupRequest(messageID: 7, token: Data([1]))
        let unsigned = reply()
        let signed = try key.sign(unsigned)
        XCTAssertEqual(signed.subdata(in: 48..<64), hex("b64a8b0b670f62271bb333343039c0a5"))
        try SMB2SessionSetupReply(decoding: signed, request: request).verifySuccess(using: key)
        XCTAssertThrowsError(try SMB2SessionSetupReply(decoding: unsigned, request: request).verifySuccess(using: key)) {
            XCTAssertEqual($0 as? USMBError, .invalidSignature)
        }
        for index in [48, 63, 72, 73] {
            var altered = signed
            altered[index] ^= 1
            XCTAssertThrowsError(try SMB2SessionSetupReply(decoding: altered, request: request).verifySuccess(using: key)) {
                XCTAssertEqual($0 as? USMBError, .invalidSignature)
            }
        }
        XCTAssertThrowsError(try SMB21SigningKey(Data(repeating: 0, count: 15)))
        let wrongKey = try SMB21SigningKey(Data(repeating: 0xff, count: 16))
        XCTAssertThrowsError(try wrongKey.verify(signed))
    }
    #endif

    private func reply() -> Data {
        hex("""
            fe534d42 40000000 00000000 01000100
            01000000 00000000 0700000000000000
            00000000 00000000 1100000000000000
            00000000000000000000000000000000
            09000000 48000200 a1b2
            """)
    }

    private func hex(_ text: String) -> Data {
        let digits = Array(text.filter { !$0.isWhitespace })
        return Data(stride(from: 0, to: digits.count, by: 2).map {
            UInt8(String(digits[$0...($0 + 1)]), radix: 16)!
        })
    }
}
