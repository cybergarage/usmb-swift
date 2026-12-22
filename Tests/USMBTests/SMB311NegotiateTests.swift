// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest
@testable import USMB

final class SMB311NegotiateTests: XCTestCase {
    private func request() throws -> SMB311NegotiateRequest {
        try SMB311NegotiateRequest(clientID: XCTUnwrap(UUID(uuidString: "00000000-0000-0000-0000-000000000000")),
                                   messageID: 5, salt: Data(0..<32))
    }

    private var response: Data {
        hex("fe534d4240000000000000000000010001000000000000000500000000000000000000000000000000000000000000000000000000000000000000000000000041000300110303000000000000000000000000000000000044000000000001000000010000000100000000000000000000000000000000008000010088000000600000000000000001000a00000000000100040001000001020300000000000002000400000000000100020000000000080004000000000001000200")
    }

    func testExactWireAndSHA512Transcript() throws {
        let req = try request()
        XCTAssertEqual(req.packet, hex("fe534d42400000000000000000000100000000000000000005000000000000000000000000000000000000000000000000000000000000000000000000000000240001000300000044000000000000000000000000000000000000006800000003000000110300000100260000000000010020000100000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f000002000400000000000100020000000000080004000000000001000200"))
        let result = try SMB311Negotiation(decoding: response, request: req)
        XCTAssertEqual(result.securityBlob, Data([0x60]))
        XCTAssertEqual(result.maxReadSize, 65_536)
        // Independent Python hashlib over the exact synthetic request and response.
        XCTAssertEqual(result.preauthenticationHash,
                       hex("aa978334af6571a3cfa4576e6bc56cfe02648b1dc735562e6b0a2d4698d5b410dc6d414b9f2d2a130d49e993981ea8beeb292456b4ffe7cce85e1a739196c960"))
        var altered = response
        altered[128] ^= 1
        XCTAssertNotEqual(try SMB311Negotiation(decoding: altered, request: req).preauthenticationHash,
                          result.preauthenticationHash)
    }

    func testExplicitCMACNoImplicitGMACFallback() throws {
        let requested = try request()
        let cmac = try SMB311NegotiateRequest(clientID: requested.clientID, messageID: requested.messageID,
                                             salt: Data(0..<32), signingProfile: .aes128CMAC)
        XCTAssertEqual(cmac.packet.suffix(2), Data([1, 0]))
        var explicit = response; explicit[186] = 1
        let accepted = try SMB311Negotiation(decoding: explicit, request: cmac)
        XCTAssertEqual(accepted.signingProfile, .aes128CMAC)
        XCTAssertTrue(accepted.explicitSigningSelection)
        XCTAssertThrowsError(try SMB311Negotiation(decoding: explicit, request: requested))
        XCTAssertThrowsError(try SMB311Negotiation(decoding: response, request: cmac))
        var absent = response.prefix(176); absent[70] = 2
        let standard = try SMB311Negotiation(decoding: absent, request: cmac)
        XCTAssertFalse(standard.explicitSigningSelection)
        XCTAssertEqual(standard.signingProfile, .aes128CMAC)
        XCTAssertThrowsError(try SMB311Negotiation(decoding: absent, request: requested))
    }

    func testMalformedAndUnsupportedNegotiation() throws {
        let req = try request()
        func verify(_ packet: Data, error: any Error) {
            XCTAssertThrowsError(try SMB311Negotiation(decoding: packet, request: req)) {
                XCTAssertEqual(String(describing: $0), String(describing: error))
            }
        }
        for length in 0..<response.count {
            XCTAssertThrowsError(try SMB311Negotiation(decoding: response.prefix(length), request: req))
        }
        var bad = response; bad[24] = 6
        verify(bad, error: USMBError.correlationMismatch)
        bad = response; bad[68] = 0x10; bad[69] = 2
        verify(bad, error: USMBError.unsupportedDialect(0x0210))
        bad = response; bad[124] = 129
        verify(bad, error: SMB311NegotiateError.malformedContext)
        bad = response; bad[122] = 9
        verify(bad, error: SMB311NegotiateError.malformedContext)
        bad = response; bad[138] = 255
        verify(bad, error: SMB311NegotiateError.malformedContext)
        bad = response; bad[144] = 2
        verify(bad, error: SMB311NegotiateError.malformedContext)
        bad = response; bad[176] = 2
        verify(bad, error: SMB311NegotiateError.duplicateContext(2))
        bad = response; bad[176] = 9
        verify(bad, error: SMB311NegotiateError.missingContext(8))
        bad = response; bad[186] = 1
        verify(bad, error: SMB311NegotiateError.unsupportedSelection(context: 8, algorithm: 1))
        bad = response; bad[170] = 0
        verify(bad, error: SMB311NegotiateError.unsupportedSelection(context: 2, algorithm: 0))
    }
}
