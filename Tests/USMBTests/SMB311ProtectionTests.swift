// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import XCTest
@testable import USMB

@MainActor
final class SMB311ProtectionTests: XCTestCase {
    // Independent standard Node/OpenSSL HMAC and AES-GCM synthetic known answers.
    private let signedOutgoing = hex("fe534d4240000000000000000d00010008000000000000000700000000000000000000000000000009000000000000000b8d7f2d46001b2f3057c38763c22dec04000000")
    private let signedIncoming = hex("fe534d4240000000000000000d0001000900000000000000070000000000000000000000000000000900000000000000fb4ca63e54716eab31b28551cc9beece04000000")
    private let encryptedOutgoing = hex("fd534d4225e4196731bc00bbbc7a9db1c9245da561626364010000000000000000000000440000000000010009000000000000008cdcb75ae7b2dfb1d316446cd154f60cba2c5bde65f9a9267f398e5d55ca020e976c7688d535a83462d7b259f968dac33b43f3f6171815421f2554186f1907d44d1bd419")
    private let encryptedIncoming = hex("fd534d42a9e6ace44f8f78e160317db9be78abb165666768010000000000000000000000440000000000010009000000000000002755ab26b0ea69d6c44bb054c66d39fbfc57abae4aa9e1fe64a2b774ce93cd5cf27ae741d02786d67ecdf9fe4ebb0b733ea7c3d2add8d542111a55ca8ea451bcb5b2e411")
    private let duplicateNonceDifferentMessage = hex("fd534d4237f72e960653baa7eb72ac429931c33065666768010000000000000000000000440000000000010009000000000000002755ab26b0ea69d6c44bb054c66d39fbfc57abae4aa9e1fe6ba2b774ce93cd5cf27ae741d02786d67ecdf9fe4ebb0b733ea7c3d2add8d542111a55ca8ea451bcb5b2e411")

    private func keys() throws -> SMB311TrafficKeys {
        try SMB311TrafficKeys(sessionKey: Data(0..<16), sessionPreauthenticationHash: Data(0..<64))
    }

    private func protector() throws -> SMB311Protection {
        try SMB311Protection(keys: keys(), sessionID: 9, noncePrefix: Data("abcd".utf8))
    }

    private func echo(_ id: UInt64, response: Bool = false) -> Data {
        var writer = WireWriter(data: SMB2Header.synchronousRequest(command: .echo, messageID: id, sessionID: 9))
        if response { writer.data[16] = 1 }
        writer.put(UInt16(4)); writer.put(UInt16(0))
        return writer.data
    }

    func testExactKeyScheduleAndSeparatedDirections() throws {
        let derived = try keys()
        XCTAssertEqual(derived.signing.withUnsafeBytes { Data($0) }, hex("f7e5401ecc6e79ef9eab401b05004e4f"))
        XCTAssertEqual(derived.clientToServer.withUnsafeBytes { Data($0) }, hex("f1b6250ca4d9f8877e41071f59228ce4"))
        XCTAssertEqual(derived.serverToClient.withUnsafeBytes { Data($0) }, hex("99676aedfbfd18e61ca5bb60d502e8f2"))
        XCTAssertThrowsError(try SMB311TrafficKeys(sessionKey: Data(), sessionPreauthenticationHash: Data(0..<64)))
        XCTAssertThrowsError(try SMB311TrafficKeys(sessionKey: Data(0..<16), sessionPreauthenticationHash: Data(0..<63)))
    }

    func testGMACExactWireDirectionAndSingleUseMessageID() async throws {
        let client = try protector()
        let request = try await client.protectRequest(echo(7), mode: .signed)
        XCTAssertEqual(request, signedOutgoing)
        let reply = try await client.verifyReply(signedIncoming)
        XCTAssertEqual(reply, signedIncoming)
        do { _ = try await client.protectRequest(echo(7), mode: .signed); XCTFail("accepted reused message ID") }
        catch { XCTAssertEqual(error as? SMB311ProtectionError, .replay) }
        do { _ = try await client.verifyReply(signedIncoming); XCTFail("accepted response without an outstanding request") }
        catch { XCTAssertEqual(error as? SMB311ProtectionError, .noRequest) }
        let reflected = try protector()
        _ = try await reflected.protectRequest(echo(7), mode: .signed)
        var wrongDirection = signedOutgoing
        wrongDirection[16] = 9
        do { _ = try await reflected.verifyReply(wrongDirection); XCTFail("accepted wrong-direction tag") }
        catch { XCTAssertEqual(error as? SMB311ProtectionError, .badTag) }
    }

    func testGCMExactWireBoundsAndReplayAcrossDifferentMessageIDs() async throws {
        let client = try protector()
        let request = try await client.protectRequest(echo(7), mode: .encrypted)
        XCTAssertEqual(request, encryptedOutgoing)
        let reply = try await client.verifyReply(encryptedIncoming)
        XCTAssertEqual(reply, echo(7, response: true))
        let second = try await client.protectRequest(echo(8), mode: .encrypted)
        XCTAssertEqual(second.subdata(in: 20..<32), hex("616263640200000000000000"))
        do { _ = try await client.verifyReply(duplicateNonceDifferentMessage); XCTFail("accepted repeated server nonce") }
        catch { XCTAssertEqual(error as? SMB311ProtectionError, .replay) }
    }

    func testEncryptedReplyTypeRejectsSignedOnlyTraffic() async throws {
        let client = try protector()
        _ = try await client.protectRequest(echo(7), mode: .signed)
        do {
            _ = try await client.verifyEncryptedReply(signedIncoming)
            XCTFail("A signed-only SMB3 packet was exposed as an authenticated-encrypted reply")
        } catch { XCTAssertEqual(error as? SMB311ProtectionError, .invalidMessage) }
    }

    func testGCMRejectsModifiedTagCiphertextAndHeader() async throws {
        for offset in [0, 4, 20, 32, 36, 42, 44, 52, 119] {
            let client = try protector()
            _ = try await client.protectRequest(echo(7), mode: .encrypted)
            var changed = encryptedIncoming
            changed[offset] ^= 1
            do { _ = try await client.verifyReply(changed); XCTFail("accepted malformed encrypted reply") }
            catch { XCTAssertTrue(error is SMB311ProtectionError) }
            do { _ = try await client.verifyReply(encryptedIncoming); XCTFail("continued after verification failure") }
            catch { XCTAssertEqual(error as? SMB311ProtectionError, .closed) }
        }
    }
}
