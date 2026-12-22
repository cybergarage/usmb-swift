import Foundation
import XCTest
@testable import USMB

final class TreeConnectTests: XCTestCase {
    private func signer() throws -> SMB21SigningKey { try .init(Data(repeating: 5, count: 16)) }
    private func request() throws -> SMB2TreeConnectRequest {
        .init(messageID: 3, sessionID: 42, path: try .init(server: "127.0.0.1", share: "写真"), supportsMultiCredit: true)
    }

    func testSignedShareRequestAndPathBoundaries() throws {
        let key = try signer(), request = try request()
        let packet = try request.encode(using: key)
        try key.verify(packet)
        let header = try SMB2Header(decoding: packet), reader = WireReader(packet)
        XCTAssertEqual(header.command, .treeConnect); XCTAssertEqual(header.messageID, 3)
        XCTAssertEqual(header.sessionID, 42); XCTAssertEqual(header.treeID, 0)
        XCTAssertEqual(reader.le(64, as: UInt16.self), 9)
        XCTAssertEqual(reader.le(68, as: UInt16.self), 72)
        XCTAssertEqual(String(data: packet.dropFirst(72), encoding: .utf16LittleEndian), "\\\\127.0.0.1\\写真")
        XCTAssertThrowsError(try SMB2SharePath(server: "server\\evil", share: "test"))
        for name in ["", ".", "..", "a/b", "a\\b", "x\0y", "x[y", "a+b", "a,b", String(repeating: "a", count: 81)] {
            XCTAssertThrowsError(try SMB2SharePath(server: "server", share: name))
        }
        XCTAssertNoThrow(try SMB2SharePath(server: "::1", share: "Photos"))
    }

    func testSignedReplyAndNonDiskOrEncryptedShareRejection() throws {
        let key = try signer(), request = try request()
        var response = try reply(command: .treeConnect, body: Data([16, 0, 1, 0]) + Data(repeating: 0, count: 12), key: key)
        XCTAssertEqual(try SMB2TreeConnectReply(decoding: response, request: request, using: key).treeID, 7)
        response[76] ^= 1
        XCTAssertThrowsError(try SMB2TreeConnectReply(decoding: response, request: request, using: key))
        for (shareType, flags) in [(UInt8(2), UInt32(0)), (3, 0), (1, 0x8000), (1, 1)] {
            var body = WireWriter(data: Data([16, 0, shareType, 0])); body.put(flags); body.put(UInt64(0))
            let reply = try reply(command: .treeConnect, body: body.data, key: key)
            XCTAssertThrowsError(try SMB2TreeConnectReply(decoding: reply, request: request, using: key)) { error in
                XCTAssertEqual(error as? SMB2TreeWireError, .unsupportedShare)
            }
        }
    }

    func testDisconnectMustCorrelateAndVerifySignature() throws {
        let key = try signer(), request = SMB2TreeDisconnectRequest(messageID: 3, sessionID: 42, treeID: 7, supportsMultiCredit: true)
        let packet = try request.encode(using: key)
        try key.verify(packet)
        XCTAssertEqual(try SMB2Header(decoding: packet).treeID, 7)
        let response = try reply(command: .treeDisconnect, body: Data([4, 0, 0, 0]), key: key)
        XCTAssertEqual(try request.verifyReply(response, using: key), 1)
        var invalid = response; invalid[36] ^= 1
        XCTAssertThrowsError(try request.verifyReply(invalid, using: key))
    }

    private func reply(command: SMB2Command, body: Data, key: SMB21SigningKey) throws -> Data {
        var header = SMB2Header.synchronousRequest(command: command, messageID: 3, sessionID: 42)
        header[16] = 1; header[36] = 7
        header.append(body)
        return try key.sign(header)
    }
}
