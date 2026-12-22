// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest
@testable import USMB

final class ReadOnlyFileTests: XCTestCase {
    private let exchange = SMB2ReadExchange(messageID: 5, sessionID: 11, treeID: 19, supportsMultiCredit: true)
    private let file = SMB2ReadFileID(persistent: 21, volatile: 22)

    func testOpenExistingAndReadWire() throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let path = try SMB2ReadOnlyPath(components: ["nested", "sample.txt"])
        let wire = try SMB2ReadOnlyOpen(exchange: exchange, path: path).encode(using: key)
        try key.verify(wire)
        XCTAssertEqual(try SMB2Header(decoding: wire).treeID, 19)
        let open = WireReader(wire)
        XCTAssertEqual(open.le(88, as: UInt32.self), 0x81)
        XCTAssertEqual(open.le(100, as: UInt32.self), 1)
        XCTAssertEqual(open.le(104, as: UInt32.self), 0x0020_0040)
        XCTAssertEqual(open.le(108, as: UInt16.self), 120)
        XCTAssertEqual(String(data: open.data.dropFirst(120), encoding: .utf16LittleEndian), "nested\\sample.txt")
        let read = try SMB2BoundedRead(exchange: exchange, file: file, offset: 1234, count: 65_536)
        let packet = try read.encode(using: key)
        try key.verify(packet)
        XCTAssertEqual(packet.count, 113)
        XCTAssertEqual(WireReader(packet).le(68, as: UInt32.self), 65_536)
        XCTAssertEqual(WireReader(packet).le(72, as: UInt64.self), 1234)
        XCTAssertEqual(WireReader(packet).le(80, as: UInt64.self), 21)
        let close = try SMB2ReadFileClose(exchange: exchange, file: file).encode(using: key)
        try key.verify(close)
        XCTAssertEqual(close.count, 88)
        XCTAssertEqual(WireReader(close).le(80, as: UInt64.self), 22)
    }

    func testPathAndBounds() throws {
        for parts in [[], ["."], [".."], ["a", ".. "], ["x:y"], ["a/b"], ["a\\b"], ["a\0b"], ["..."]] {
            XCTAssertThrowsError(try SMB2ReadOnlyPath(components: parts))
        }
        XCTAssertThrowsError(try SMB2BoundedRead(exchange: exchange, file: file, offset: .max, count: 1))
        XCTAssertThrowsError(try SMB2BoundedRead(exchange: exchange, file: file, offset: 0, count: 65_537))
        XCTAssertThrowsError(try SMB2BoundedRead(exchange: exchange, file: file, offset: 0, count: 0))
    }

    func testReadShortEOFAndInvalidSignedReplies() throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let read = try SMB2BoundedRead(exchange: exchange, file: file, offset: 0, count: 3)
        func reply(status: UInt32 = 0, offset: UInt8 = 80, length: UInt32 = 2,
                   tree: UInt32 = 19) throws -> Data {
            var writer = exchange.request(.read)
            writer.data[16] = 1
            var tmp = WireWriter(); tmp.put(status)
            writer.data.replaceSubrange(8..<12, with: tmp.data)
            tmp.data.removeAll(); tmp.put(tree)
            writer.data.replaceSubrange(36..<40, with: tmp.data)
            if status == 0 {
                writer.put(UInt16(17)); writer.put(offset); writer.put(UInt8(0))
                writer.put(length); writer.put(UInt64(0))
                writer.data.append(contentsOf: [4, 5])
            } else {
                writer.put(UInt16(9)); writer.put(UInt16(0))
                writer.put(UInt32(0)); writer.put(UInt8(0))
            }
            return try key.sign(writer.data)
        }
        XCTAssertEqual(try read.decode(reply(), using: key).data, Data([4, 5]))
        XCTAssertTrue(try read.decode(reply(status: 0xc000_0011), using: key).data.isEmpty)
        let invalidEOF = try key.sign(Data(try reply(status: 0xc000_0011).dropLast()))
        XCTAssertThrowsError(try read.decode(invalidEOF, using: key))
        XCTAssertThrowsError(try read.decode(reply(offset: 79), using: key))
        XCTAssertThrowsError(try read.decode(reply(length: 3), using: key))
        XCTAssertThrowsError(try read.decode(reply(length: .max), using: key))
        XCTAssertThrowsError(try read.decode(reply(tree: 20), using: key))
        var corrupted = try reply()
        corrupted[81] ^= 1
        XCTAssertThrowsError(try read.decode(corrupted, using: key))
    }
}
