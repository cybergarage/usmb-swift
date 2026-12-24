// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest
@testable import USMB

final class ReadOnlyDirectoryTests: XCTestCase {
    private let exchange = SMB2ReadExchange(messageID: 5, sessionID: 11, treeID: 19, supportsMultiCredit: true)
    private let file = SMB2ReadFileID(persistent: 21, volatile: 22)

    func testOpenAndQueryDirectoryWire() throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let open = try SMB2ReadOnlyOpen(exchange: exchange, directory: nil).encode(using: key)
        try key.verify(open)
        XCTAssertEqual(WireReader(open).le(100, as: UInt32.self), 1)
        XCTAssertEqual(WireReader(open).le(104, as: UInt32.self), 0x0020_0001)
        XCTAssertEqual(WireReader(open).le(110, as: UInt16.self), 0)
        for restart in [true, false] {
            let request = SMB2QueryDirectory(exchange: exchange, fileID: file, restart: restart, maximumBytes: 576)
            let wire = try request.encode(using: key)
            try key.verify(wire)
            XCTAssertEqual(wire.suffix(2), Data([42, 0]))
            XCTAssertEqual(wire[66], 1)
            XCTAssertEqual(wire[67], restart ? 1 : 0)
            XCTAssertEqual(WireReader(wire).le(92, as: UInt32.self), 576)
        }
    }

    func testSignedEmptyEndResponseWithOrWithoutSambaPad() throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let query = SMB2QueryDirectory(exchange: exchange, fileID: file, restart: false, maximumBytes: 576)
        var writer = exchange.request(.queryDirectory)
        writer.data[16] = 1
        var status = WireWriter(); status.put(UInt32(0x8000_0006))
        writer.data.replaceSubrange(8..<12, with: status.data)
        writer.put(UInt16(9)); writer.put(UInt16(0)); writer.put(UInt32(0))
        XCTAssertEqual(writer.data.count, 72)
        for padding in [Data(), Data([0])] {
            let packet = try key.sign(writer.data + padding)
            XCTAssertTrue(try query.decode(packet, using: key).finished)
            var tampered = packet; tampered[48] ^= 1
            XCTAssertThrowsError(try query.decode(tampered, using: key))
        }
        XCTAssertThrowsError(try query.decode(key.sign(writer.data + Data([0, 0])), using: key))
        var wrongLength = writer.data; wrongLength[68] = 2
        XCTAssertThrowsError(try query.decode(key.sign(wrongLength), using: key))
        var wrongContext = writer.data; wrongContext[66] = 1
        XCTAssertThrowsError(try query.decode(key.sign(wrongContext), using: key))
    }

    func testDirectoryNamesAndHostileOffsets() throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let query = SMB2QueryDirectory(exchange: exchange, fileID: file, restart: true, maximumBytes: 576)
        func entry(_ name: String, next: UInt32, attributes: UInt32) -> Data {
            var writer = WireWriter()
            writer.put(next); writer.put(UInt32(0))
            for _ in 0..<4 { writer.put(UInt64(0)) }
            writer.put(UInt64(12)); writer.put(UInt64(16))
            writer.put(attributes); writer.put(UInt32(name.utf16.count * 2))
            for scalar in name.utf16 { writer.put(scalar) }
            if next > 0 && next < 512 && Int(next) >= writer.data.count {
                writer.data.append(Data(repeating: 0, count: Int(next) - writer.data.count))
            }
            return writer.data
        }
        func packet(_ body: Data, start: UInt16 = 72, status: UInt32 = 0) throws -> Data {
            var writer = exchange.request(.queryDirectory)
            writer.data[16] = 1
            var raw = WireWriter(); raw.put(status)
            writer.data.replaceSubrange(8..<12, with: raw.data)
            writer.put(UInt16(9))
            if status == 0 {
                writer.put(start); writer.put(UInt32(body.count)); writer.data.append(body)
            } else {
                writer.put(UInt16(0)); writer.put(UInt32(0)); writer.put(UInt8(0))
            }
            return try key.sign(writer.data)
        }
        let body = entry(".", next: 72, attributes: 16) + entry("日本", next: 72, attributes: 16)
            + entry("link", next: 72, attributes: 0x400) + entry("photo.jpg", next: 0, attributes: 0)
        let result = try query.decode(packet(body), using: key)
        XCTAssertEqual(result.entries.map(\.name), ["日本", "photo.jpg"])
        XCTAssertEqual(result.entries.map(\.isDirectory), [true, false])
        XCTAssertFalse(result.finished)
        XCTAssertTrue(try query.decode(packet(Data(), status: 0x8000_0006), using: key).finished)
        XCTAssertThrowsError(try query.decode(packet(body, start: .max), using: key))
        for next: UInt32 in [1, 64, 71, .max] {
            XCTAssertThrowsError(try query.decode(packet(entry("x", next: next, attributes: 0) + body), using: key))
        }
        XCTAssertThrowsError(try query.decode(packet(entry("x:y", next: 0, attributes: 0)), using: key))
        var bad = entry("x", next: 0, attributes: 0)
        bad[60] = 3
        XCTAssertThrowsError(try query.decode(packet(bad), using: key))
        bad[60] = 2; bad[64] = 0; bad[65] = 0xd8
        XCTAssertThrowsError(try query.decode(packet(bad), using: key))
    }
}
