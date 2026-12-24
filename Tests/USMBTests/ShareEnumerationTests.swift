// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest
@testable import USMB

final class ShareEnumerationTests: XCTestCase {
    private func page(_ entries: [(String, UInt32, String?)], status: UInt32 = 0, resume: UInt32 = 0) -> Data {
        var w = WireWriter()
        func uint(_ value: UInt32) { w.put(value) }
        func string(_ text: String) {
            while w.data.count % 4 != 0 { w.put(UInt8(0)) }
            let utf = Array(text.utf16) + [0]
            uint(UInt32(utf.count)); uint(0); uint(UInt32(utf.count))
            for c in utf { w.put(c) }
        }
        uint(1); uint(1); uint(0x20000); uint(UInt32(entries.count)); uint(0x20004)
        uint(UInt32(entries.count))
        for (i, entry) in entries.enumerated() {
            uint(UInt32(0x30000 + 8*i)); uint(entry.1); uint(entry.2 == nil ? 0 : UInt32(0x30004 + 8*i))
        }
        for entry in entries {
            string(entry.0)
            if let remark = entry.2 { string(remark) }
        }
        while w.data.count % 4 != 0 { w.put(UInt8(0)) }
        uint(UInt32(entries.count)); uint(0x40000); uint(resume); uint(status)
        return w.data
    }

    func testFiltersAdministrativeHiddenIPCAndPrinters() throws {
        let decoded = try SMBShareRPC.decodePage(page([("写真", 0, "Photos"), ("ADMIN$", 0x8000_0000, nil),
                                                         ("IPC$", 3, nil), ("printer", 1, nil), ("hidden$", 0, nil)]))
        XCTAssertEqual(decoded.shares, [SMBListedShare(name: "写真", remark: "Photos")])
        XCTAssertFalse(decoded.more)
    }
    func testPaginationAndMalformedInput() throws {
        let data = page([("Files", 0, "")], status: 234, resume: 7)
        let decoded = try SMBShareRPC.decodePage(data)
        XCTAssertTrue(decoded.more); XCTAssertEqual(decoded.resume, 7)
        XCTAssertThrowsError(try SMBShareRPC.decodePage(Data(data.dropLast())))
        XCTAssertThrowsError(try SMBShareRPC.decodePage(page([("Files", 0, "")], status: 234)))
        XCTAssertThrowsError(try SMBShareRPC.decodePage(page([("..", 0, nil)])))
        XCTAssertThrowsError(try SMBShareRPC.decodePage(page([], status: 5)))
    }
    func testRPCBindAndCallCorrelation() throws {
        let pdu = SMBShareRPC.enumerate(call: 3, resume: 7)
        let r = WireReader(pdu)
        XCTAssertEqual(r.le(22, as: UInt16.self), 15)
        XCTAssertEqual(r.le(24, as: UInt32.self), 0)
        XCTAssertEqual(r.le(pdu.count - 4, as: UInt32.self), 7)
        var buffer = Data(pdu.prefix(12))
        XCTAssertNil(try SMBShareRPC.takeFragment(from: &buffer, call: 3))
        buffer.append(pdu.dropFirst(12))
        XCTAssertThrowsError(try SMBShareRPC.takeFragment(from: &buffer, call: 4))
        let fragment = try SMBShareRPC.takeFragment(from: &buffer, call: 3)
        XCTAssertEqual(fragment?.type, 0)
        XCTAssertTrue(buffer.isEmpty)
    }
    func testInterimIsNotAResultAndDuplicateIsRejected() throws {
        let exchange = SMB2ReadExchange(messageID: 9, sessionID: 42, treeID: 7, supportsMultiCredit: true)
        let key = try SMB21SigningKey(Data(repeating: 0x5a, count: 16))
        let request = try SMB2Header(decoding: exchange.request(.ioctl).data)
        var pending = exchange.request(.ioctl).data
        pending[16] = 3
        pending[8] = 3; pending[9] = 1 // STATUS_PENDING
        pending[14] = 255; pending[15] = 255 // Cannot amplify credits.
        pending.replaceSubrange(32..<40, with: Data([99,0,0,0,0,0,0,0]))
        pending.append(contentsOf: [9,0,0,0,0,0,0,0,0])
        var receiver = SMBPipeReply.Receiver(request: request)
        XCTAssertNil(try receiver.receive(pending))
        XCTAssertThrowsError(try receiver.receive(pending))
        var malformed = pending; malformed[24] ^= 1
        XCTAssertThrowsError(try SMBPipeReply.pending(malformed, request: request))
        malformed = pending; malformed[68] = 1
        XCTAssertThrowsError(try SMBPipeReply.pending(malformed, request: request))
        malformed = pending; malformed[16] = 1
        XCTAssertThrowsError(try SMBPipeReply.pending(malformed, request: request))

        var completion = exchange.request(.ioctl).data
        completion[16] = 3; completion[14] = 0
        completion.replaceSubrange(32..<40, with: Data([99,0,0,0,0,0,0,0]))
        completion.append(contentsOf: [49,0])
        let valid = try key.sign(completion)
        var next = SMBPipeReply.Receiver(request: request)
        XCTAssertNil(try next.receive(pending))
        let final = try XCTUnwrap(next.receive(valid))
        XCTAssertEqual(try final.verified(exchange: exchange, command: .ioctl, key: key).1, 1)
        XCTAssertThrowsError(try next.receive(valid))

        let pendingMeta = try SMBPipeReply.pending(pending, request: request)
        XCTAssertThrowsError(try SMBPipeReply(packet: completion, pending: pendingMeta).verified(exchange: exchange, command: .ioctl, key: key))
        var corrupt = valid; corrupt[64] ^= 1
        XCTAssertThrowsError(try SMBPipeReply(packet: corrupt, pending: pendingMeta).verified(exchange: exchange, command: .ioctl, key: key))
        completion[32] ^= 1
        XCTAssertThrowsError(try SMBPipeReply(packet: key.sign(completion), pending: pendingMeta).verified(exchange: exchange, command: .ioctl, key: key))
        XCTAssertThrowsError(try SMBPipeReply(packet: valid, pending: nil).verified(exchange: exchange, command: .ioctl, key: key))
    }

    func testPipeOpenIsFixedAndIOCTLOutputRequiresSignature() throws {
        let exchange = SMB2ReadExchange(messageID: 9, sessionID: 42, treeID: 7, supportsMultiCredit: true)
        let key = try SMB21SigningKey(Data(repeating: 1, count: 16))
        let open = try SMBSharePipeOpen(exchange: exchange).encode(using: key)
        XCTAssertEqual(String(data: open.dropFirst(120), encoding: .utf16LittleEndian), "srvsvc")
        XCTAssertEqual(WireReader(open).le(100, as: UInt32.self), 1) // FILE_OPEN
        let file = SMB2ReadFileID(persistent: 1, volatile: 2)
        let operation = SMBSharePipeExchange(exchange: exchange, pipe: file, maximum: 4096, payload: SMBShareRPC.bind(call: 1))
        let request = try operation.encode(using: key)
        XCTAssertEqual(WireReader(request).le(68, as: UInt32.self), SMBSharePipeExchange.code)
        XCTAssertEqual(try SMB2Header(decoding: request).command, .ioctl)
        var body = exchange.request(.ioctl)
        body.data[16] = 1
        body.put(UInt16(49)); body.put(UInt16(0)); body.put(SMBSharePipeExchange.code)
        file.write(to: &body)
        body.put(UInt32(112)); body.put(UInt32(0))
        body.put(UInt32(112)); body.put(UInt32(4)); body.put(UInt32(1)); body.put(UInt32(0))
        body.data.append(Data([1,2,3,4]))
        let signed = try key.sign(body.data)
        XCTAssertEqual(try operation.decode(SMBPipeReply(packet: signed, pending: nil), using: key).0, Data([1,2,3,4]))
        XCTAssertThrowsError(try operation.decode(SMBPipeReply(packet: body.data, pending: nil), using: key))
        var changed = signed; changed[112] ^= 1
        XCTAssertThrowsError(try operation.decode(SMBPipeReply(packet: changed, pending: nil), using: key))
    }

}
