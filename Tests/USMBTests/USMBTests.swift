import Foundation
import XCTest
@testable import USMB

@MainActor
final class USMBTests: XCTestCase {
    private let guid = UUID(uuidString: "00112233-4455-6677-8899-aabbccddeeff")!

    func testNegotiateRequestWireVector() throws {
        let packet = SMB2NegotiateRequest(clientID: guid).encode()
        XCTAssertEqual(packet, hex("""
            fe534d42 40000000 00000000 00000100
            00000000 00000000 0000000000000000
            00000000 00000000 0000000000000000
            00000000000000000000000000000000
            24000100 03000000 00000000
            33221100554477668899aabbccddeeff
            0000000000000000 1002
            """))
        XCTAssertEqual(try SMB2Header(decoding: packet).command, .negotiate)
        XCTAssertEqual(try DirectTCP.frame(packet).prefix(4), Data([0, 0, 0, 102]))
    }

    func testNegotiateResponseVector() throws {
        let decoded = try SMB2Negotiation(decoding: response(), messageID: 0)
        XCTAssertEqual(decoded.dialect, .smb210)
        XCTAssertEqual(decoded.securityMode, [.signingEnabled, .signingRequired])
        XCTAssertEqual(decoded.serverID, guid)
        XCTAssertEqual(decoded.capabilities, [.dfs, .largeMTU])
        XCTAssertEqual(decoded.maxTransactionSize, 65536)
        XCTAssertEqual(decoded.maxReadSize, 65536)
        XCTAssertEqual(decoded.maxWriteSize, 65536)
        XCTAssertEqual(decoded.securityBlob, Data([0x60, 0]))
        XCTAssertEqual(decoded.creditsGranted, 1)
    }

    func testRejectsBadLengthsOffsetsAndDialect() throws {
        let packet = response()
        XCTAssertThrowsError(try SMB2Negotiation(decoding: packet.prefix(127), messageID: 0))
        for offset in [0, 127, 129, 255] {
            var malformed = packet
            malformed[120] = UInt8(offset)
            XCTAssertThrowsError(try SMB2Negotiation(decoding: malformed, messageID: 0)) { error in
                XCTAssertEqual(error as? USMBError, .malformedNegotiate)
            }
        }
        var wrongDialect = packet
        wrongDialect[68] = 0x11
        wrongDialect[69] = 0x03
        XCTAssertThrowsError(try SMB2Negotiation(decoding: wrongDialect, messageID: 0)) { error in
            XCTAssertEqual(error as? USMBError, .unsupportedDialect(0x0311))
        }
    }

    func testRejectsWrongCorrelationAndPropagatesServerStatus() throws {
        for index in [12, 16, 20, 24, 36, 40] {
            var packet = response()
            packet[index] ^= 0x01
            XCTAssertThrowsError(try SMB2Negotiation(decoding: packet, messageID: 0)) { error in
                XCTAssertEqual(error as? USMBError, .correlationMismatch)
            }
        }
        var packet = response()
        packet.replaceSubrange(8..<12, with: hex("220000c0"))
        XCTAssertThrowsError(try SMB2Negotiation(decoding: packet.prefix(64), messageID: 0)) { error in
            XCTAssertEqual(error as? USMBError, .serverStatus(.accessDenied))
        }
    }

    func testFramerSupportsAllSplitsAndCoalescing() throws {
        let a = response(), b = SMB2NegotiateRequest(clientID: guid).encode()
        let bytes = try DirectTCP.frame(a) + DirectTCP.frame(b)
        for split in 0...bytes.count {
            var decoder = try DirectTCPDecoder()
            let first = try decoder.append(bytes.prefix(split))
            let last = try decoder.append(bytes.dropFirst(split))
            XCTAssertEqual(first + last, [a, b], "split \(split)")
            try decoder.finish()
        }
        var bytewise = try DirectTCPDecoder()
        var frames: [Data] = []
        for byte in bytes { frames += try bytewise.append(Data([byte])) }
        XCTAssertEqual(frames, [a, b])
    }

    func testFramerRejectsInvalidPrefixOversizeAndEOF() throws {
        for header: [UInt8] in [[1, 0, 0, 64], [0, 0, 0, 0], [0, 0, 0, 63], [0, 1, 0, 1]] {
            var decoder = try DirectTCPDecoder(maximum: 65_536)
            XCTAssertThrowsError(try decoder.append(Data(header)))
        }
        var truncated = try DirectTCPDecoder()
        _ = try truncated.append(Data([0, 0, 0, 64, 0xfe]))
        XCTAssertThrowsError(try truncated.finish()) { XCTAssertEqual($0 as? USMBError, .truncatedFrame) }
        XCTAssertThrowsError(try DirectTCP.frame(Data(repeating: 0, count: 102), maximum: 101))
    }

    func testProbeUsesTransportAndClosesOnSuccessAndFailure() async throws {
        let good = Fixture(response: response())
        let result = try await SMB2Negotiator.probe(over: good, clientID: guid)
        XCTAssertEqual(result.dialect, .smb210)
        let request = await good.request
        let goodClosed = await good.closed
        XCTAssertEqual(request, SMB2NegotiateRequest(clientID: guid).encode())
        XCTAssertTrue(goodClosed)
        let bad = Fixture(response: Data())
        do { _ = try await SMB2Negotiator.probe(over: bad); XCTFail("expected invalid header") }
        catch { XCTAssertEqual(error as? USMBError, .malformedHeader) }
        let badClosed = await bad.closed
        XCTAssertTrue(badClosed)
    }

    private func response() -> Data {
        hex("""
            fe534d42 40000000 00000000 00000100
            01000000 00000000 0000000000000000
            00000000 00000000 0000000000000000
            00000000000000000000000000000000
            41000300 10020000 33221100554477668899aabbccddeeff
            05000000 00000100 00000100 00000100
            0000000000000000 0000000000000000 80000200 00000000 6000
            """)
    }

    private func hex(_ text: String) -> Data {
        let digits = Array(text.filter { !$0.isWhitespace })
        return Data(stride(from: 0, to: digits.count, by: 2).map {
            UInt8(String(digits[$0...($0+1)]), radix: 16)!
        })
    }
}

private actor Fixture: SMB2Transport {
    let response: Data
    private(set) var request: Data?
    private(set) var closed = false
    init(response: Data) { self.response = response }
    func exchange(_ request: Data) async throws -> Data { self.request = request; return response }
    func close() { closed = true }
}
