import Foundation
import XCTest
@testable import USMB

final class NTLMChallengeTests: XCTestCase {
    func testNegotiatePrivacyAndFlags() {
        let wire = WireReader(NTLMNegotiateMessage.encode())
        XCTAssertEqual(wire.count, 40)
        XCTAssertEqual(wire.data.prefix(8), NTLMNegotiateMessage.signature)
        XCTAssertEqual(wire.le(8, as: UInt32.self), 1)
        XCTAssertEqual(wire.le(12, as: UInt32.self), 0x20088215)
        XCTAssertEqual(wire.le(16, as: UInt16.self), 0)
        XCTAssertEqual(wire.le(24, as: UInt16.self), 0)
    }

    func testChallengeAndUntrustedTargetInfo() throws {
        let packet = makeChallenge()
        let parsed = try NTLMServerChallenge(decoding: packet)
        XCTAssertEqual(parsed.challenge, Data(1...8))
        XCTAssertEqual(parsed.targetName, "Server")
        XCTAssertEqual(parsed.targetInfo.pairs.map(\.id), [1, 2, 7])
        XCTAssertEqual(parsed.transcript, packet)
        XCTAssertEqual(parsed.targetInfo.pairs[0].value, Data("Server".utf16.flatMap { [UInt8(truncatingIfNeeded: $0), UInt8($0 >> 8)] }))
    }

    func testRejectsMalformedAndUnsupportedChallenges() throws {
        let packet = makeChallenge()
        for length in 0..<packet.count {
            XCTAssertThrowsError(try NTLMServerChallenge(decoding: packet.prefix(length)), "prefix \(length)")
        }
        for (index, xor) in [(0, UInt8(1)), (8, 1), (20, 1), (23, 0x40), (44, 0xff)] {
            var bad = packet; bad[index] ^= xor
            XCTAssertThrowsError(try NTLMServerChallenge(decoding: bad), "offset \(index)")
        }
        var duplicate = packet
        let avStart = Int(WireReader(packet).le(44, as: UInt32.self))
        duplicate[avStart + 16] = 1 // Second AV_PAIR repeats the first identifier.
        XCTAssertThrowsError(try NTLMServerChallenge(decoding: duplicate))
    }

    private func makeChallenge() -> Data {
        func utf16(_ value: String) -> Data { Data(value.utf16.flatMap { [UInt8(truncatingIfNeeded: $0), UInt8($0 >> 8)] }) }
        var av = WireWriter()
        for (type, value) in [(UInt16(1), utf16("Server")), (2, utf16("Domain")), (7, Data(repeating: 0, count: 8))] {
            av.put(type); av.put(UInt16(value.count)); av.data.append(value)
        }
        av.put(UInt32(0))
        let name = utf16("Server")
        var wire = WireWriter(data: NTLMNegotiateMessage.signature)
        wire.put(UInt32(2)); wire.put(UInt16(name.count)); wire.put(UInt16(name.count)); wire.put(UInt32(48))
        wire.put(NTLMNegotiationFlags.required.union(.requestTarget).rawValue)
        wire.data.append(Data(1...8)); wire.put(UInt64(0))
        wire.put(UInt16(av.data.count)); wire.put(UInt16(av.data.count)); wire.put(UInt32(48 + name.count))
        wire.data.append(name); wire.data.append(av.data)
        return wire.data
    }
}
