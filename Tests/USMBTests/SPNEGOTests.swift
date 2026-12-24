import Foundation
import XCTest
@testable import USMB

final class SPNEGOTests: XCTestCase {
    private let oid = Data([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a])
    private func wrap(_ tag: UInt8, _ body: Data) -> Data { Data([tag, UInt8(body.count)]) + body }
    private func sequence(_ content: Data) -> Data { wrap(0x30, content) }
    private func offer(_ mechanisms: Data, hints: Data = Data()) -> Data {
        wrap(0x60, Data([6, 6, 0x2b, 6, 1, 5, 5, 2]) + wrap(0xa0, sequence(wrap(0xa0, sequence(mechanisms)) + hints)))
    }
    private func state(_ value: UInt8) -> Data { Data([0xa0, 3, 0x0a, 1, value]) }
    private func response(_ state: UInt8, fields: Data = Data()) -> Data { wrap(0xa1, sequence(self.state(state) + fields)) }

    func testInitialAndReplyWire() throws {
        let mechanism = Data([1, 2])
        let initWire = try SPNEGO.initial(mechanismToken: mechanism)
        XCTAssertEqual(initWire, offer(oid, hints: wrap(0xa2, wrap(4, mechanism))))
        let mic = Data(repeating: 7, count: 16)
        XCTAssertEqual(try SPNEGO.response(mechanismToken: mechanism, mic: mic),
                       wrap(0xa1, sequence(wrap(0xa2, wrap(4, mechanism)) + wrap(0xa3, wrap(4, mic)))))
        XCTAssertGreaterThan(try SPNEGO.initial(mechanismToken: Data(repeating: 1, count: 300)).count, 300)
        XCTAssertThrowsError(try SPNEGO.response(mechanismToken: Data(), mic: mic))
    }

    func testOfferAndChallengeAreRestricted() throws {
        try SPNEGO.requireNTLM(inOffer: offer(Data([6, 2, 0x2a, 3]) + oid, hints: wrap(0xa3, sequence(wrap(0xa0, wrap(0x1b, Data("ignore".utf8)))))))
        XCTAssertThrowsError(try SPNEGO.requireNTLM(inOffer: offer(Data([6, 2, 0x2a, 3]))))
        let challenge = response(1, fields: wrap(0xa1, oid) + wrap(0xa2, wrap(4, Data([1, 2]))))
        XCTAssertEqual(try SPNEGO.challenge(from: challenge), Data([1, 2]))
        for n in 0..<challenge.count { XCTAssertThrowsError(try SPNEGO.challenge(from: challenge.prefix(n))) }
        XCTAssertThrowsError(try SPNEGO.challenge(from: response(3)))
        XCTAssertThrowsError(try SPNEGO.challenge(from: response(1, fields: wrap(0xa1, Data([6, 2, 0x2a, 3])) + wrap(0xa2, wrap(4, Data([1]))))))
        XCTAssertThrowsError(try SPNEGO.challenge(from: challenge + Data([0])))
    }

    func testReciprocalNTLMOnlyMICWire() throws {
        let mic = Data(repeating: 7, count: 16)
        let micField = wrap(0xa3, wrap(4, mic))
        XCTAssertEqual(SPNEGO.ntlmMechanismList, sequence(oid))
        XCTAssertEqual(try SPNEGO.acceptCompleteMIC(response(0, fields: micField)), mic)
        XCTAssertEqual(try SPNEGO.acceptCompleteMIC(response(0, fields: wrap(0xa1, oid) + micField)), mic)
        for state: UInt8 in [1, 2, 3] {
            XCTAssertThrowsError(try SPNEGO.acceptCompleteMIC(response(state, fields: micField)))
        }
        XCTAssertThrowsError(try SPNEGO.response(mechanismToken: Data([1]), mic: Data([1])))
        XCTAssertThrowsError(try SPNEGO.acceptCompleteMIC(response(0)))
        XCTAssertThrowsError(try SPNEGO.acceptCompleteMIC(response(0, fields: wrap(0xa1, Data([6, 2, 0x2a, 3])) + micField)))
        XCTAssertThrowsError(try SPNEGO.acceptCompleteMIC(response(0, fields: wrap(0xa3, wrap(4, Data([1]))))))
        XCTAssertThrowsError(try SPNEGO.acceptCompleteMIC(response(0, fields: wrap(0xa2, wrap(4, Data([1]))) + micField)))
        XCTAssertThrowsError(try SPNEGO.acceptCompleteMIC(response(0, fields: micField + micField)))
        XCTAssertThrowsError(try SPNEGO.acceptCompleteMIC(response(0, fields: micField) + Data([0])))
        XCTAssertThrowsError(try SPNEGO.acceptCompleteMIC(Data([0xa1, 0x81, 7, 0x30, 5, 0xa0, 3, 0x0a, 1, 0])))
        XCTAssertThrowsError(try SPNEGO.acceptCompleteMIC(Data([0xa1, 0x80, 0x30, 5, 0xa0, 3, 0x0a, 1, 0, 0, 0])))
    }
}
