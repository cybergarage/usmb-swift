#if canImport(Network)
import Foundation
import XCTest
@testable import USMB

@MainActor
final class SMB2LiveProbeTests: XCTestCase {
    func testSamba311Negotiation() async throws {
        let env = ProcessInfo.processInfo.environment
        guard env["USMB_TEST_EXPECT_DIALECT_MISMATCH"] == "1",
              let rawPort = env["USMB_TEST_LOOPBACK_PORT"] else {
            throw XCTSkip("Run --swift-probe against the isolated SMB3_11 signing fixture")
        }
        let port = try XCTUnwrap(UInt16(rawPort))
        guard port >= 1024 else { return XCTFail("Fixture port must be a high port") }
        let transport = try SMB2NetworkTransport(host: "127.0.0.1", port: port)
        // Samba 4.25.3 does not select the exact Microsoft AES-GMAC
        // identifier offered by this restricted probe. Do not silently assume CMAC.
        let expected: UInt16 = env["USMB_TEST_PROTECTION"] == "sign" ? 2 : 8
        do {
            _ = try await SMB311Negotiator.probe(over: transport)
            XCTFail("The pinned Samba fixture unexpectedly negotiated the restricted suite")
        } catch { XCTAssertEqual(error as? SMB311NegotiateError, .missingContext(expected)) }
    }

    func testSamba311ExplicitCMAC() async throws {
        let env = ProcessInfo.processInfo.environment
        guard env["USMB_TEST_EXPECT_DIALECT_MISMATCH"] == "1", env["USMB_TEST_PROTECTION"] == "encrypt",
              let rawPort = env["USMB_TEST_LOOPBACK_PORT"] else {
            throw XCTSkip("Run --swift-probe against the isolated SMB3_11 encryption fixture")
        }
        let port = try XCTUnwrap(UInt16(rawPort))
        guard port >= 1024 else { return XCTFail("Fixture port must be a high port") }
        let transport = try SMB2NetworkTransport(host: "127.0.0.1", port: port)
        let result = try await SMB311Negotiator.probe(over: transport, signingProfile: .aes128CMAC)
        XCTAssertEqual(result.signingProfile, .aes128CMAC)
        XCTAssertTrue(result.securityMode.contains(.signingRequired))
        XCTAssertEqual(result.preauthenticationHash.count, 64)
        try SPNEGO.requireNTLM(inOffer: result.securityBlob)
    }

    func testSambaNegotiate() async throws {
        guard let rawPort = ProcessInfo.processInfo.environment["USMB_TEST_LOOPBACK_PORT"] else {
            throw XCTSkip("Run the isolated Samba harness with --swift-probe")
        }
        let port = try XCTUnwrap(UInt16(rawPort))
        guard port >= 1024 else { return XCTFail("Fixture port must be a high port") }
        let transport = try SMB2NetworkTransport(host: "127.0.0.1", port: port)
        if ProcessInfo.processInfo.environment["USMB_TEST_EXPECT_DIALECT_MISMATCH"] == "1" {
            do {
                _ = try await SMB2Negotiator.probe(over: transport)
                XCTFail("A SMB3-only endpoint must reject the SMB2.1-only probe")
            } catch let error as USMBError {
                XCTAssertEqual(error, .serverStatus(.notSupported))
            }
            return
        }
        let result = try await SMB2Negotiator.probe(over: transport)
        XCTAssertEqual(result.dialect, .smb210)
        XCTAssertTrue(result.securityMode.contains(.signingRequired))
        XCTAssertFalse(result.securityBlob.isEmpty)
        try SPNEGO.requireNTLM(inOffer: result.securityBlob)
        XCTAssertGreaterThan(result.maxReadSize, 0)
    }
}
#endif
