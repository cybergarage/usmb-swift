// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest
@testable import USMB

@MainActor
final class ExplicitNTLMProviderTests: XCTestCase {
    private let oid = hex("060a2b06010401823702020a")
    private let spnegoOID = hex("06062b0601050502")
    private let account = "SyntheticTestOnly"
    private let password = "not-a-real-credential"

    private func wrap(_ tag: UInt8, _ bytes: Data) -> Data {
        let length = bytes.count < 128 ? Data([UInt8(bytes.count)]) : Data([0x81, UInt8(bytes.count)])
        return Data([tag]) + length + bytes
    }

    private func offer() -> Data {
        wrap(0x60, spnegoOID + wrap(0xa0, wrap(0x30, wrap(0xa0, wrap(0x30, oid)))))
    }

    private func challenge() -> Data {
        response(1, fields: wrap(0xa1, oid) + wrap(0xa2, wrap(4, syntheticChallenge)))
    }

    private func response(_ state: UInt8, fields: Data = Data()) -> Data {
        wrap(0xa1, wrap(0x30, Data([0xa0, 3, 0x0a, 1, state]) + fields))
    }

    private func credentials() throws -> ExplicitNTLMCredentials {
        try ExplicitNTLMCredentials(user: account, domain: "SYNTHETIC", password: password)
    }

    func testExplicitTrustAndSecretRedaction() throws {
        XCTAssertThrowsError(try ExplicitNTLMEndpoint(host: "127.0.0.1", port: 445, share: "read", trust: .requireIndependentServerIdentity)) {
            XCTAssertEqual($0 as? ExplicitNTLMError, .unsupportedTrust)
        }
        XCTAssertThrowsError(try ExplicitNTLMEndpoint(host: "127.0.0.1", port: 0, share: "read", trust: .callerTrustsThisEndpoint))
        XCTAssertThrowsError(try ExplicitNTLMEndpoint(host: "127.0.0.1", port: 445, share: "..", trust: .callerTrustsThisEndpoint))
        XCTAssertThrowsError(try ExplicitNTLMCredentials(user: "", domain: "", password: password))
        let endpoint = try ExplicitNTLMEndpoint(host: "127.0.0.1", port: 10445, share: "read", trust: .callerTrustsThisEndpoint)
        XCTAssertEqual(endpoint.path.share, "read")
        XCTAssertEqual(endpoint.port, 10445)

        let secrets = try credentials()
        let provider = ExplicitNTLMProvider(credentials: secrets)
        for value in [String(describing: secrets), String(reflecting: secrets),
                      String(describing: provider), String(reflecting: provider)] {
            XCTAssertFalse(value.contains(password))
            XCTAssertFalse(value.contains(account))
        }
        XCTAssertEqual(Mirror(reflecting: secrets).children.count, 0)
        XCTAssertEqual(Mirror(reflecting: provider).children.count, 0)
    }

    func testRejectsIncorrectReciprocalMICAndReleasesState() async throws {
        let provider = ExplicitNTLMProvider(credentials: try credentials())
        _ = try await provider.step(serverToken: offer())
        _ = try await provider.step(serverToken: challenge())
        let invalid = response(1, fields: wrap(0xa1, oid) + wrap(0xa3, wrap(4, Data(repeating: 0, count: 16))))
        do { _ = try await provider.step(serverToken: invalid); XCTFail("accepted invalid MIC") }
        catch { XCTAssertTrue(error is NTLMMechListMIC.ValidationError) }
        do { _ = try await provider.completedSessionKey(); XCTFail("retained key after failed MIC") }
        catch { XCTAssertEqual(error as? ExplicitNTLMError, .wrongState) }
        do { _ = try await provider.step(serverToken: response(0)); XCTFail("continued after failed MIC") }
        catch { XCTAssertEqual(error as? ExplicitNTLMError, .wrongState) }
    }

    func testCannotContinueAfterCancellationOrDiscard() async throws {
        let provider = ExplicitNTLMProvider(credentials: try credentials())
        let first = offer()
        let canceled = Task { @MainActor in try await provider.step(serverToken: first) }
        canceled.cancel()
        do { _ = try await canceled.value; XCTFail("accepted canceled input") }
        catch { XCTAssertTrue(error is CancellationError) }
        do { _ = try await provider.step(serverToken: first); XCTFail("retained credentials after cancellation") }
        catch { XCTAssertEqual(error as? ExplicitNTLMError, .wrongState) }

        let another = ExplicitNTLMProvider(credentials: try credentials())
        _ = try await another.step(serverToken: offer())
        await another.discard()
        await another.discard()
        do { _ = try await another.step(serverToken: challenge()); XCTFail("continued after discard") }
        catch { XCTAssertEqual(error as? ExplicitNTLMError, .wrongState) }
    }
}
