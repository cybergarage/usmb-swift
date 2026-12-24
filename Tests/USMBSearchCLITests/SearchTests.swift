// SPDX-License-Identifier: Apache-2.0
import XCTest
@testable import USMBSearchCLI
import USMB

final class SearchTests: XCTestCase {
    func testTimeoutBoundsAndArguments() throws {
        XCTAssertEqual(try SearchOptions([]).timeout, 5)
        XCTAssertEqual(try SearchOptions(["--timeout", "1"]).timeout, 1)
        XCTAssertEqual(try SearchOptions(["--timeout", "30"]).timeout, 30)
        for arguments in [["--timeout"], ["--timeout", "0"], ["--timeout", "31"],
                          ["--timeout", "abc"], ["--host", "example.local"], ["--timeout", "5", "extra"]] {
            XCTAssertThrowsError(try SearchOptions(arguments))
        }
    }

    func testProtocols() throws {
        XCTAssertEqual(try SearchOptions([]).protocols, Set(SMBDiscoveryProtocol.allCases))
        XCTAssertEqual(try SearchOptions(["--protocol", "ws-discovery", "--timeout", "10"]).protocols, [.wsDiscovery])
        XCTAssertEqual(try SearchOptions(["--protocol", "bonjour"]).protocols, [.bonjour])
        XCTAssertThrowsError(try SearchOptions(["--protocol", "invalid"]))
        XCTAssertThrowsError(try SearchOptions(["--protocol", "all", "--protocol", "bonjour"]))
    }
}
