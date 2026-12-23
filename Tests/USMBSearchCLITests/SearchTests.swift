// SPDX-License-Identifier: Apache-2.0
import XCTest
@testable import USMBSearchCLI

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

    func testEndpointDeduplicationAndStableOrder() {
        let advertisements: [Advertisement] = [
            .init(name: "NAS", host: "NAS.local.", port: 445),
            .init(name: "NAS", host: "nas.local", port: 445),
            .init(name: "NAS Ethernet", host: "nas.local.", port: 445),
            .init(name: "Another port", host: "nas.local.", port: 1445),
            .init(name: "Same name different host", host: "A.local.", port: 445),
            .init(name: "Invalid", host: "", port: 445),
            .init(name: "Invalid", host: "nas.local.", port: -1)
        ]
        XCTAssertEqual(DiscoveredEndpoint.combine(advertisements), [
            .init(host: "a.local.", port: 445, names: ["Same name different host"]),
            .init(host: "nas.local.", port: 445, names: ["NAS", "NAS Ethernet"]),
            .init(host: "nas.local.", port: 1445, names: ["Another port"])
        ])
    }
}
