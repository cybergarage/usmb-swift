// SPDX-License-Identifier: Apache-2.0
import Foundation
import USMB

struct SearchOptions: Equatable {
    static let usage = """
    Usage: usmbsearch [--timeout SECONDS] [--protocol all|bonjour|ws-discovery]
           usmbsearch --help

    Browse local Bonjour SMB advertisements and IPv4 WS-Discovery computer
    responses concurrently. Default timeout: 5 seconds (1-30), protocol: all.
    Output: JSON lines with host, port, names, addresses and sources.
    WSD uses bounded computer-name metadata when available.
    WS-Discovery is a candidate for TCP 445, not proof of SMB support.
    No SMB authentication, connection, share enumeration or port scanning.
    """
    let timeout: Int
    let protocols: Set<SMBDiscoveryProtocol>
    enum Failure: Error { case arguments }
    init(_ arguments: [String]) throws {
        var timeout = 5
        var protocols = Set(SMBDiscoveryProtocol.allCases)
        var seen = Set<String>()
        guard arguments.count.isMultiple(of: 2) else { throw Failure.arguments }
        for index in stride(from: 0, to: arguments.count, by: 2) {
            let key = arguments[index], value = arguments[index + 1]
            guard seen.insert(key).inserted else { throw Failure.arguments }
            switch key {
            case "--timeout":
                guard let seconds = Int(value), (1...30).contains(seconds) else { throw Failure.arguments }
                timeout = seconds
            case "--protocol":
                if value == "all" { protocols = Set(SMBDiscoveryProtocol.allCases) }
                else if let selected = SMBDiscoveryProtocol(rawValue: value) { protocols = [selected] }
                else { throw Failure.arguments }
            default: throw Failure.arguments
            }
        }
        self.timeout = timeout
        self.protocols = protocols
    }
}
