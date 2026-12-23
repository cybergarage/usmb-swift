// SPDX-License-Identifier: Apache-2.0
import Foundation

struct SearchOptions: Equatable {
    static let usage = """
    Usage: usmbsearch [--timeout SECONDS]
           usmbsearch --help

    Browse local Bonjour SMB advertisements (_smb._tcp.local.) and resolve
    their advertised hostnames and ports. Default timeout: 5 seconds (1-30).
    Output: one JSON object per distinct hostname and port, with service names.
    No SMB authentication, connection, share enumeration or port scanning.
    """
    let timeout: Int
    enum Failure: Error { case arguments }
    init(_ arguments: [String]) throws {
        if arguments.isEmpty {
            timeout = 5
        } else {
            guard arguments.count == 2, arguments[0] == "--timeout",
                  let seconds = Int(arguments[1]), (1...30).contains(seconds)
            else { throw Failure.arguments }
            timeout = seconds
        }
    }
}

struct Advertisement: Hashable {
    let name: String
    let host: String
    let port: Int
}

struct DiscoveredEndpoint: Encodable, Equatable {
    let host: String
    let port: Int
    let names: [String]

    private struct Key: Hashable {
        let host: String
        let port: Int
    }

    static func combine(_ advertisements: [Advertisement]) -> [Self] {
        var groups: [Key: Set<String>] = [:]
        for item in advertisements {
            // DNS hostnames compare case-insensitively. Keep the fully
            // qualified domain (including its last dot) in output.
            let bare = item.host.hasSuffix(".") ? String(item.host.dropLast()) : item.host
            guard !bare.isEmpty, (1...65535).contains(item.port) else { continue }
            let key = Key(host: bare.lowercased() + ".", port: item.port)
            groups[key, default: []].insert(item.name)
        }
        return groups.map { key, names in Self(host: key.host, port: key.port, names: names.sorted()) }
            .sorted { lhs, rhs in
                lhs.host != rhs.host ? lhs.host < rhs.host : lhs.port < rhs.port
            }
    }
}
