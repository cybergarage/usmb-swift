// SPDX-License-Identifier: Apache-2.0
#if os(macOS)
import Darwin
import Foundation
import USMB

@main
enum SearchCLI {
    @MainActor
    static func main() async {
        signal(SIGPIPE, SIG_IGN)
        let arguments = Array(CommandLine.arguments.dropFirst())
        if arguments == ["--help"] || arguments == ["-h"] {
            do { try FileHandle.standardOutput.write(contentsOf: Data((SearchOptions.usage + "\n").utf8)) }
            catch { exit(1) }
            return
        }
        let options: SearchOptions
        do { options = try SearchOptions(arguments) }
        catch { diagnostic("Invalid options. See --help."); exit(2) }
        do {
            let result = try await SMBDiscovery.search(timeout: options.timeout, protocols: options.protocols)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            for endpoint in result.endpoints {
                try FileHandle.standardOutput.write(contentsOf: encoder.encode(endpoint) + Data([10]))
            }
            let statuses = [("Bonjour", result.bonjour), ("WS-Discovery", result.wsDiscovery)]
            for (name, status) in statuses where status == .partial || status == .failed {
                diagnostic("\(name): \(status.rawValue). Results may be incomplete; check local network access.")
            }
            if statuses.filter({ $0.1 != .disabled }).allSatisfy({ $0.1 == .failed }) { exit(1) }
        } catch { diagnostic("Search or output failed."); exit(1) }
    }
    private static func diagnostic(_ message: String) {
        try? FileHandle.standardError.write(contentsOf: Data(("usmbsearch: " + message + "\n").utf8))
    }
}
#else
@main
enum SearchCLI { static func main() {} }
#endif
