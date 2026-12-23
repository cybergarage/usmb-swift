// SPDX-License-Identifier: Apache-2.0
#if os(macOS)
import Darwin
import Foundation

// All delegate callbacks and the bounded run-loop pump run on the main thread.
private final class BonjourSearch: NSObject, NetServiceBrowserDelegate, NetServiceDelegate {
    private struct ServiceKey: Hashable {
        let name: String
        let domain: String
        let type: String

        init(_ service: NetService) {
            name = service.name
            domain = service.domain.lowercased()
            type = service.type.lowercased()
        }
    }

    private let browser = NetServiceBrowser()
    private let deadline: TimeInterval
    private var services: [ServiceKey: NetService] = [:]
    private var resolved: [ServiceKey: Advertisement] = [:]
    private let maximumServices = 256
    private var capped = false
    private var browseFailed = false
    private var stopped = false

    init(timeout: Int) {
        deadline = ProcessInfo.processInfo.systemUptime + Double(timeout)
        super.init()
    }

    func run() -> (endpoints: [DiscoveredEndpoint], incomplete: Bool, browseFailed: Bool) {
        browser.delegate = self
        browser.searchForServices(ofType: "_smb._tcp.", inDomain: "local.")
        while !browseFailed {
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            if remaining <= 0 { break }
            // Re-evaluate the monotonic deadline after each run-loop turn.
            _ = RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: min(0.05, remaining)))
        }
        stopped = true
        browser.stop()
        browser.delegate = nil
        for service in services.values {
            service.delegate = nil
            service.stop()
        }
        return (DiscoveredEndpoint.combine(Array(resolved.values)),
                capped || services.count != resolved.count, browseFailed)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        let key = ServiceKey(service)
        guard !stopped, services[key] == nil else { return }
        guard services.count < maximumServices else { capped = true; return }
        let remaining = deadline - ProcessInfo.processInfo.systemUptime
        guard remaining > 0 else { capped = true; return }
        services[key] = service
        service.delegate = self
        service.resolve(withTimeout: remaining)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didRemove service: NetService, moreComing: Bool) {
        guard !stopped else { return }
        let key = ServiceKey(service)
        if let removed = services.removeValue(forKey: key) {
            removed.delegate = nil
            removed.stop()
        }
        resolved.removeValue(forKey: key)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didNotSearch errorDict: [String: NSNumber]) {
        browseFailed = true
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        guard !stopped else { return }
        let key = ServiceKey(sender)
        guard services[key] === sender, let host = sender.hostName, !host.isEmpty,
              (1...65535).contains(sender.port) else { return }
        resolved[key] = Advertisement(name: sender.name, host: host, port: sender.port)
    }
}

@main
enum SearchCLI {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        let arguments = Array(CommandLine.arguments.dropFirst())
        if arguments == ["--help"] || arguments == ["-h"] {
            do {
                try FileHandle.standardOutput.write(contentsOf: Data((SearchOptions.usage + "\n").utf8))
            } catch { exit(1) }
            return
        }
        let options: SearchOptions
        do { options = try SearchOptions(arguments) }
        catch {
            diagnostic("Invalid options. See --help.")
            exit(2)
        }
        let result = BonjourSearch(timeout: options.timeout).run()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        do {
            for endpoint in result.endpoints {
                try FileHandle.standardOutput.write(contentsOf: encoder.encode(endpoint) + Data([10]))
            }
        } catch {
            diagnostic("Could not write search results.")
            exit(1)
        }
        if result.browseFailed {
            diagnostic("Bonjour browsing failed. Check local network access.")
            exit(1)
        }
        if result.incomplete {
            diagnostic("Some advertisements were unresolved or the service limit was reached.")
        }
    }

    private static func diagnostic(_ message: String) {
        try? FileHandle.standardError.write(contentsOf: Data(("usmbsearch: " + message + "\n").utf8))
    }
}
#else
@main
enum SearchCLI {
    static func main() {}
}
#endif
