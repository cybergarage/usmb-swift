// SPDX-License-Identifier: Apache-2.0
import Foundation
import Darwin

/// Discovery advertisements are untrusted hints, not verified SMB identities.
public enum SMBDiscoveryProtocol: String, Codable, Sendable, CaseIterable {
    case bonjour
    case wsDiscovery = "ws-discovery"
}

public enum SMBDiscoveryStatus: String, Codable, Sendable {
    case complete, partial, failed, disabled
}

public struct SMBDiscoveredEndpoint: Codable, Equatable, Sendable {
    public let host: String
    public let port: Int
    public let names: [String]
    public let addresses: [String]
    public let sources: [SMBDiscoveryProtocol]
}

public struct SMBDiscoveryResult: Sendable {
    public let endpoints: [SMBDiscoveredEndpoint]
    public let bonjour: SMBDiscoveryStatus
    public let wsDiscovery: SMBDiscoveryStatus
}

public enum SMBDiscoveryError: Error {
    case invalidTimeout
}

/// Explicit, bounded LAN browsing, including optional correlated WSD metadata. No authentication or port sweeps.
public enum SMBDiscovery {
    @MainActor
    public static func search(timeout: Int = 5,
                              protocols: Set<SMBDiscoveryProtocol> = Set(SMBDiscoveryProtocol.allCases)) async throws -> SMBDiscoveryResult {
        guard (1...30).contains(timeout) else { throw SMBDiscoveryError.invalidTimeout }
        try Task.checkCancellation()
        let deadline = ProcessInfo.processInfo.systemUptime + Double(timeout)
        async let ws = WSDiscoverySearch.run(enabled: protocols.contains(.wsDiscovery), deadline: deadline)
        let bonjour = protocols.contains(.bonjour)
            ? await BonjourDiscovery(deadline: deadline).run() : DiscoveryBatch.disabled
        let wsd = await ws
        try Task.checkCancellation()
        return SMBDiscoveryResult(endpoints: DiscoveryAdvertisement.combine(bonjour.items + wsd.items),
                                  bonjour: bonjour.status, wsDiscovery: wsd.status)
    }
}

struct DiscoveryBatch: Sendable {
    let items: [DiscoveryAdvertisement]
    let status: SMBDiscoveryStatus
    static let disabled = Self(items: [], status: .disabled)
}

struct DiscoveryAdvertisement: Sendable {
    let host: String
    let port: Int
    let name: String?
    let addresses: [String]
    let source: SMBDiscoveryProtocol

    private struct Key: Hashable {
        let host: String
        let port: Int
    }
    private struct Group {
        var bonjourNames = Set<String>()
        var wsdNames = Set<String>()
        var addresses = Set<String>()
        var sources = Set<SMBDiscoveryProtocol>()
        mutating func add(_ item: DiscoveryAdvertisement) {
            if let name = item.name, !name.isEmpty {
                if item.source == .bonjour { bonjourNames.insert(name) } else { wsdNames.insert(name) }
            }
            addresses.formUnion(item.addresses)
            sources.insert(item.source)
        }
    }

    static func combine(_ advertisements: [Self]) -> [SMBDiscoveredEndpoint] {
        var groups: [Key: Group] = [:]
        // Preserve the prior fully-qualified Bonjour hostname and port output.
        for item in advertisements where item.source == .bonjour {
            let bare = item.host.hasSuffix(".") ? String(item.host.dropLast()) : item.host
            guard !bare.isEmpty, (1...65535).contains(item.port) else { continue }
            let key = Key(host: bare.lowercased() + ".", port: item.port)
            groups[key, default: Group()].add(item)
        }
        for item in advertisements where item.source == .wsDiscovery {
            guard (1...65535).contains(item.port), !item.host.isEmpty else { continue }
            // Only coalesce on an actual matching resolved IP and port, never name similarity.
            let matching = groups.keys.filter { key in
                key.port == item.port && groups[key]!.addresses.contains(item.host)
            }
            if matching.isEmpty {
                groups[Key(host: item.host, port: item.port), default: Group()].add(item)
            } else {
                for key in matching { groups[key]!.add(item) }
            }
        }
        return groups.map { key, group in
            SMBDiscoveredEndpoint(host: key.host, port: key.port, names: group.bonjourNames.sorted() + group.wsdNames.subtracting(group.bonjourNames).sorted(),
                                  addresses: group.addresses.sorted(),
                                  sources: group.sources.sorted { $0.rawValue < $1.rawValue })
        }.sorted { $0.host == $1.host ? $0.port < $1.port : $0.host < $1.host }
    }
}

@MainActor
private final class BonjourDiscovery: NSObject, @preconcurrency NetServiceBrowserDelegate, @preconcurrency NetServiceDelegate {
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
    private var resolved: [ServiceKey: DiscoveryAdvertisement] = [:]
    private var capped = false
    private var browseFailed = false
    private var stopped = false

    init(deadline: TimeInterval) { self.deadline = deadline; super.init() }

    func run() async -> DiscoveryBatch {
        browser.delegate = self
        browser.searchForServices(ofType: "_smb._tcp.", inDomain: "local.")
        while !browseFailed && !Task.isCancelled {
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            if remaining <= 0 { break }
            try? await Task.sleep(for: .seconds(min(0.05, remaining)))
        }
        stopped = true
        browser.stop()
        browser.delegate = nil
        for service in services.values { service.delegate = nil; service.stop() }
        let status: SMBDiscoveryStatus = browseFailed ? (resolved.isEmpty ? .failed : .partial)
            : (capped || services.count != resolved.count ? .partial : .complete)
        return DiscoveryBatch(items: Array(resolved.values), status: status)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        let key = ServiceKey(service)
        guard !stopped, services[key] == nil else { return }
        let remaining = deadline - ProcessInfo.processInfo.systemUptime
        guard services.count < 256, remaining > 0 else { capped = true; return }
        services[key] = service
        service.delegate = self
        service.resolve(withTimeout: remaining)
    }
    func netServiceBrowser(_ browser: NetServiceBrowser, didRemove service: NetService, moreComing: Bool) {
        guard !stopped else { return }
        let key = ServiceKey(service)
        if let removed = services.removeValue(forKey: key) { removed.delegate = nil; removed.stop() }
        resolved.removeValue(forKey: key)
    }
    func netServiceBrowser(_ browser: NetServiceBrowser, didNotSearch errorDict: [String: NSNumber]) { browseFailed = true }
    func netServiceDidResolveAddress(_ sender: NetService) {
        let key = ServiceKey(sender)
        guard !stopped, services[key] === sender, let host = sender.hostName,
              !host.isEmpty, (1...65535).contains(sender.port) else { return }
        let addresses = (sender.addresses ?? []).compactMap { data -> String? in
            data.withUnsafeBytes { bytes in
                guard bytes.count >= MemoryLayout<sockaddr_in>.size,
                      let base = bytes.baseAddress else { return nil }
                let address = base.loadUnaligned(as: sockaddr_in.self)
                guard address.sin_family == AF_INET else { return nil }
                return WSDiscoverySearch.numericAddress(address.sin_addr)
            }
        }
        resolved[key] = .init(host: host, port: sender.port, name: sender.name,
                              addresses: Array(Set(addresses)), source: .bonjour)
    }
}
