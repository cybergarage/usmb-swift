// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

// Windows uses the April 2005 namespace. Also probe the OASIS 1.1 namespace.
struct WSDiscoveryProbe: Sendable {
    static let soap = "http://www.w3.org/2003/05/soap-envelope"
    static let computer = "http://schemas.microsoft.com/windows/pub/2005/07"
    let discovery: String
    let addressing: String
    let target: String
    let id = "urn:uuid:\(UUID().uuidString.lowercased())"

    static func probes() -> [Self] {
        [.init(discovery: "http://schemas.xmlsoap.org/ws/2005/04/discovery",
               addressing: "http://schemas.xmlsoap.org/ws/2004/08/addressing",
               target: "urn:schemas-xmlsoap-org:ws:2005:04:discovery"),
         .init(discovery: "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01",
               addressing: "http://www.w3.org/2005/08/addressing",
               target: "urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01")]
    }
    var data: Data {
        Data("""
        <s:Envelope xmlns:s="\(Self.soap)" xmlns:a="\(addressing)" xmlns:d="\(discovery)" xmlns:pub="\(Self.computer)">
        <s:Header><a:Action>\(discovery)/Probe</a:Action><a:MessageID>\(id)</a:MessageID><a:To>\(target)</a:To></s:Header>
        <s:Body><d:Probe><d:Types>pub:Computer</d:Types></d:Probe></s:Body></s:Envelope>
        """.utf8)
    }

    func matches(_ data: Data) -> Bool {
        // Limit unauthenticated XML work, reject DTDs, and never follow XAddrs.
        guard data.count <= 32_768, !data.contains(0), let xml = String(data: data, encoding: .utf8),
              !xml.contains("<!DOCTYPE"), !xml.contains("<!ENTITY") else { return false }
        let delegate = ProbeMatchParser(probe: self)
        let parser = XMLParser(data: data)
        parser.shouldProcessNamespaces = true
        parser.shouldReportNamespacePrefixes = true
        parser.shouldResolveExternalEntities = false
        parser.delegate = delegate
        return parser.parse() && delegate.accepted
    }
}

private final class ProbeMatchParser: NSObject, XMLParserDelegate {
    private struct Element: Equatable {
        let namespace: String
        let name: String
    }
    let probe: WSDiscoveryProbe
    private var path: [Element] = []
    private var namespaces: [String: [String]] = [:]
    private var text = ""
    private var elements = 0
    private var action: String?
    private var relates: String?
    private var match = false
    private var invalid = false
    var accepted: Bool { !invalid && action == probe.discovery + "/ProbeMatches" && relates == probe.id && match }
    init(probe: WSDiscoveryProbe) { self.probe = probe }

    func parser(_ parser: XMLParser, didStartMappingPrefix prefix: String, toURI namespaceURI: String) {
        namespaces[prefix, default: []].append(namespaceURI)
    }
    func parser(_ parser: XMLParser, didEndMappingPrefix prefix: String) {
        _ = namespaces[prefix]?.popLast()
    }
    func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?, qualifiedName qName: String?, attributes attributeDict: [String: String]) {
        path.append(Element(namespace: namespaceURI ?? "", name: elementName))
        elements += 1
        if path.count > 32 || elements > 512 { invalid = true; parser.abortParsing() }
        text = ""
    }
    func parser(_ parser: XMLParser, foundCharacters string: String) { text += string }
    func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?, qualifiedName qName: String?) {
        let envelope = Element(namespace: WSDiscoveryProbe.soap, name: "Envelope")
        let header = Element(namespace: WSDiscoveryProbe.soap, name: "Header")
        let body = Element(namespace: WSDiscoveryProbe.soap, name: "Body")
        let content = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if path == [envelope, header, .init(namespace: probe.addressing, name: "Action")] {
            if action != nil { invalid = true }; action = content
        }
        if path == [envelope, header, .init(namespace: probe.addressing, name: "RelatesTo")] {
            if relates != nil { invalid = true }; relates = content
        }
        if path == [envelope, body, .init(namespace: probe.discovery, name: "ProbeMatches"),
                    .init(namespace: probe.discovery, name: "ProbeMatch"), .init(namespace: probe.discovery, name: "Types")] {
            for value in content.split(whereSeparator: \.isWhitespace) {
                let parts = value.split(separator: ":", omittingEmptySubsequences: false)
                let prefix = parts.count == 2 ? String(parts[0]) : ""
                if (parts.count == 1 || parts.count == 2), parts.last == "Computer",
                   namespaces[prefix]?.last == WSDiscoveryProbe.computer { match = true }
            }
        }
        _ = path.popLast()
        text = ""
    }
}

struct WSDiscoverySearch {
    private struct Interface {
        let ip: in_addr
        let mask: in_addr
    }
    private struct Socket {
        let descriptor: Int32
        let interface: Interface
    }

    static func numericAddress(_ address: in_addr) -> String? {
        var ip = address
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &ip, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else { return nil }
        return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func interfaces() -> [Interface] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let head else { return [] }
        defer { freeifaddrs(head) }
        var result: [Interface] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = head
        while let entry = cursor {
            cursor = entry.pointee.ifa_next
            let flags = Int32(bitPattern: entry.pointee.ifa_flags)
            guard flags & (IFF_UP | IFF_MULTICAST | IFF_BROADCAST) == (IFF_UP | IFF_MULTICAST | IFF_BROADCAST),
                  flags & IFF_LOOPBACK == 0,
                  let address = entry.pointee.ifa_addr, address.pointee.sa_family == AF_INET,
                  let mask = entry.pointee.ifa_netmask, mask.pointee.sa_family == AF_INET else { continue }
            let ip = UnsafeRawPointer(address).load(as: sockaddr_in.self).sin_addr
            let netmask = UnsafeRawPointer(mask).load(as: sockaddr_in.self).sin_addr
            if !result.contains(where: { $0.ip.s_addr == ip.s_addr }), netmask.s_addr != 0 {
                result.append(Interface(ip: ip, mask: netmask))
            }
        }
        return result
    }

    private static func makeSocket(_ interface: Interface) -> Socket? {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        var ip = interface.ip
        var ttl: UInt8 = 1
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr = ip
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard bound == 0,
              setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &ip, socklen_t(MemoryLayout<in_addr>.size)) == 0,
              setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, 1) == 0,
              fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { close(fd); return nil }
        return Socket(descriptor: fd, interface: interface)
    }

    private static func send(_ probe: WSDiscoveryProbe, to socket: Socket) -> Bool {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(3702).bigEndian
        address.sin_addr.s_addr = inet_addr("239.255.255.250")
        return probe.data.withUnsafeBytes { bytes in
            withUnsafePointer(to: &address) { target in
                target.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(socket.descriptor, bytes.baseAddress, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == bytes.count
                }
            }
        }
    }

    // Called from a child task, not the main actor. One bounded worker, no credentials.
    static func run(enabled: Bool, deadline: TimeInterval) async -> DiscoveryBatch {
        guard enabled else { return .disabled }
        let interfaces = interfaces()
        let sockets = interfaces.prefix(16).compactMap(makeSocket)
        defer { for socket in sockets { close(socket.descriptor) } }
        guard !sockets.isEmpty else { return .init(items: [], status: .failed) }
        let probes = WSDiscoveryProbe.probes()
        var partial = sockets.count != interfaces.count
        var successfulSend = false
        var failedSockets = Set<Int32>()
        var hosts = Set<String>()
        var packets = 0
        var retransmissions = 0
        var nextSend = ProcessInfo.processInfo.systemUptime
        var interval = Double.random(in: 0.05...0.25)
        var buffer = [UInt8](repeating: 0, count: 32_769)
        while !Task.isCancelled && ProcessInfo.processInfo.systemUptime < deadline {
            let now = ProcessInfo.processInfo.systemUptime
            if retransmissions < 3 && now >= nextSend {
                for socket in sockets where !failedSockets.contains(socket.descriptor) {
                    for probe in probes {
                        if send(probe, to: socket) { successfulSend = true } else { partial = true }
                    }
                }
                retransmissions += 1
                nextSend = now + interval
                interval *= 2
            }
            var descriptors = sockets.map { pollfd(fd: failedSockets.contains($0.descriptor) ? -1 : $0.descriptor, events: Int16(POLLIN), revents: 0) }
            let remaining = min(0.05, max(0, deadline - ProcessInfo.processInfo.systemUptime))
            let ready = poll(&descriptors, nfds_t(descriptors.count), Int32(ceil(remaining * 1000)))
            if ready < 0 { if errno == EINTR { continue }; partial = true; break }
            if ready == 0 { continue }
            for (index, descriptor) in descriptors.enumerated() where descriptor.revents != 0 {
                if descriptor.revents & Int16(POLLERR | POLLHUP | POLLNVAL) != 0 {
                    failedSockets.insert(descriptor.fd); partial = true; continue
                }
                if descriptor.revents & Int16(POLLIN) == 0 { continue }
                var sender = sockaddr_in()
                var length = socklen_t(MemoryLayout<sockaddr_in>.size)
                let count = buffer.withUnsafeMutableBytes { bytes in
                    withUnsafeMutablePointer(to: &sender) { address in
                        address.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            recvfrom(descriptor.fd, bytes.baseAddress, bytes.count, 0, $0, &length)
                        }
                    }
                }
                guard count > 0 else { continue }
                packets += 1
                if packets > 1024 { partial = true; break }
                let local = sockets[index].interface
                let source = sender.sin_addr.s_addr
                let mask = local.mask.s_addr
                let hostBits = source & ~mask
                guard sender.sin_family == AF_INET, source != local.ip.s_addr,
                      source & mask == local.ip.s_addr & mask, hostBits != 0, hostBits != ~mask,
                      count <= 32_768, let host = numericAddress(sender.sin_addr),
                      probes.contains(where: { $0.matches(Data(buffer.prefix(count))) }) else { continue }
                if hosts.count < 256 || hosts.contains(host) { hosts.insert(host) }
                else { partial = true }
            }
            if packets > 1024 || failedSockets.count == sockets.count { break }
        }
        let items = hosts.map { DiscoveryAdvertisement(host: $0, port: 445, name: nil, addresses: [$0], source: .wsDiscovery) }
        return .init(items: items, status: !successfulSend ? .failed : (partial ? .partial : .complete))
    }
}
