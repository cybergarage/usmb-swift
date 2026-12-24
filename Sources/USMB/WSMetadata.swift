// SPDX-License-Identifier: Apache-2.0
import Foundation
import Network

struct WSMetadataHint: Sendable {
    let endpoint: String
    let xaddrs: String
}

/// Only the HTTP endpoint explicitly advertised by this Computer match, on
/// the accepted UDP sender, the WSD port and the same UUID path. Never a URL
/// passed to a URL loader, and never derived from a name or another host.
struct WSMetadataTarget: Sendable, Hashable {
    static let addressing = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
    static let transfer = "http://schemas.xmlsoap.org/ws/2004/09/transfer"
    static let mex = "http://schemas.xmlsoap.org/ws/2004/09/mex"
    static let dpws = "http://schemas.xmlsoap.org/ws/2006/02/devprof"
    let host: String
    let endpoint: String
    let path: String

    private static func uuid(_ value: String) -> UUID? {
        guard value.utf8.count == 36, let uuid = UUID(uuidString: value),
              uuid.uuidString.lowercased() == value.lowercased() else { return nil }
        return uuid
    }

    init?(sender: String, hint: WSMetadataHint) {
        // Check canonical numeric IPv4 rather than allowing DNS or URL normalization.
        let parts = sender.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4, parts.compactMap({ UInt8($0) }).map(String.init).joined(separator: ".") == sender,
              IPv4Address(sender) != nil, hint.endpoint.hasPrefix("urn:uuid:"),
              let expected = Self.uuid(String(hint.endpoint.dropFirst(9))) else { return nil }
        let addresses = hint.xaddrs.split(whereSeparator: \.isWhitespace)
        // Microsoft XAddr validation forbids mixed HTTP/HTTPS lists. This
        // implementation supports HTTP only, so reject the whole mixed list.
        guard !addresses.isEmpty, addresses.allSatisfy({ $0.hasPrefix("http://") }) else { return nil }
        let prefix = "http://\(sender):5357/"
        // Strict literal matching rejects credentials, authority aliases, path traversal,
        // encodings, query/fragment and alternate transport/port. At most one target.
        for address in addresses where address.hasPrefix(prefix) {
            let suffix = String(address.dropFirst(prefix.count))
            // Windows 10/11 advertise a single trailing slash after their
            // UUID. Preserve that exact path, never normalize or follow it.
            let uuidPath = suffix.hasSuffix("/") ? String(suffix.dropLast()) : suffix
            if Self.uuid(uuidPath) == expected {
                host = sender; endpoint = hint.endpoint; path = "/" + suffix; return
            }
        }
        return nil
    }
}

struct WSMetadataRequest: Sendable {
    let target: WSMetadataTarget
    let id = "urn:uuid:\(UUID().uuidString.lowercased())"
    var soap: Data {
        Data("""
        <s:Envelope xmlns:s="\(WSDiscoveryProbe.soap)" xmlns:a="\(WSMetadataTarget.addressing)">
        <s:Header><a:To>\(target.endpoint)</a:To><a:Action>\(WSMetadataTarget.transfer)/Get</a:Action><a:MessageID>\(id)</a:MessageID><a:ReplyTo><a:Address>\(WSMetadataTarget.addressing)/role/anonymous</a:Address></a:ReplyTo><a:From><a:Address>urn:uuid:\(UUID().uuidString.lowercased())</a:Address></a:From></s:Header><s:Body/></s:Envelope>
        """.utf8)
    }
    var http: Data {
        let body = soap
        let header = "POST \(target.path) HTTP/1.1\r\nHost: \(target.host):5357\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: \(body.count)\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n"
        return Data(header.utf8) + body
    }

    func computerName(in data: Data) -> String? {
        guard data.count <= WSMetadataHTTP.maximumBody, !data.contains(0),
              let xml = String(data: data, encoding: .utf8),
              !xml.contains("<!DOCTYPE"), !xml.contains("<!ENTITY") else { return nil }
        let delegate = WSMetadataParser(request: self)
        let parser = XMLParser(data: data)
        parser.shouldProcessNamespaces = true
        parser.shouldReportNamespacePrefixes = true
        parser.shouldResolveExternalEntities = false
        parser.delegate = delegate
        return parser.parse() ? delegate.result : nil
    }
}

private final class WSMetadataParser: NSObject, XMLParserDelegate {
    private struct Element: Equatable { let ns: String; let name: String }
    private struct Node { let element: Element; var text = ""; var nested = false }
    private let request: WSMetadataRequest
    private var nodes: [Node] = []
    private var prefixes: [String: [String]] = [:]
    private var count = 0
    private var invalid = false
    private var action: String?
    private var relates: String?
    private var dialect = false
    private var hostRelationship = false
    private var endpoint: String?
    private var computer: String?
    private var computerType = false
    private var typesSeen = false
    private var referenceSeen = false
    private var hostInvalid = false
    private var name: String?
    private var hostCount = 0
    private let envelope = Element(ns: WSDiscoveryProbe.soap, name: "Envelope")
    private let header = Element(ns: WSDiscoveryProbe.soap, name: "Header")
    private let body = Element(ns: WSDiscoveryProbe.soap, name: "Body")
    private let metadata = Element(ns: WSMetadataTarget.mex, name: "Metadata")
    private let section = Element(ns: WSMetadataTarget.mex, name: "MetadataSection")
    private let relationship = Element(ns: WSMetadataTarget.dpws, name: "Relationship")
    private let host = Element(ns: WSMetadataTarget.dpws, name: "Host")
    private var sectionPath: [Element] { [envelope, body, metadata, section] }
    private var relationshipPath: [Element] { sectionPath + [relationship] }
    private var hostPath: [Element] { relationshipPath + [host] }
    var result: String? {
        guard !invalid, action == WSMetadataTarget.transfer + "/GetResponse", relates == request.id,
              hostCount == 1 else { return nil }
        return name
    }
    init(request: WSMetadataRequest) { self.request = request }
    func parser(_ parser: XMLParser, didStartMappingPrefix prefix: String, toURI namespaceURI: String) {
        prefixes[prefix, default: []].append(namespaceURI)
    }
    func parser(_ parser: XMLParser, didEndMappingPrefix prefix: String) { _ = prefixes[prefix]?.popLast() }
    func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?, qualifiedName qName: String?, attributes attributeDict: [String: String]) {
        count += 1
        if !nodes.isEmpty { nodes[nodes.count - 1].nested = true }
        nodes.append(.init(element: .init(ns: namespaceURI ?? "", name: elementName)))
        if nodes.count > 32 || count > 1024 { invalid = true; parser.abortParsing(); return }
        let path = nodes.map(\.element)
        if path == sectionPath { dialect = attributeDict["Dialect"] == WSMetadataTarget.dpws + "/Relationship" }
        if path == relationshipPath { hostRelationship = dialect && attributeDict["Type"] == WSMetadataTarget.dpws + "/host" }
        if path == hostPath {
            if hostRelationship { hostCount += 1 }
            endpoint = nil; computer = nil; computerType = false; typesSeen = false; referenceSeen = false; hostInvalid = false
        }
        if hostRelationship, path == hostPath + [.init(ns: WSMetadataTarget.addressing, name: "EndpointReference")] {
            if referenceSeen { hostInvalid = true }; referenceSeen = true
        }
    }
    func parser(_ parser: XMLParser, foundCharacters string: String) { if !nodes.isEmpty { nodes[nodes.count - 1].text += string } }
    func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?, qualifiedName qName: String?) {
        let path = nodes.map(\.element)
        guard let node = nodes.popLast() else { invalid = true; return }
        let content = node.text.trimmingCharacters(in: .whitespacesAndNewlines)
        if path == [envelope, header, .init(ns: WSMetadataTarget.addressing, name: "Action")] {
            if action != nil || node.nested { invalid = true }; action = content
        } else if path == [envelope, header, .init(ns: WSMetadataTarget.addressing, name: "RelatesTo")] {
            if relates != nil || node.nested { invalid = true }; relates = content
        } else if hostRelationship, path == hostPath + [.init(ns: WSMetadataTarget.addressing, name: "EndpointReference"), .init(ns: WSMetadataTarget.addressing, name: "Address")] {
            if endpoint != nil || node.nested { hostInvalid = true }; endpoint = content
        } else if hostRelationship, path == hostPath + [.init(ns: WSMetadataTarget.dpws, name: "Types")] {
            if node.nested || typesSeen { hostInvalid = true }; typesSeen = true
            for value in content.split(whereSeparator: \.isWhitespace) {
                let parts = value.split(separator: ":", omittingEmptySubsequences: false)
                let prefix = parts.count == 2 ? String(parts[0]) : ""
                if (parts.count == 1 || parts.count == 2), parts.last == "Computer",
                   prefixes[prefix]?.last == WSDiscoveryProbe.computer { computerType = true }
            }
        } else if hostRelationship, path == hostPath + [.init(ns: WSDiscoveryProbe.computer, name: "Computer")] {
            if computer != nil || node.nested { hostInvalid = true }; computer = content
        } else if hostRelationship, path == hostPath {
            if !hostInvalid, computerType, endpoint == request.target.endpoint, let computer {
                name = Self.parseComputer(computer)
            }
        }
        if path == relationshipPath { hostRelationship = false }
    }

    // [MS-PBSD] §2.2. Only display the computer name; never infer SMB
    // credentials/domain or resolve the returned value as a network destination.
    private static func parseComputer(_ text: String) -> String? {
        let name = String(text.prefix { $0 != "/" && $0 != "\\" })
        let suffix = String(text.dropFirst(name.count))
        guard Self.validNetBIOS(name) else { return nil }
        if suffix != "\\NotJoined" {
            // MS-PBSD §2.2 plus wsdd's slash workgroup spelling.
            guard let prefix = ["/Domain:", "\\Workgroup:", "/Workgroup:"].first(where: { suffix.hasPrefix($0) }),
                  Self.validNetBIOS(String(suffix.dropFirst(prefix.count))) else { return nil }
        }
        return name
    }
    private static func validNetBIOS(_ name: String) -> Bool {
        (1...15).contains(name.utf8.count) && name.utf8.allSatisfy {
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95
        }
    }

}

/// Minimal bounded HTTP response framing. Unrecognized encodings, redirects,
/// challenges and ambiguous headers fail closed. No secondary network requests.
struct WSMetadataHTTP {
    static let maximumBody = 128 * 1024
    static let maximumHeader = 8 * 1024
    static let maximumWire = maximumBody + 32 * 1024
    enum Result: Equatable { case incomplete, invalid, body(Data) }
    static func parse(_ bytes: Data, eof: Bool) -> Result {
        guard bytes.count <= maximumWire else { return .invalid }
        guard let separator = bytes.range(of: Data("\r\n\r\n".utf8)) else {
            return bytes.count > maximumHeader || eof ? .invalid : .incomplete
        }
        guard separator.lowerBound <= maximumHeader,
              let header = String(data: bytes[..<separator.lowerBound], encoding: .ascii) else { return .invalid }
        let lines = header.components(separatedBy: "\r\n")
        guard let line = lines.first else { return .invalid }
        let status = line.split(separator: " ", maxSplits: 2)
        guard status.count >= 2, ["HTTP/1.0", "HTTP/1.1"].contains(String(status[0])), status[1] == "200" else { return .invalid }
        var fields: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":"), colon != line.startIndex else { return .invalid }
            let name = line[..<colon].lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            guard name.utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }),
                  fields[name] == nil else { return .invalid }
            fields[name] = value
        }
        guard fields["content-type"]?.split(separator: ";").first?.trimmingCharacters(in: .whitespaces).lowercased() == "application/soap+xml",
              fields["content-encoding"] == nil || fields["content-encoding"]?.lowercased() == "identity" else { return .invalid }
        let body = Data(bytes[separator.upperBound...])
        if let encoding = fields["transfer-encoding"] {
            guard encoding.lowercased() == "chunked", fields["content-length"] == nil else { return .invalid }
            return chunks(body, eof: eof)
        }
        if let length = fields["content-length"] {
            guard length.utf8.allSatisfy({ (48...57).contains($0) }), let count = Int(length), count > 0,
                  count <= maximumBody, body.count <= count else { return .invalid }
            return body.count == count ? .body(body) : (eof ? .invalid : .incomplete)
        }
        guard body.count <= maximumBody else { return .invalid }
        return eof && !body.isEmpty ? .body(body) : (eof ? .invalid : .incomplete)
    }
    private static func chunks(_ bytes: Data, eof: Bool) -> Result {
        var offset = 0
        var output = Data()
        let crlf = Data("\r\n".utf8)
        for _ in 0..<1024 {
            guard let range = bytes.range(of: crlf, in: offset..<bytes.count) else { return eof || bytes.count - offset > 16 ? .invalid : .incomplete }
            guard range.lowerBound - offset <= 8, let hex = String(data: bytes[offset..<range.lowerBound], encoding: .ascii),
                  !hex.isEmpty, hex.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }),
                  let size = Int(hex, radix: 16), size <= maximumBody - output.count else { return .invalid }
            offset = range.upperBound
            guard bytes.count - offset >= size + 2 else { return eof ? .invalid : .incomplete }
            guard bytes[offset + size ..< offset + size + 2].elementsEqual(crlf) else { return .invalid }
            if size == 0 { return offset + 2 == bytes.count && !output.isEmpty ? .body(output) : .invalid }
            output.append(bytes[offset..<offset + size]); offset += size + 2
        }
        return .invalid
    }
}

protocol WSMetadataTransport: Sendable {
    func exchange(_ request: WSMetadataRequest, deadline: TimeInterval) async -> Data?
}

/// Network.framework TCP only: no system URL proxy, redirects, cookies or
/// credential handler. The accepted target already contains a canonical IP.
struct WSMetadataDirectTransport: WSMetadataTransport {
    func exchange(_ request: WSMetadataRequest, deadline: TimeInterval) async -> Data? {
        let remaining = min(1.0, deadline - ProcessInfo.processInfo.systemUptime)
        guard remaining > 0, !Task.isCancelled, let ip = IPv4Address(request.target.host),
              let port = NWEndpoint.Port(rawValue: 5357) else { return nil }
        let connection = NWConnection(host: .ipv4(ip), port: port, using: .tcp)
        defer { connection.cancel() }
        return await withTaskCancellationHandler {
            await withTaskGroup(of: Data?.self) { group in
                group.addTask { await Self.transfer(request.http, connection: connection) }
                group.addTask { try? await Task.sleep(for: .seconds(remaining)); return nil }
                defer { connection.cancel(); group.cancelAll() }
                return await group.next() ?? nil
            }
        } onCancel: { connection.cancel() }
    }
    private static func transfer(_ request: Data, connection: NWConnection) async -> Data? {
        await withTaskCancellationHandler {
            let (states, emitter) = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingNewest(1))
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready: emitter.yield(true); emitter.finish()
                case .failed, .cancelled: emitter.yield(false); emitter.finish()
                default: break
                }
            }
            guard !Task.isCancelled else { return nil }
            connection.start(queue: DispatchQueue(label: "USMB.WSMetadata"))
            var iterator = states.makeAsyncIterator()
            guard await iterator.next() == true, !Task.isCancelled else { return nil }
            let sent = await withCheckedContinuation { continuation in
                connection.send(content: request, completion: .contentProcessed { continuation.resume(returning: $0 == nil) })
            }
            guard sent else { return nil }
            var data = Data()
            while !Task.isCancelled, data.count <= WSMetadataHTTP.maximumWire {
                let chunk: (Data, Bool)? = await withCheckedContinuation { continuation in
                    connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { bytes, _, complete, error in
                        continuation.resume(returning: error == nil ? (bytes ?? Data(), complete) : nil)
                    }
                }
                guard let (bytes, eof) = chunk else { return nil }
                data.append(bytes)
                switch WSMetadataHTTP.parse(data, eof: eof) {
                case .invalid: return nil
                case .body(let body): return body
                case .incomplete: continue
                }
            }
            return nil
        } onCancel: { connection.cancel() }
    }
}

/// Enrichment is optional. Bound concurrent work and total attempts per scan;
/// missing/bad metadata cannot affect the already accepted IP candidates.
actor WSMetadataEnrichment {
    private let deadline: TimeInterval
    private let transport: any WSMetadataTransport
    private var tasks: [Task<Void, Never>] = []
    private var attempted = Set<String>()
    private var active = 0
    private var pending: [WSMetadataTarget] = []
    private var stopped = false
    private var names: [String: String] = [:]
    init(deadline: TimeInterval, transport: any WSMetadataTransport = WSMetadataDirectTransport()) {
        self.deadline = deadline; self.transport = transport
    }
    func submit(_ target: WSMetadataTarget) {
        guard !stopped, !Task.isCancelled, ProcessInfo.processInfo.systemUptime < deadline,
              attempted.count < 32, attempted.insert(target.host).inserted else { return }
        pending.append(target)
        startNext()
    }
    private func startNext() {
        while !stopped, active < 4, !pending.isEmpty, ProcessInfo.processInfo.systemUptime < deadline {
            let target = pending.removeFirst()
            active += 1
            tasks.append(Task { [transport, deadline] in
                let request = WSMetadataRequest(target: target)
                let response = await transport.exchange(request, deadline: deadline)
                if !Task.isCancelled, let response, let name = request.computerName(in: response) { names[target.host] = name }
                active -= 1
                startNext()
            })
        }
    }
    func finish() async -> [String: String] {
        stopped = true
        pending.removeAll()
        let running = tasks
        if Task.isCancelled || ProcessInfo.processInfo.systemUptime >= deadline {
            for task in running { task.cancel() }
        }
        await withTaskCancellationHandler {
            for task in running { await task.value }
        } onCancel: { for task in running { task.cancel() } }
        tasks.removeAll()
        return names
    }
}
