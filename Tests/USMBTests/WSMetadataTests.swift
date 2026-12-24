// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest
@testable import USMB

final class WSMetadataTests: XCTestCase {
    private let uuid = "12345678-a123-4b56-8910-abcdef123456"
    private let sender = "192.0.2.10"
    private var endpoint: String { "urn:uuid:" + uuid }
    private var url: String { "http://\(sender):5357/\(uuid)" }
    private var target: WSMetadataTarget { .init(sender: sender, hint: .init(endpoint: endpoint, xaddrs: url))! }
    private func probeResponse(_ probe: WSDiscoveryProbe, _ body: String) -> Data {
        Data("""
        <s:Envelope xmlns:s="\(WSDiscoveryProbe.soap)" xmlns:a="\(probe.addressing)" xmlns:d="\(probe.discovery)" xmlns:p="\(WSDiscoveryProbe.computer)"><s:Header><a:Action>\(probe.discovery)/ProbeMatches</a:Action><a:RelatesTo>\(probe.id)</a:RelatesTo></s:Header><s:Body><d:ProbeMatches>\(body)</d:ProbeMatches></s:Body></s:Envelope>
        """.utf8)
    }
    private func match(type: String, endpoint: String, url: String) -> String {
        "<d:ProbeMatch><a:EndpointReference><a:Address>\(endpoint)</a:Address></a:EndpointReference><d:Types>\(type)</d:Types><d:XAddrs>\(url)</d:XAddrs></d:ProbeMatch>"
    }
    private func metadata(_ request: WSMetadataRequest, computer: String = "WINDOWS-11\\Workgroup:WORKGROUP", endpoint: String? = nil,
                          relation: String? = nil, action: String? = nil, type: String = "p:Computer", dialect: String? = nil) -> Data {
        Data("""
        <s:Envelope xmlns:s="\(WSDiscoveryProbe.soap)" xmlns:a="\(WSMetadataTarget.addressing)" xmlns:x="\(WSMetadataTarget.mex)" xmlns:d="\(WSMetadataTarget.dpws)" xmlns:p="\(WSDiscoveryProbe.computer)"><s:Header><a:Action>\(action ?? WSMetadataTarget.transfer + "/GetResponse")</a:Action><a:RelatesTo>\(relation ?? request.id)</a:RelatesTo></s:Header><s:Body><x:Metadata><x:MetadataSection Dialect="\(dialect ?? WSMetadataTarget.dpws + "/Relationship")"><d:Relationship Type="\(WSMetadataTarget.dpws)/host"><d:Host><a:EndpointReference><a:Address>\(endpoint ?? request.target.endpoint)</a:Address></a:EndpointReference><d:Types>\(type)</d:Types><p:Computer>\(computer)</p:Computer></d:Host></d:Relationship></x:MetadataSection></x:Metadata></s:Body></s:Envelope>
        """.utf8)
    }
    func testSameMatchHintsNotCrossAssociated() {
        let p = WSDiscoveryProbe.probes()[0]
        let valid = match(type: "p:Computer", endpoint: endpoint, url: url)
        let got = p.parse(probeResponse(p, valid))
        XCTAssertEqual(got?.count, 1)
        XCTAssertEqual(got?.first.flatMap { WSMetadataTarget(sender: sender, hint: $0) }, target)
        let other = match(type: "p:Printer", endpoint: endpoint, url: url)
        let noURL = "<d:ProbeMatch><d:Types>p:Computer</d:Types></d:ProbeMatch>"
        XCTAssertEqual(p.parse(probeResponse(p, other + noURL))?.count, 0)
        XCTAssertTrue(p.matches(probeResponse(p, noURL)))
        XCTAssertNil(p.parse(probeResponse(p, other)))
        let dup = valid.replacingOccurrences(of: "</d:ProbeMatch>", with: "<d:XAddrs>\(url)</d:XAddrs></d:ProbeMatch>")
        XCTAssertEqual(p.parse(probeResponse(p, dup))?.count, 0)
    }
    func testLiteralEndpointValidation() {
        let malformed = ["http://192.0.2.11:5357/\(uuid)", "https://\(sender):5357/\(uuid)",
                         "http://\(sender):80/\(uuid)", "http://\(sender):5357/other", url + "?q=1", url + "#x", url + "//", url + "/other",
                         "http://user@\(sender):5357/\(uuid)", "http://\(sender):5357/../\(uuid)", "http://example.test:5357/\(uuid)",
                         "http://192.000.2.10:5357/\(uuid)", "http://\(sender):5357/%31\(uuid.dropFirst())"]
        for value in malformed { XCTAssertNil(WSMetadataTarget(sender: sender, hint: .init(endpoint: endpoint, xaddrs: value)), value) }
        XCTAssertNil(WSMetadataTarget(sender: sender, hint: .init(endpoint: "urn:uuid:invalid", xaddrs: url)))
        XCTAssertEqual(WSMetadataTarget(sender: sender, hint: .init(endpoint: endpoint, xaddrs: malformed[0] + " " + url)), target)
        XCTAssertNil(WSMetadataTarget(sender: sender, hint: .init(endpoint: endpoint, xaddrs: url + " " + malformed[1])))
        let windowsTarget = WSMetadataTarget(sender: sender, hint: .init(endpoint: endpoint, xaddrs: url + "/"))
        XCTAssertEqual(windowsTarget?.path, "/" + uuid + "/")
        XCTAssertTrue(String(decoding: WSMetadataRequest(target: windowsTarget!).http, as: UTF8.self).hasPrefix("POST /" + uuid + "/ HTTP/1.1"))
    }
    func testRequestAndCorrelatedComputerNameOnly() {
        let request = WSMetadataRequest(target: target)
        let wire = String(decoding: request.http, as: UTF8.self)
        XCTAssertTrue(wire.hasPrefix("POST /\(uuid) HTTP/1.1\r\nHost: \(sender):5357\r\n"))
        XCTAssertTrue(wire.contains("\(WSMetadataTarget.transfer)/Get"))
        XCTAssertTrue(wire.contains(request.id))
        XCTAssertTrue(wire.contains(endpoint))
        XCTAssertEqual(request.computerName(in: metadata(request)), "WINDOWS-11")
        XCTAssertEqual(request.computerName(in: metadata(request, computer: "COMPUTER/Domain:EXAMPLE")), "COMPUTER")
        XCTAssertEqual(request.computerName(in: metadata(request, computer: "PC\\NotJoined")), "PC")
        XCTAssertNil(request.computerName(in: metadata(request, endpoint: "urn:uuid:other")))
        XCTAssertNil(request.computerName(in: metadata(request, relation: "urn:uuid:other")))
        XCTAssertNil(request.computerName(in: metadata(request, action: "urn:wrong")))
        XCTAssertNil(request.computerName(in: metadata(request, type: "d:Printer")))
        XCTAssertNil(request.computerName(in: metadata(request, dialect: "urn:wrong")))
        XCTAssertNil(request.computerName(in: metadata(request, computer: "PC/name")))
        XCTAssertNil(request.computerName(in: metadata(request, computer: "PC/Domain:BAD/OTHER")))
        XCTAssertNil(request.computerName(in: metadata(request, computer: "NAME-EXCEEDS-15-CHARS\\NotJoined")))
        XCTAssertNil(request.computerName(in: metadata(request, computer: "bad\u{202E}name\\NotJoined")))
        let valid = String(decoding: metadata(request), as: UTF8.self)
        for invalid in ["<!DOCTYPE s:Envelope [<!ENTITY fake 'name'>]>" + valid,
                        valid.replacingOccurrences(of: "<p:Computer>", with: "<p:Computer xmlns:p=\"urn:wrong\">"),
                        valid.replacingOccurrences(of: "</p:Computer>", with: "</p:Computer><p:Computer>OTHER\\NotJoined</p:Computer>"),
                        valid.replacingOccurrences(of: "<d:Host>", with: "<d:Hosted>").replacingOccurrences(of: "</d:Host>", with: "</d:Hosted>")]
        { XCTAssertNil(request.computerName(in: Data(invalid.utf8))) }
    }
    func testHTTPBoundedFraming() {
        let header = "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\n"
        func check(_ value: String, _ eof: Bool = false) -> WSMetadataHTTP.Result { WSMetadataHTTP.parse(Data(value.utf8), eof: eof) }
        XCTAssertEqual(check(header + "Content-Length: 4\r\n\r\nabc"), .incomplete)
        XCTAssertEqual(check(header + "Content-Length: 4\r\n\r\nabcd"), .body(Data("abcd".utf8)))
        XCTAssertEqual(check(header + "Content-Length: 4\r\n\r\nabc", true), .invalid)
        XCTAssertEqual(check(header + "Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n"), .body(Data("abcd".utf8)))
        XCTAssertEqual(check(header + "Transfer-Encoding: chunked\r\n\r\n2\r\na"), .incomplete)
        for bad in [header + "Content-Length: 999999\r\n\r\n", header + "Content-Length: 1\r\nContent-Length: 2\r\n\r\n",
                    header + "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", header + "Transfer-Encoding: chunked\r\n\r\nFFFFFFFF\r\n",
                    "HTTP/1.1 302 Found\r\nLocation: http://elsewhere\r\n\r\n", "HTTP/1.1 401 Unauthorized\r\n\r\n",
                    header + "Content-Encoding: gzip\r\n\r\n"] { XCTAssertEqual(check(bad), .invalid, bad) }
    }
    @MainActor
    func testInjectedTransportEnrichmentAndFallback() async throws {
        let recorder = FakeWSMetadataTransport()
        let worker = WSMetadataEnrichment(deadline: ProcessInfo.processInfo.systemUptime + 2, transport: recorder)
        await worker.submit(target)
        await worker.submit(target)
        let names = await worker.finish()
        XCTAssertEqual(names, [sender: "FIXTURE-PC"])
        let calls = await recorder.count
        XCTAssertEqual(calls, 1)
        let unavailable = WSMetadataEnrichment(deadline: ProcessInfo.processInfo.systemUptime + 2, transport: FakeWSMetadataTransport(fail: true))
        await unavailable.submit(target)
        let fallback = await unavailable.finish()
        XCTAssertTrue(fallback.isEmpty)
    }
    func testBonJourNamesPreferredAndIPFallback() {
        let result = DiscoveryAdvertisement.combine([
          .init(host: "nas.local.", port: 445, name: "Z-Bonjour", addresses: [sender], source: .bonjour),
          .init(host: sender, port: 445, name: "A-Windows", addresses: [sender], source: .wsDiscovery),
          .init(host: "192.0.2.11", port: 445, name: nil, addresses: ["192.0.2.11"], source: .wsDiscovery)])
        XCTAssertEqual(result[0].host, "192.0.2.11")
        XCTAssertEqual(result[0].names, [])
        XCTAssertEqual(result[1].names, ["Z-Bonjour", "A-Windows"])
    }
}

private actor FakeWSMetadataTransport: WSMetadataTransport {
    var count = 0
    let fail: Bool
    init(fail: Bool = false) { self.fail = fail }
    func exchange(_ request: WSMetadataRequest, deadline: TimeInterval) async -> Data? {
        count += 1
        guard !fail, !Task.isCancelled else { return nil }
        return Data("""
        <s:Envelope xmlns:s="\(WSDiscoveryProbe.soap)" xmlns:a="\(WSMetadataTarget.addressing)" xmlns:x="\(WSMetadataTarget.mex)" xmlns:d="\(WSMetadataTarget.dpws)" xmlns:p="\(WSDiscoveryProbe.computer)"><s:Header><a:Action>\(WSMetadataTarget.transfer)/GetResponse</a:Action><a:RelatesTo>\(request.id)</a:RelatesTo></s:Header><s:Body><x:Metadata><x:MetadataSection Dialect="\(WSMetadataTarget.dpws)/Relationship"><d:Relationship Type="\(WSMetadataTarget.dpws)/host"><d:Host><a:EndpointReference><a:Address>\(request.target.endpoint)</a:Address></a:EndpointReference><d:Types>p:Computer</d:Types><p:Computer>FIXTURE-PC/Domain:TEST</p:Computer></d:Host></d:Relationship></x:MetadataSection></x:Metadata></s:Body></s:Envelope>
        """.utf8)
    }
}
