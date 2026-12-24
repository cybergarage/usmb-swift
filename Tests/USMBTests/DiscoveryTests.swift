// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest
@testable import USMB

final class DiscoveryTests: XCTestCase {
    private func response(_ probe: WSDiscoveryProbe, types: String = "other:Device p:Computer", relation: String? = nil,
                          action: String? = nil, typeNamespace: String = WSDiscoveryProbe.computer) -> Data {
        Data("""
        <s:Envelope xmlns:s="\(WSDiscoveryProbe.soap)" xmlns:a="\(probe.addressing)" xmlns:d="\(probe.discovery)" xmlns:p="\(typeNamespace)" xmlns:other="urn:device">
          <s:Header><a:Action>\(action ?? probe.discovery + "/ProbeMatches")</a:Action><a:RelatesTo>\(relation ?? probe.id)</a:RelatesTo></s:Header>
          <s:Body><d:ProbeMatches><d:ProbeMatch><a:EndpointReference><a:Address>urn:uuid:synthetic</a:Address></a:EndpointReference>
          <d:Types>\(types)</d:Types><d:XAddrs>http://192.0.2.10:5357/test</d:XAddrs></d:ProbeMatch></d:ProbeMatches></s:Body>
        </s:Envelope>
        """.utf8)
    }
    func testBothProbeVersionsAndCorrelatedComputerMatches() {
        let probes = WSDiscoveryProbe.probes()
        XCTAssertNotEqual(probes[0].id, probes[1].id)
        for probe in probes {
            let request = String(decoding: probe.data, as: UTF8.self)
            XCTAssertTrue(request.contains(probe.id))
            XCTAssertTrue(request.contains(probe.discovery + "/Probe"))
            XCTAssertTrue(request.contains("pub:Computer"))
            XCTAssertTrue(probe.matches(response(probe)))
            XCTAssertFalse(probe.matches(response(probe, relation: "urn:uuid:unrelated")))
            XCTAssertFalse(probe.matches(response(probe, action: probe.discovery + "/Hello")))
            XCTAssertFalse(probe.matches(response(probe, types: "other:Printer")))
            XCTAssertFalse(probe.matches(response(probe, types: "p:Computer", typeNamespace: "urn:wrong")))
            XCTAssertFalse(probe.matches(response(probe, types: "unbound:Computer")))
            XCTAssertFalse(probe.matches(Data(repeating: 65, count: 32_769)))
            XCTAssertFalse(probe.matches(Data(String(decoding: response(probe), as: UTF8.self).utf16.flatMap { [UInt8(truncatingIfNeeded: $0), UInt8(truncatingIfNeeded: $0 >> 8)] })))
        }
        XCTAssertFalse(probes[0].matches(response(probes[1])))
    }
    func testMalformedXMLAndNonStructuralMatchesRejected() {
        let probe = WSDiscoveryProbe.probes()[0]
        let valid = String(decoding: response(probe), as: UTF8.self)
        let cases = [
            valid.replacingOccurrences(of: "<d:Types>", with: "<d:Extension><d:Types>").replacingOccurrences(of: "</d:Types>", with: "</d:Types></d:Extension>"),
            valid.replacingOccurrences(of: "</s:Header>", with: "<a:RelatesTo>\(probe.id)</a:RelatesTo></s:Header>"),
            valid.replacingOccurrences(of: "<s:Envelope", with: "<!DOCTYPE s:Envelope [<!ENTITY x 'bad'>]><s:Envelope"),
            String(valid.dropLast(3)),
            valid.replacingOccurrences(of: "<d:Types>", with: "<d:Types xmlns:p=\"urn:wrong\">")
        ]
        for value in cases { XCTAssertFalse(probe.matches(Data(value.utf8)), value) }
    }
    func testEndpointCombinationOnlyByResolvedAddressAndPort() {
        let items: [DiscoveryAdvertisement] = [
            .init(host: "NAS.local.", port: 445, name: "NAS", addresses: ["192.0.2.10"], source: .bonjour),
            .init(host: "nas.local", port: 445, name: "NAS Ethernet", addresses: ["192.0.2.11"], source: .bonjour),
            .init(host: "nas.local.", port: 1445, name: "Different port", addresses: ["192.0.2.10"], source: .bonjour),
            .init(host: "other.local.", port: 445, name: "NAS", addresses: ["192.0.2.20"], source: .bonjour),
            .init(host: "192.0.2.10", port: 445, name: nil, addresses: ["192.0.2.10"], source: .wsDiscovery),
            .init(host: "192.0.2.30", port: 445, name: nil, addresses: ["192.0.2.30"], source: .wsDiscovery),
            .init(host: "192.0.2.30", port: 445, name: nil, addresses: ["192.0.2.30"], source: .wsDiscovery)
        ]
        let combined = DiscoveryAdvertisement.combine(items)
        XCTAssertEqual(combined.map(\.host), ["192.0.2.30", "nas.local.", "nas.local.", "other.local."])
        XCTAssertEqual(combined[0].sources, [.wsDiscovery])
        XCTAssertEqual(combined[0].names, [])
        XCTAssertEqual(combined[1].sources, [.bonjour, .wsDiscovery])
        XCTAssertEqual(combined[1].addresses, ["192.0.2.10", "192.0.2.11"])
        XCTAssertEqual(combined[1].names, ["NAS", "NAS Ethernet"])
        XCTAssertEqual(combined[2].sources, [.bonjour])
        XCTAssertEqual(combined[3].sources, [.bonjour])
    }
    @MainActor
    func testDisabledAndInvalidTimeout() async throws {
        let result = try await SMBDiscovery.search(timeout: 1, protocols: [])
        XCTAssertEqual(result.bonjour, .disabled)
        XCTAssertEqual(result.wsDiscovery, .disabled)
        XCTAssertTrue(result.endpoints.isEmpty)
        do {
            _ = try await SMBDiscovery.search(timeout: 0, protocols: [])
            XCTFail("invalid timeout")
        } catch SMBDiscoveryError.invalidTimeout {}
    }
}
