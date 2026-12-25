// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest
@testable import USMB

@MainActor
final class GuestSessionTests: XCTestCase {
    func testGuestEndpointRejectsNonLocalOrNonCanonicalAddress() throws {
        let trust = SMB21ReadOnlyClient.GuestTrust.callerAcceptsUnsignedUnauthenticatedLocalEndpoint
        for ip in ["192.168.1.10", "10.0.0.4", "172.16.10.3", "172.31.0.1", "169.254.1.10", "127.0.0.1"] {
            XCTAssertNoThrow(try SMB21ReadOnlyClient.GuestEndpoint(host: ip, share: "photo", trust: trust))
        }
        for ip in ["", "example.test", "server.local.", "8.8.8.8", "172.15.1.1", "172.32.0.1",
                   "192.168.01.1", "192.168.0.255", "192.168.0.0", "127.0.0.2", "169.254.0.1",
                   "::1", "::ffff:192.168.1.1", "192.168.1.1 ", "+192.168.1.1", "10.1.1"] {
            XCTAssertThrowsError(try SMB21ReadOnlyClient.GuestEndpoint(host: ip, share: "photo", trust: trust)) {
                XCTAssertEqual($0 as? SMB21GuestError, .invalidLocalIPv4)
            }
        }
    }

    private func header(_ command: SMB2Command, _ id: UInt64, session: UInt64 = 17,
                        status: SMBStatus = .success, tree: UInt32 = 0) -> WireWriter {
        var w = WireWriter(data: SMB2Header.synchronousRequest(command: command, messageID: id, sessionID: session))
        w.data[16] = 1
        var field = WireWriter(); field.put(status.rawValue)
        w.data.replaceSubrange(8..<12, with: field.data)
        field = WireWriter(); field.put(tree)
        w.data.replaceSubrange(36..<40, with: field.data)
        return w
    }

    private func wrap(_ tag: UInt8, _ value: Data) -> Data { Data([tag, UInt8(value.count)]) + value }
    private let oid = Data([6, 10, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10])

    private func negotiate(required: Bool = false) -> Data {
        let offer = wrap(0x60, Data([6, 6, 0x2b, 6, 1, 5, 5, 2]) + wrap(0xa0, wrap(0x30, wrap(0xa0, wrap(0x30, oid)))))
        var w = header(.negotiate, 0, session: 0)
        w.put(UInt16(65)); w.put(UInt16(required ? 3 : 1)); w.put(UInt16(0x0210)); w.put(UInt16(0))
        w.data.append(Data(repeating: 1, count: 16)); w.put(UInt32(4))
        for _ in 0..<3 { w.put(UInt32(65_536)) }
        w.put(UInt64(0)); w.put(UInt64(0)); w.put(UInt16(128)); w.put(UInt16(offer.count)); w.put(UInt32(0))
        w.data.append(offer); return w.data
    }

    private func ntlmChallenge() -> Data {
        var w = WireWriter(data: NTLMNegotiateMessage.signature)
        w.put(UInt32(2)); w.put(UInt64(0)); w.put(UInt32(0x2008_0205))
        w.put(UInt64(42)); w.put(UInt64(0)); w.put(UInt64(0))
        return w.data
    }

    private func setup(_ id: UInt64, flags: UInt16, session: UInt64 = 17, token: Data? = nil) -> Data {
        let continuing = id == 1
        let payload = token ?? (continuing
            ? wrap(0xa1, wrap(0x30, Data([0xa0, 3, 0x0a, 1, 1]) + wrap(0xa1, oid) + wrap(0xa2, wrap(4, ntlmChallenge()))))
            : Data([0xa1, 7, 0x30, 5, 0xa0, 3, 0x0a, 1, 0]))
        var w = header(.sessionSetup, id, session: session, status: continuing ? .moreProcessingRequired : .success)
        w.put(UInt16(9)); w.put(flags); w.put(UInt16(72)); w.put(UInt16(payload.count)); w.data.append(payload)
        return w.data
    }

    private func tree(_ command: SMB2Command, _ id: UInt64) -> Data {
        var w = header(command, id, tree: command == .logoff ? 0 : 29)
        if command == .treeConnect {
            w.put(UInt16(16)); w.put(UInt8(1)); w.put(UInt8(0))
            for _ in 0..<3 { w.put(UInt32(0)) }
        } else { w.put(UInt16(4)); w.put(UInt16(0)) }
        return w.data
    }

    func testTwoStepAnonymousTokenHasNoIdentityOrCredentialAndFlagsAreReported() async throws {
        for (flags, access): (UInt16, SMB21SessionAccess) in [(1, .unsignedGuest), (2, .unsignedAnonymous), (0, .unsignedUnclassified)] {
            let transport = GuestFixture([negotiate(), setup(1, flags: 0), setup(2, flags: flags),
                                          tree(.treeConnect, 3), tree(.treeDisconnect, 4), tree(.logoff, 5)])
            let share = try SMB2SharePath(server: "127.0.0.1", share: "photos")
            let session = try await SMB21SignedSession.establishGuest(over: transport, restrictedShare: share)
            XCTAssertEqual(session.access, access)
            let handle = try await session.connectDisk(share)
            try await session.disconnectDisk(handle); try await session.logoff()
            let requests = await transport.requests
            XCTAssertEqual(try requests.map { try SMB2Header(decoding: $0).messageID }, [0,1,2,3,4,5])
            XCTAssertEqual(WireReader(requests[0]).le(68, as: UInt16.self), 1)
            XCTAssertEqual(requests[1][67], 1); XCTAssertEqual(requests[2][67], 1)
            let offset = try XCTUnwrap(requests[2].range(of: NTLMNegotiateMessage.signature)?.lowerBound)
            let ntlm = WireReader(requests[2].subdata(in: offset..<requests[2].count))
            XCTAssertEqual(ntlm.count, 73)
            XCTAssertEqual(ntlm.le(8, as: UInt32.self), 3)
            XCTAssertEqual(ntlm.le(12, as: UInt16.self), 1)
            for field in [20, 28, 36, 44, 52] {
                XCTAssertEqual(ntlm.le(field, as: UInt64.self), 0)
            }
            XCTAssertEqual(ntlm.le(60, as: UInt32.self) & 0x800, 0x800)
            XCTAssertEqual(ntlm.data[72], 0)
            for packet in requests { XCTAssertEqual(try SMB2Header(decoding: packet).flags, 0); XCTAssertTrue(packet[48..<64].allSatisfy { $0 == 0 }) }
            let closed = await transport.closed
            XCTAssertTrue(closed)
        }
    }

    func testGuestFailsClosedOnRequiredSigningOrUnexpectedSession() async throws {
        let share = try SMB2SharePath(server: "127.0.0.1", share: "photos")
        let required = GuestFixture([negotiate(required: true)])
        do { _ = try await SMB21SignedSession.establishGuest(over: required, restrictedShare: share); XCTFail("accepted required signing") }
        catch { XCTAssertEqual(error as? SMB21GuestError, .signingRequired) }
        let count = await required.requests.count, closed = await required.closed
        XCTAssertEqual(count, 1); XCTAssertTrue(closed)
        var signed = setup(2, flags: 0); signed[16] = 9
        var nonzeroSig = setup(2, flags: 2); nonzeroSig[48] = 1
        for final in [setup(2, flags: 3), setup(2, flags: 4), setup(2, flags: 0x80),
                      setup(2, flags: 1, session: 18), signed, nonzeroSig,
                      setup(2, flags: 1, token: Data([0xa1, 7, 0x30, 5, 0xa0, 3, 0x0a, 1, 3]))] {
            let transport = GuestFixture([negotiate(), setup(1, flags: 0), final])
            do { _ = try await SMB21SignedSession.establishGuest(over: transport, restrictedShare: share); XCTFail("accepted unexpected session") }
            catch { /* exact type is not important; never issue a tree request */ }
            let requests = await transport.requests.count, closed = await transport.closed
            XCTAssertEqual(requests, 3); XCTAssertTrue(closed)
        }
    }

    func testGuestPersistentFileUsesUnsignedReadOnlyRanges() async throws {
        var opened = header(.create, 4, tree: 29)
        opened.put(UInt16(89)); opened.put(UInt16(0)); opened.put(UInt32(1))
        for _ in 0..<5 { opened.put(UInt64(0)) }
        opened.put(UInt64(6)); opened.put(UInt32(0)); opened.put(UInt32(0))
        opened.put(UInt64(21)); opened.put(UInt64(22)); opened.put(UInt32(0)); opened.put(UInt32(0))
        func reply(_ id: UInt64, bytes: Data) -> Data {
            var w = header(.read, id, tree: 29)
            w.put(UInt16(17)); w.put(UInt8(80)); w.put(UInt8(0))
            w.put(UInt32(bytes.count)); w.put(UInt64(0)); w.data.append(bytes)
            return w.data
        }
        var closed = header(.close, 7, tree: 29)
        closed.put(UInt16(60)); closed.data.append(Data(repeating: 0, count: 58))
        let transport = GuestFixture([negotiate(), setup(1, flags: 0), setup(2, flags: 1),
                                      tree(.treeConnect, 3), opened.data,
                                      reply(5, bytes: Data([4, 5])), reply(6, bytes: Data([1, 2])),
                                      closed.data, tree(.treeDisconnect, 8), tree(.logoff, 9)])
        let share = try SMB2SharePath(server: "127.0.0.1", share: "photos")
        let session = try await SMB21SignedSession.establishGuest(over: transport, restrictedShare: share)
        let disk = try await session.connectDisk(share)
        let client = SMB21ReadOnlyClient(session: session, tree: disk)
        XCTAssertEqual(client.access, .unsignedGuest)
        let file = try await client.openFile(components: ["sample.bin"])
        XCTAssertEqual(file.size, 6)
        let first = try await client.read(file, offset: 4, maximumBytes: 2)
        let second = try await client.read(file, offset: 1, maximumBytes: 2)
        XCTAssertEqual(first.data, Data([4, 5]))
        XCTAssertEqual(second.data, Data([1, 2]))
        XCTAssertEqual(second.fileSizeAtOpen, 6)
        try await client.closeFile(file)
        try await client.disconnect()
        let requests = await transport.requests
        XCTAssertEqual(try requests.map { try SMB2Header(decoding: $0).command },
                       [.negotiate, .sessionSetup, .sessionSetup, .treeConnect, .create,
                        .read, .read, .close, .treeDisconnect, .logoff])
        for packet in requests {
            XCTAssertEqual(try SMB2Header(decoding: packet).flags, 0)
            XCTAssertTrue(packet[48..<64].allSatisfy { $0 == 0 })
        }
        XCTAssertEqual(WireReader(requests[4]).le(88, as: UInt32.self), 0x81)
        XCTAssertEqual(WireReader(requests[4]).le(100, as: UInt32.self), 1)
        XCTAssertEqual(requests[5...6].map { WireReader($0).le(72, as: UInt64.self) }, [4, 1])
        let didClose = await transport.closed
        XCTAssertTrue(didClose)
    }

    func testGuestUnsignedReplyCorrelationAndNoWrites() throws {
        let key = SMB21GuestWireProtection()
        let exchange = SMB2ReadExchange(messageID: 5, sessionID: 17, treeID: 29, supportsMultiCredit: false)
        let operation = SMB2ReadOnlyOpen(exchange: exchange, path: try SMB2ReadOnlyPath(components: ["file.txt"]))
        let packet = try operation.encode(using: key)
        XCTAssertEqual(WireReader(packet).le(88, as: UInt32.self), 0x81)
        XCTAssertEqual(WireReader(packet).le(100, as: UInt32.self), 1)
        XCTAssertEqual(try SMB2Header(decoding: packet).flags, 0)
        var reply = header(.create, 5, tree: 29).data
        XCTAssertNoThrow(try exchange.verified(reply, command: .create, key: key))
        reply[48] = 1
        XCTAssertThrowsError(try exchange.verified(reply, command: .create, key: key))
        reply[48] = 0; reply[24] = 6
        XCTAssertThrowsError(try exchange.verified(reply, command: .create, key: key))
        XCTAssertThrowsError(try exchange.verified(header(.create, 5, tree: 29).data, command: .create,
                                                    key: SMB21SigningKey(Data(repeating: 0, count: 16))))
    }
}

private actor GuestFixture: SMB2Transport {
    let replies: [Data]
    private(set) var requests: [Data] = []
    private(set) var closed = false
    init(_ replies: [Data]) { self.replies = replies }
    func exchange(_ request: Data) throws -> Data {
        guard !closed, requests.count < replies.count else { throw USMBError.transportClosed }
        let response = replies[requests.count]; requests.append(request); return response
    }
    func close() { closed = true }
}
