#if canImport(CryptoKit)
import Foundation
import XCTest
@testable import USMB

@MainActor
final class SignedSessionTests: XCTestCase {
    private func replyHeader(_ command: SMB2Command, status: SMBStatus = .success, messageID: UInt64, sessionID: UInt64) -> WireWriter {
        var writer = WireWriter(data: SMB2Header.synchronousRequest(command: command, messageID: messageID, sessionID: sessionID))
        writer.data[16] = 1
        var raw = WireWriter()
        raw.put(status.rawValue)
        writer.data.replaceSubrange(8..<12, with: raw.data)
        return writer
    }

    private func negotiation() -> Data {
        var writer = replyHeader(.negotiate, messageID: 0, sessionID: 0)
        writer.put(UInt16(65)); writer.put(UInt16(3))
        writer.put(UInt16(0x0210)); writer.put(UInt16(0))
        writer.data.append(Data(repeating: 0x01, count: 16))
        writer.put(UInt32(4))
        for _ in 0..<3 { writer.put(UInt32(65_536)) }
        writer.put(UInt64(0)); writer.put(UInt64(0))
        writer.put(UInt16(128)); writer.put(UInt16(1)); writer.put(UInt32(0))
        writer.data.append(0x60)
        return writer.data
    }

    private func setup(_ id: UInt64, session: UInt64 = 17, continuing: Bool = false, flags: UInt16 = 0) -> Data {
        var writer = replyHeader(.sessionSetup, status: continuing ? .moreProcessingRequired : .success, messageID: id, sessionID: session)
        writer.put(UInt16(9)); writer.put(flags); writer.put(UInt16(72)); writer.put(UInt16(1))
        writer.data.append(continuing ? 0xa1 : 0xa2)
        return writer.data
    }

    private func logoff(_ id: UInt64) -> Data {
        var writer = replyHeader(.logoff, messageID: id, sessionID: 17)
        writer.put(UInt16(4)); writer.put(UInt16(0))
        return writer.data
    }

    private func treeReply(_ command: SMB2Command, _ id: UInt64, tree: UInt32 = 29,
                           credits: UInt16 = 1, shareType: UInt8 = 1) -> Data {
        var writer = replyHeader(command, messageID: id, sessionID: 17)
        var treeField = WireWriter()
        treeField.put(tree)
        writer.data.replaceSubrange(36..<40, with: treeField.data)
        var creditField = WireWriter()
        creditField.put(credits)
        writer.data.replaceSubrange(14..<16, with: creditField.data)
        if command == .treeConnect {
            writer.put(UInt16(16)); writer.put(shareType); writer.put(UInt8(0))
            for _ in 0..<3 { writer.put(UInt32(0)) }
        } else {
            writer.put(UInt16(4)); writer.put(UInt16(0))
        }
        return writer.data
    }

    #if canImport(Network)
    private func publicClient(with replies: [Data], pauseAt: Int? = nil,
                              injectedFailure: (request: Int, error: USMBError)? = nil)
        async throws -> (SMB21ReadOnlyClient, SessionFixture) {
        let key = try SMB21SigningKey(Data(0..<16))
        let transport = SessionFixture(replies: [negotiation(), try key.sign(setup(1)),
            try key.sign(treeReply(.treeConnect, 2))] + replies, pauseAt: pauseAt, injectedFailure: injectedFailure)
        let session = try await SMB21SignedSession.establish(over: transport, authenticatingWith: TokenFixture(key: key))
        let tree = try await session.connectDisk(SMB2SharePath(server: "127.0.0.1", share: "fixtures"))
        return (SMB21ReadOnlyClient(session: session, tree: tree), transport)
    }

    func testReadOnlyClientRejectsInvalidInputsAndUnsignedWire() async throws {
        XCTAssertThrowsError(try SMB21ReadOnlyClient.Endpoint(
            host: "127.0.0.1", port: 445, share: "fixtures", trust: .requireIndependentServerIdentity)) {
            XCTAssertEqual($0 as? SMB21ReadOnlyError, .unsupportedTrust)
        }
        XCTAssertThrowsError(try SMB21ReadOnlyClient.Endpoint(
            host: "127.0.0.1", port: 0, share: "fixtures", trust: .callerTrustsThisEndpoint)) {
            XCTAssertEqual($0 as? SMB21ReadOnlyError, .invalidEndpoint)
        }
        let credentials = try SMB21ReadOnlyClient.Credentials(user: "SyntheticUser", domain: "", password: "test-secret")
        XCTAssertEqual(Mirror(reflecting: credentials).children.count, 0)
        XCTAssertFalse(String(reflecting: credentials).contains("test-secret"))
        let (client, transport) = try await publicClient(with: [treeReply(.create, 3)])
        do { _ = try await client.fileMetadata(components: ["..", "outside"]); XCTFail("expected invalid path") }
        catch { XCTAssertEqual(error as? SMB21ReadOnlyError, .invalidPath) }
        do { _ = try await client.read(components: ["file"], offset: .max, maximumBytes: 1); XCTFail("expected range rejection") }
        catch { XCTAssertEqual(error as? SMB21ReadOnlyError, .invalidRange) }
        let before = await transport.requests.count
        XCTAssertEqual(before, 3)
        do { _ = try await client.fileMetadata(components: ["file"]); XCTFail("unexpected unsigned result") }
        catch { XCTAssertEqual(error as? USMBError, .invalidSignature) }
        do { _ = try await client.openDirectory(); XCTFail("client reused a failed connection") }
        catch { XCTAssertEqual(error as? SMB21ReadOnlyError, .closed) }
        let closes = await transport.closes
        XCTAssertEqual(closes, 1)
    }

    func testReadOnlyClientClosesOnInFlightTimeoutOrConnectionLoss() async throws {
        for failure: USMBError in [.timeout, .transportClosed] {
            let (client, transport) = try await publicClient(with: [Data()], injectedFailure: (4, failure))
            do { _ = try await client.fileMetadata(components: ["sample.txt"]); XCTFail("expected transport failure") }
            catch { XCTAssertEqual(error as? USMBError, failure) }
            let requests = await transport.requests
            XCTAssertEqual(requests.count, 4)
            XCTAssertEqual(try SMB2Header(decoding: requests[3]).command, .create)
            do { _ = try await client.openDirectory(); XCTFail("client reused failed connection") }
            catch { XCTAssertEqual(error as? SMB21ReadOnlyError, .closed) }
            await client.close()
            let closes = await transport.closes
            XCTAssertEqual(closes, 1)
        }
    }

    func testReadOnlyClientCancellationClosesAndPreventsConcurrentOperation() async throws {
        let (client, transport) = try await publicClient(with: [treeReply(.create, 3)], pauseAt: 4)
        let opening = Task { try await client.openDirectory() }
        for _ in 0..<200 {
            if await transport.isPaused { break }
            try await Task.sleep(for: .milliseconds(5))
        }
        let paused = await transport.isPaused
        XCTAssertTrue(paused)
        if paused {
            do { _ = try await client.openDirectory(); XCTFail("expected busy rejection") }
            catch { XCTAssertEqual(error as? SMB21ReadOnlyError, .busy) }
        }
        opening.cancel()
        await transport.release()
        do { _ = try await opening.value; XCTFail("cancellation published a directory") }
        catch { XCTAssertTrue(error is CancellationError) }
        let closes = await transport.closes
        let sent = await transport.requests.count
        XCTAssertEqual(closes, 1)
        XCTAssertEqual(sent, 4)
    }
    #endif

    func testDiskTreeSequentialIDsAndStaleHandleRejection() async throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let transport = SessionFixture(replies: [
            negotiation(), try key.sign(setup(1)),
            try key.sign(treeReply(.treeConnect, 2)),
            try key.sign(treeReply(.treeDisconnect, 3)),
            try key.sign(treeReply(.treeConnect, 4)),
            try key.sign(treeReply(.treeDisconnect, 5)), try key.sign(logoff(6))
        ])
        let session = try await SMB21SignedSession.establish(over: transport, authenticatingWith: TokenFixture(key: key))
        let path = try SMB2SharePath(server: "127.0.0.1", share: "fixtures")
        let first = try await session.connectDisk(path)
        do { _ = try await session.connectDisk(path); XCTFail("expected duplicate rejection") }
        catch { XCTAssertEqual(error as? SMB21SignedSession.TreeStateError, .alreadyConnected) }
        try await session.disconnectDisk(first)
        let second = try await session.connectDisk(path)
        XCTAssertEqual(first.treeID, second.treeID)
        XCTAssertNotEqual(first, second)
        do { try await session.disconnectDisk(first); XCTFail("expected stale handle rejection") }
        catch { XCTAssertEqual(error as? SMB21SignedSession.TreeStateError, .inactiveTree) }
        try await session.disconnectDisk(second)
        try await session.logoff()
        let packets = await transport.requests
        let headers = try packets.map { try SMB2Header(decoding: $0) }
        XCTAssertEqual(headers.map(\.messageID), [0, 1, 2, 3, 4, 5, 6])
        XCTAssertEqual(headers.map(\.treeID), [0, 0, 0, 29, 0, 29, 0])
        for packet in packets.dropFirst(2) { try key.verify(packet) }
    }

    func testTreeTransportFailureAndInvalidSignedReplyCloseSession() async throws {
        let key = try SMB21SigningKey(Data(0..<16))
        var badSignature = try key.sign(treeReply(.treeConnect, 2))
        badSignature[48] ^= 1
        let invalid = [
            badSignature, treeReply(.treeConnect, 2),
            try key.sign(treeReply(.treeConnect, 2, tree: 0)),
            try key.sign(treeReply(.treeConnect, 2, shareType: 2)),
            try key.sign(treeReply(.treeConnect, 3))
        ]
        let path = try SMB2SharePath(server: "127.0.0.1", share: "fixtures")
        for replies in invalid.map({ [$0] }) + [[]] {
            let transport = SessionFixture(replies: [negotiation(), try key.sign(setup(1))] + replies)
            let session = try await SMB21SignedSession.establish(over: transport, authenticatingWith: TokenFixture(key: key))
            do { _ = try await session.connectDisk(path); XCTFail("expected failed tree") }
            catch { /* expected */ }
            let closes = await transport.closes
            XCTAssertEqual(closes, 1)
            do { try await session.logoff(); XCTFail("expected closed transport") }
            catch { XCTAssertEqual(error as? USMBError, .transportClosed) }
        }
    }

    func testTreeCreditsAndMismatchedDisconnectFailClosed() async throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let path = try SMB2SharePath(server: "127.0.0.1", share: "fixtures")
        for (credits, expected): (UInt16, USMBError) in [(0, .creditExhausted), (1, .correlationMismatch)] {
            let transport = SessionFixture(replies: [negotiation(), try key.sign(setup(1)),
                try key.sign(treeReply(.treeConnect, 2, credits: credits)),
                try key.sign(treeReply(.treeDisconnect, 3, tree: 30))])
            let session = try await SMB21SignedSession.establish(over: transport, authenticatingWith: TokenFixture(key: key))
            let tree = try await session.connectDisk(path)
            do { try await session.disconnectDisk(tree); XCTFail("expected failed disconnect") }
            catch { XCTAssertEqual(error as? USMBError, expected) }
            let packets = await transport.requests.count
            let closes = await transport.closes
            XCTAssertEqual(packets, credits == 0 ? 3 : 4)
            XCTAssertEqual(closes, 1)
        }
    }

    func testTreeExchangesSerializeAndCloseDuringReplyCannotPublishHandle() async throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let transport = SessionFixture(replies: [negotiation(), try key.sign(setup(1)),
            try key.sign(treeReply(.treeConnect, 2))], pauseAt: 3)
        let session = try await SMB21SignedSession.establish(over: transport, authenticatingWith: TokenFixture(key: key))
        let path = try SMB2SharePath(server: "127.0.0.1", share: "fixtures")
        let connecting = Task { try await session.connectDisk(path) }
        for _ in 0..<200 {
            if await transport.isPaused { break }
            try await Task.sleep(for: .milliseconds(5))
        }
        let paused = await transport.isPaused
        XCTAssertTrue(paused)
        if paused {
            do { try await session.logoff(); XCTFail("expected busy") }
            catch { XCTAssertEqual(error as? USMBError, .transportBusy) }
            await session.close()
        }
        await transport.release()
        do { _ = try await connecting.value; XCTFail("expected closing to invalidate the pending handle") }
        catch { XCTAssertEqual(error as? USMBError, .transportClosed) }
        let sent = await transport.requests.count
        XCTAssertEqual(sent, 3)
    }

    func testSignedSessionUsesSameTransportAndClosesAfterVerifiedLogoff() async throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let transport = SessionFixture(replies: [negotiation(), setup(1, continuing: true),
                                                  try key.sign(setup(2)), try key.sign(logoff(3))])
        let provider = TokenFixture(key: key)
        let session = try await SMB21SignedSession.establish(over: transport, authenticatingWith: provider)
        XCTAssertEqual(session.sessionID, 17)
        XCTAssertEqual(session.negotiation.dialect, .smb210)
        try await session.logoff()
        let requests = await transport.requests
        let inputs = await provider.inputs
        let discarded = await provider.discards
        let closes = await transport.closes
        XCTAssertEqual(requests.count, 4)
        XCTAssertEqual(inputs, [Data([0x60]), Data([0xa1]), Data([0xa2])])
        XCTAssertEqual(discarded, 1)
        XCTAssertEqual(closes, 1)
        XCTAssertEqual(try requests.map { try SMB2Header(decoding: $0).sessionID }, [0, 0, 17, 17])
        XCTAssertEqual(try requests.map { try SMB2Header(decoding: $0).messageID }, [0, 1, 2, 3])
        try key.verify(requests[3])
    }

    func testRejectsUnsignedWrongSessionAndGuestAndDiscardsState() async throws {
        let key = try SMB21SigningKey(Data(0..<16))
        for (reply, expected): (Data, USMBError) in [
            (setup(2), .invalidSignature),
            (try key.sign(setup(2, session: 18)), .correlationMismatch),
            (try key.sign(setup(2, flags: 1)), .unsupportedSessionFlags(1))
        ] {
            let transport = SessionFixture(replies: [negotiation(), setup(1, continuing: true), reply])
            let provider = TokenFixture(key: key)
            do {
                _ = try await SMB21SignedSession.establish(over: transport, authenticatingWith: provider)
                XCTFail("expected rejection")
            } catch { XCTAssertEqual(error as? USMBError, expected) }
            let closes = await transport.closes
            let discarded = await provider.discards
            XCTAssertEqual(closes, 1)
            XCTAssertEqual(discarded, 1)
        }
    }

    func testTamperedSuccessAndUnsignedLogoffAreRejected() async throws {
        let key = try SMB21SigningKey(Data(0..<16))
        var altered = try key.sign(setup(2))
        altered[48] ^= 1
        let badSetup = SessionFixture(replies: [negotiation(), setup(1, continuing: true), altered])
        do {
            _ = try await SMB21SignedSession.establish(over: badSetup, authenticatingWith: TokenFixture(key: key))
            XCTFail("expected bad signature")
        } catch { XCTAssertEqual(error as? USMBError, .invalidSignature) }
        let badLogoff = SessionFixture(replies: [negotiation(), setup(1, continuing: true), try key.sign(setup(2)), logoff(3)])
        let session = try await SMB21SignedSession.establish(over: badLogoff, authenticatingWith: TokenFixture(key: key))
        do { try await session.logoff(); XCTFail("expected unsigned LOGOFF rejection") }
        catch { XCTAssertEqual(error as? USMBError, .invalidSignature) }
        let closes = await badLogoff.closes
        XCTAssertEqual(closes, 1)
    }

    func testConcurrentLogoffDoesNotSendSecondRequest() async throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let transport = SessionFixture(replies: [negotiation(), try key.sign(setup(1)), try key.sign(logoff(2))], pauseAt: 3)
        let session = try await SMB21SignedSession.establish(over: transport, authenticatingWith: TokenFixture(key: key))
        let first = Task { try await session.logoff() }
        for _ in 0..<200 {
            if await transport.isPaused { break }
            try await Task.sleep(for: .milliseconds(5))
        }
        let paused = await transport.isPaused
        XCTAssertTrue(paused)
        if paused {
            do { try await session.logoff(); XCTFail("expected busy") }
            catch { XCTAssertEqual(error as? USMBError, .transportBusy) }
        }
        await transport.release()
        try await first.value
        let sent = await transport.requests.count
        XCTAssertEqual(sent, 3)
    }

    func testRoundLimitAndCanceledProbeReleaseResources() async throws {
        let key = try SMB21SigningKey(Data(0..<16))
        let transport = SessionFixture(replies: [negotiation()] + (1...8).map { setup(UInt64($0), continuing: true) })
        let provider = TokenFixture(key: key)
        do {
            _ = try await SMB21SignedSession.establish(over: transport, authenticatingWith: provider)
            XCTFail("expected round limit")
        } catch { XCTAssertEqual(error as? USMBError, .authenticationRoundLimit) }
        let sent = await transport.requests.count
        let closes = await transport.closes
        XCTAssertEqual(sent, 9)
        XCTAssertEqual(closes, 1)
        let canceledTransport = SessionFixture(replies: [])
        let canceledProvider = TokenFixture(key: key)
        let canceled = Task { try await SMB21SignedSession.establish(over: canceledTransport, authenticatingWith: canceledProvider) }
        canceled.cancel()
        do { _ = try await canceled.value; XCTFail("expected cancellation") }
        catch { XCTAssertTrue(error is CancellationError) }
        let canceledSent = await canceledTransport.requests.count
        let canceledCloses = await canceledTransport.closes
        let canceledDiscards = await canceledProvider.discards
        XCTAssertEqual(canceledSent, 0)
        XCTAssertEqual(canceledCloses, 1)
        XCTAssertEqual(canceledDiscards, 1)
    }
}

private actor SessionFixture: SMB2Transport {
    let replies: [Data]
    private(set) var requests: [Data] = []
    private(set) var closes = 0
    let pauseAt: Int?
    let injectedFailure: (request: Int, error: USMBError)?
    private var paused: CheckedContinuation<Void, Never>?
    private var released = false
    var isPaused: Bool { paused != nil }
    init(replies: [Data], pauseAt: Int? = nil, injectedFailure: (request: Int, error: USMBError)? = nil) {
        self.replies = replies; self.pauseAt = pauseAt; self.injectedFailure = injectedFailure
    }
    func release() { released = true; paused?.resume(); paused = nil }
    func exchange(_ request: Data) async throws -> Data {
        guard closes == 0, requests.count < replies.count else { throw USMBError.transportClosed }
        let reply = replies[requests.count]
        requests.append(request)
        if let injectedFailure, requests.count == injectedFailure.request { throw injectedFailure.error }
        if requests.count == pauseAt, !released {
            await withCheckedContinuation { paused = $0 }
        }
        return reply
    }
    func close() { closes += 1 }
}

private actor TokenFixture: SMB2AuthenticationProvider {
    let key: SMB21SigningKey
    private(set) var inputs: [Data?] = []
    private(set) var discards = 0
    init(key: SMB21SigningKey) { self.key = key }
    func step(serverToken: Data?) -> Data? {
        inputs.append(serverToken)
        return serverToken == Data([0xa2]) ? nil : Data([1])
    }
    func completedSigningKey() -> SMB21SigningKey { key }
    func discard() { discards += 1 }
}
#endif
