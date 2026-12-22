// SPDX-License-Identifier: Apache-2.0
#if canImport(Network) && os(macOS)
import Darwin
import Foundation
import XCTest
@testable import USMB

private enum FixtureError: Error {
    case invalidCredentialFile, unexpectedToken, wrongState, invalidTimestamp
    case spnegoOffer(SPNEGOError), spnegoChallenge(SPNEGOError), spnegoCompletion(SPNEGOError)
}

/// Only used against a disposable, locally selected loopback fixture.
/// NTLM does not supply independently authenticated server identity.
private actor FixtureNTLMProvider: SMB2AuthenticationProvider {
    private enum State {
        case initial(String)
        case challenge(String, Data)
        case completion(Data)
        case afterMIC(SMB21SigningKey)
        case completed(SMB21SigningKey)
        case closed
    }

    private var state: State

    init(password: String) { state = .initial(password) }

    func step(serverToken: Data?) async throws -> Data? {
        try Task.checkCancellation()
        guard let serverToken, !serverToken.isEmpty else { throw FixtureError.unexpectedToken }
        switch state {
        case .initial(let password):
            do { try SPNEGO.requireNTLM(inOffer: serverToken) }
            catch let error as SPNEGOError { throw FixtureError.spnegoOffer(error) }
            let negotiate = NTLMNegotiateMessage.encode()
            state = .challenge(password, negotiate)
            return try SPNEGO.initial(mechanismToken: negotiate)
        case .challenge(let password, let negotiate):
            // Consume the challenge at most once, even if encoding fails.
            state = .closed
            let challenge: NTLMServerChallenge
            do { challenge = try NTLMServerChallenge(decoding: SPNEGO.challenge(from: serverToken)) }
            catch let error as SPNEGOError { throw FixtureError.spnegoChallenge(error) }
            var random = SystemRandomNumberGenerator()
            var nonce: Data
            repeat {
                nonce = Data((0..<8).map { _ in UInt8.random(in: 0...255, using: &random) })
            } while nonce.allSatisfy({ $0 == 0 })
            let ticks = (Date().timeIntervalSince1970 + 11_644_473_600) * 10_000_000
            guard let timestamp = UInt64(exactly: ticks.rounded(.down)) else { throw FixtureError.invalidTimestamp }
            let response = try NTLMAuthenticateMessage.encode(
                negotiate: negotiate, challenge: challenge, user: "fixture", domain: "WORKGROUP",
                password: password, clientChallenge: nonce, timestamp: timestamp)
            let result = try SPNEGO.response(mechanismToken: response.token)
            state = .completion(response.sessionBaseKey)
            return result
        case .completion(let base):
            state = .closed
            let key = try SMB21SigningKey(base)
            do {
                try SPNEGO.requireComplete(serverToken)
                state = .completed(key)
                return nil
            } catch SPNEGOError.malformedToken {
                let mic = try SPNEGO.acceptIncompleteMIC(serverToken)
                try FixtureNTLMMIC.requireServerMIC(mic, exportedKey: base)
                state = .afterMIC(key)
                return try SPNEGO.micResponse(FixtureNTLMMIC.clientResponse(base))
            }
        case .afterMIC(let key):
            state = .closed
            do { try SPNEGO.requireComplete(serverToken) }
            catch let error as SPNEGOError { throw FixtureError.spnegoCompletion(error) }
            state = .completed(key)
            return nil
        case .completed, .closed:
            throw FixtureError.wrongState
        }
    }

    func completedSigningKey() async throws -> SMB21SigningKey {
        guard case .completed(let key) = state else { throw FixtureError.wrongState }
        return key
    }

    func discard() async { state = .closed }
}

@MainActor
final class SMB2LiveAuthTests: XCTestCase {
    func testSambaSignedSessionDiskTreeAndWrongPassword() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let path = env["USMB_TEST_AUTH_FILE"], let portText = env["USMB_TEST_LOOPBACK_PORT"]
        else { throw XCTSkip("Run the isolated Samba harness with --swift-auth") }
        guard let port = UInt16(portText), port >= 1024 else { return XCTFail("Invalid fixture port") }
        let password = try readDisposablePassword(path)
        let success = try SMB2NetworkTransport(host: "127.0.0.1", port: port)
        let session = try await SMB21SignedSession.establish(
            over: success, authenticatingWith: FixtureNTLMProvider(password: password))
        XCTAssertEqual(session.negotiation.dialect, .smb210)
        XCTAssertTrue(session.negotiation.securityMode.contains(.signingRequired))
        XCTAssertNotEqual(session.sessionID, 0)
        let disk = try await session.connectDisk(SMB2SharePath(server: "127.0.0.1", share: "fixtures"))
        XCTAssertNotEqual(disk.treeID, 0)
        let root = try await session.openDirectory(nil, on: disk)
        let rootEntries = try await list(root, via: session).entries
        XCTAssertEqual(rootEntries.first(where: { $0.name == "nested" })?.isDirectory, true)
        try await session.closeDirectory(root)
        let nested = try await session.openDirectory(SMB2ReadOnlyPath(components: ["nested"]), on: disk)
        let nestedEntries = try await list(nested, via: session).entries
        XCTAssertEqual(nestedEntries.map(\.name), ["sample.txt"])
        XCTAssertEqual(nestedEntries.first?.isDirectory, false)
        try await session.closeDirectory(nested)
        let paged = try await session.openDirectory(SMB2ReadOnlyPath(components: ["paged"]), on: disk)
        let listed = try await list(paged, via: session)
        XCTAssertGreaterThan(listed.pages, 1)
        XCTAssertEqual(listed.entries.map(\.name).sorted(), (0..<20).map { String(format: "entry-%02d.txt", $0) })
        try await session.closeDirectory(paged)
        let fixturePath = try SMB2ReadOnlyPath(components: ["nested", "sample.txt"])
        let file = try await session.openReadOnly(fixturePath, on: disk)
        let bytes = try await session.read(file, offset: 0, count: 4096)
        XCTAssertEqual(bytes, Data("uSMB interoperability fixture\n".utf8))
        XCTAssertEqual(file.size, UInt64(bytes.count))
        let eof = try await session.read(file, offset: UInt64(bytes.count), count: 1)
        XCTAssertTrue(eof.isEmpty)
        try await session.closeFile(file)
        try await session.disconnectDisk(disk)
        try await session.logoff()
        do {
            try await session.logoff()
            XCTFail("The successfully logged-off session was not closed")
        } catch let error as USMBError {
            XCTAssertEqual(error, .transportClosed)
        }

        let failed = try SMB2NetworkTransport(host: "127.0.0.1", port: port)
        let wrong = String(repeating: password.first == "0" ? "1" : "0", count: 48)
        do {
            _ = try await SMB21SignedSession.establish(
                over: failed, authenticatingWith: FixtureNTLMProvider(password: wrong))
            XCTFail("Samba unexpectedly accepted the wrong fixture password")
        } catch let error as USMBError {
            XCTAssertEqual(error, .serverStatus(.init(rawValue: 0xc000006d)))
        }
    }

    private func list(_ directory: SMB21SignedSession.Directory, via session: SMB21SignedSession)
        async throws -> (entries: [SMB2DirectoryEntry], pages: Int) {
        var entries: [SMB2DirectoryEntry] = []
        for index in 0..<10 { // Fixture has only 20 synthetic entries at most.
            let page = try await session.nextDirectoryPage(directory, maximumBytes: 576)
            entries.append(contentsOf: page.entries)
            if page.finished {
                let cachedEnd = try await session.nextDirectoryPage(directory, maximumBytes: 576)
                XCTAssertTrue(cachedEnd.finished)
                XCTAssertTrue(cachedEnd.entries.isEmpty)
                return (entries, index)
            }
        }
        XCTFail("Fixture did not finish pagination")
        return (entries, 10)
    }

    private func readDisposablePassword(_ path: String) throws -> String {
        let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { throw FixtureError.invalidCredentialFile }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { try? file.close() }
        var metadata = stat()
        guard fstat(descriptor, &metadata) == 0,
              metadata.st_mode & S_IFMT == S_IFREG, metadata.st_mode & 0o777 == 0o600,
              metadata.st_uid == getuid(), metadata.st_nlink == 1, metadata.st_size == 49
        else { throw FixtureError.invalidCredentialFile }
        let bytes = try file.read(upToCount: 50) ?? Data()
        guard bytes.count == 49, bytes.last == 0x0a,
              bytes.dropLast().allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) })
        else { throw FixtureError.invalidCredentialFile }
        return String(decoding: bytes.dropLast(), as: UTF8.self)
    }
}
#endif
