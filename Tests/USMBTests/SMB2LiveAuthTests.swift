// SPDX-License-Identifier: Apache-2.0
#if canImport(Network) && os(macOS)
import CryptoKit
import Darwin
import Foundation
import XCTest
@testable import USMB

enum FixtureError: Error { case invalidCredentialFile, unexpectedEOF }

func fixtureNTLMCredentials(_ password: String) throws -> ExplicitNTLMCredentials {
    try ExplicitNTLMCredentials(user: "fixture", domain: "WORKGROUP", password: password)
}

@MainActor
final class SMB2LiveAuthTests: XCTestCase {
    func testSambaSignedSessionDiskTreeAndWrongPassword() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let path = env["USMB_TEST_AUTH_FILE"], let portText = env["USMB_TEST_LOOPBACK_PORT"]
        else { throw XCTSkip("Run the isolated Samba harness with --swift-auth") }
        guard let port = UInt16(portText), port >= 1024 else { return XCTFail("Invalid fixture port") }
        let password = try readDisposablePassword(path)
        let endpoint = try ExplicitNTLMEndpoint(host: "127.0.0.1", port: port, share: "fixtures",
                                                trust: .callerTrustsThisEndpoint)
        let session = try await SMB21SignedSession.connectExplicitNTLM(to: endpoint,
                                                                       credentials: fixtureNTLMCredentials(password))
        XCTAssertEqual(session.negotiation.dialect, .smb210)
        XCTAssertTrue(session.negotiation.securityMode.contains(.signingRequired))
        XCTAssertNotEqual(session.sessionID, 0)
        do {
            _ = try await session.connectDisk(SMB2SharePath(server: "127.0.0.1", share: "other"))
            XCTFail("The explicitly scoped endpoint allowed another share")
        } catch { XCTAssertEqual(error as? ExplicitNTLMError, .wrongShare) }
        let disk = try await session.connectDisk(endpoint.path)
        try await session.disconnectDisk(disk)
        try await session.logoff()

        let target = try SMB21ReadOnlyClient.Endpoint(host: "127.0.0.1", port: port, share: "fixtures",
                                                      trust: .callerTrustsThisEndpoint)
        let credentials = try SMB21ReadOnlyClient.Credentials(user: "fixture", domain: "WORKGROUP", password: password)
        let client = try await SMB21ReadOnlyClient.connect(to: target, credentials: credentials)
        let root = try await client.openDirectory()
        let rootEntries = try await list(root, via: client).entries
        XCTAssertEqual(rootEntries.first(where: { $0.name == "nested" })?.isDirectory, true)
        try await client.closeDirectory(root)
        let nested = try await client.openDirectory(components: ["nested"])
        do {
            _ = try await client.nextPage(root)
            XCTFail("A stale directory was accepted")
        } catch { XCTAssertEqual(error as? SMB21ReadOnlyError, .inactiveDirectory) }
        let nestedEntries = try await list(nested, via: client).entries
        XCTAssertEqual(nestedEntries.map(\.name), ["sample.txt"])
        XCTAssertEqual(nestedEntries.first?.isDirectory, false)
        try await client.closeDirectory(nested)
        let paged = try await client.openDirectory(components: ["paged"])
        let listed = try await list(paged, via: client)
        XCTAssertGreaterThan(listed.pages, 1)
        XCTAssertEqual(listed.entries.map(\.name).sorted(), (0..<20).map { String(format: "entry-%02d.txt", $0) })
        try await client.closeDirectory(paged)

        let fixturePath = ["nested", "sample.txt"]
        let stat = try await client.fileMetadata(components: fixturePath)
        let bytes = try await client.read(components: fixturePath, offset: 0, maximumBytes: 4096)
        XCTAssertEqual(bytes.data, Data("uSMB interoperability fixture\n".utf8))
        XCTAssertEqual(stat.size, UInt64(bytes.data.count))
        XCTAssertEqual(bytes.fileSizeAtOpen, stat.size)
        let eof = try await client.read(components: fixturePath, offset: stat.size, maximumBytes: 1)
        XCTAssertTrue(eof.data.isEmpty)
        _ = try await client.openDirectory() // disconnect closes this before the tree.
        try await client.disconnect()
        try await client.disconnect()
        do {
            _ = try await client.openDirectory()
            XCTFail("The gracefully disconnected client remained open")
        } catch { XCTAssertEqual(error as? SMB21ReadOnlyError, .closed) }

        let wrong = String(repeating: password.first == "0" ? "1" : "0", count: 48)
        do {
            let wrongCredentials = try SMB21ReadOnlyClient.Credentials(user: "fixture", domain: "WORKGROUP", password: wrong)
            _ = try await SMB21ReadOnlyClient.connect(to: target, credentials: wrongCredentials)
            XCTFail("Samba unexpectedly accepted the wrong fixture password")
        } catch let error as USMBError {
            XCTAssertEqual(error, .serverStatus(.init(rawValue: 0xc000006d)))
        }
    }

    func testSambaPublicClientStreamsLargeUnicodeFileAndFailsClosedOnAccessDenied() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let file = env["USMB_TEST_AUTH_FILE"], let portText = env["USMB_TEST_LOOPBACK_PORT"]
        else { throw XCTSkip("Run the isolated Samba harness with --swift-auth") }
        guard let port = UInt16(portText), port >= 1024 else { return XCTFail("Invalid fixture port") }
        let password = try readDisposablePassword(file)
        let endpoint = try SMB21ReadOnlyClient.Endpoint(host: "127.0.0.1", port: port, share: "fixtures",
                                                        trust: .callerTrustsThisEndpoint)
        let credentials = try SMB21ReadOnlyClient.Credentials(user: "fixture", domain: "WORKGROUP", password: password)
        let client = try await SMB21ReadOnlyClient.connect(to: endpoint, credentials: credentials)
        do {
            let unicodeDirectory = try await client.openDirectory(components: ["media", "日本語"])
            let listed = try await list(unicodeDirectory, via: client)
            XCTAssertEqual(listed.entries.map(\.name), ["標本.bin"])
            XCTAssertEqual(listed.entries.first?.size, 1_048_699)
            try await client.closeDirectory(unicodeDirectory)

            let path = ["media", "日本語", "標本.bin"]
            let metadata = try await client.fileMetadata(components: path)
            XCTAssertEqual(metadata.size, 1_048_699)
            let maxChunk = min(61_440, client.maximumReadBytes)
            var hasher = SHA256()
            var offset: UInt64 = 0
            var nonemptyChunks = 0
            while offset < metadata.size {
                let chunk = try await client.read(components: path, offset: offset, maximumBytes: maxChunk)
                XCTAssertEqual(chunk.fileSizeAtOpen, metadata.size)
                XCTAssertLessThanOrEqual(chunk.data.count, maxChunk)
                guard !chunk.data.isEmpty else { throw FixtureError.unexpectedEOF }
                hasher.update(data: chunk.data)
                offset += UInt64(chunk.data.count)
                nonemptyChunks += 1
            }
            XCTAssertEqual(offset, metadata.size)
            XCTAssertGreaterThan(nonemptyChunks, 16)
            XCTAssertEqual(Data(hasher.finalize()), hex("d4e7800f05aa53526c4c2abe9ee5af6850873e2505482daf20c74e140f93d0e3"))
            let eof = try await client.read(components: path, offset: offset, maximumBytes: 1)
            XCTAssertTrue(eof.data.isEmpty)
            try await client.disconnect()
        } catch {
            await client.close()
            throw error
        }

        // Use the same synthetic large file via a retained server handle.
        let stream = try await SMB21ReadOnlyClient.connect(to: endpoint, credentials: credentials)
        do {
            let opened = try await stream.openFile(components: ["media", "日本語", "標本.bin"])
            XCTAssertEqual(opened.size, 1_048_699)
            // Seek before the sequential read, then check the same range
            // against the independently hashed sequential stream.
            let seek = try await stream.read(opened, offset: 1_000_000, maximumBytes: 127)
            XCTAssertEqual(seek.fileSizeAtOpen, opened.size)
            XCTAssertEqual(seek.data.count, 127)
            var hash = SHA256()
            var position: UInt64 = 0
            var repeatedRange = Data()
            while position < opened.size {
                let part = try await stream.read(opened, offset: position, maximumBytes: min(61_440, stream.maximumReadBytes))
                guard !part.data.isEmpty else { throw FixtureError.unexpectedEOF }
                hash.update(data: part.data)
                let end = position + UInt64(part.data.count)
                let startOverlap = max(position, 1_000_000)
                let endOverlap = min(end, 1_000_127)
                if startOverlap < endOverlap {
                    repeatedRange.append(part.data.subdata(in: Int(startOverlap - position)..<Int(endOverlap - position)))
                }
                position = end
            }
            XCTAssertEqual(position, opened.size)
            XCTAssertEqual(seek.data, repeatedRange)
            XCTAssertEqual(Data(hash.finalize()), hex("d4e7800f05aa53526c4c2abe9ee5af6850873e2505482daf20c74e140f93d0e3"))
            let eof = try await stream.read(opened, offset: position, maximumBytes: 1)
            XCTAssertTrue(eof.data.isEmpty)
            try await stream.closeFile(opened)
            try await stream.disconnect()
        } catch { await stream.close(); throw error }

        let denied = try await SMB21ReadOnlyClient.connect(to: endpoint, credentials: credentials)
        do {
            _ = try await denied.read(components: ["media", "denied.txt"], offset: 0, maximumBytes: 64)
            XCTFail("The unprivileged fixture account read a mode-000 file")
        } catch let error as USMBError {
            XCTAssertEqual(error, .serverStatus(.accessDenied))
        }
        do {
            _ = try await denied.openDirectory()
            XCTFail("The client stayed open after a denied remote operation")
        } catch { XCTAssertEqual(error as? SMB21ReadOnlyError, .closed) }
        await denied.close()
    }

    private func list(_ directory: SMB21ReadOnlyClient.Directory, via client: SMB21ReadOnlyClient)
        async throws -> (entries: [SMB21ReadOnlyClient.DirectoryEntry], pages: Int) {
        var entries: [SMB21ReadOnlyClient.DirectoryEntry] = []
        for index in 0..<10 { // Fixture has only 20 synthetic entries at most.
            let page = try await client.nextPage(directory, maximumBytes: 576)
            entries.append(contentsOf: page.entries)
            if page.finished {
                let cachedEnd = try await client.nextPage(directory, maximumBytes: 576)
                XCTAssertTrue(cachedEnd.finished)
                XCTAssertTrue(cachedEnd.entries.isEmpty)
                return (entries, index)
            }
        }
        XCTFail("Fixture did not finish pagination")
        return (entries, 10)
    }

}

@MainActor
final class SMB2LiveGuestFileTests: XCTestCase {
    func testGuestPersistentFileOnIsolatedSamba() async throws {
        guard let portText = ProcessInfo.processInfo.environment["USMB_TEST_GUEST_LOOPBACK_PORT"]
        else { throw XCTSkip("Run the isolated Samba harness with --swift-guest") }
        guard let port = UInt16(portText), port >= 1024 else { return XCTFail("Invalid fixture port") }
        let target = try SMB21ReadOnlyClient.GuestEndpoint(host: "127.0.0.1", port: port, share: "public-photos",
                                                          trust: .callerAcceptsUnsignedUnauthenticatedLocalEndpoint)
        let client = try await SMB21ReadOnlyClient.connectGuest(to: target)
        do {
            XCTAssertNotEqual(client.access, .signedAuthenticated)
            let expected = Data("uSMB interoperability fixture\n".utf8)
            let file = try await client.openFile(components: ["nested", "sample.txt"])
            XCTAssertEqual(file.size, UInt64(expected.count))
            let tail = try await client.read(file, offset: 5, maximumBytes: 7)
            let head = try await client.read(file, offset: 0, maximumBytes: 5)
            let whole = try await client.read(file, offset: 0, maximumBytes: 4096)
            let eof = try await client.read(file, offset: file.size, maximumBytes: 1)
            XCTAssertEqual(tail.data, expected.subdata(in: 5..<12))
            XCTAssertEqual(head.data, expected.prefix(5))
            XCTAssertEqual(whole.data, expected)
            XCTAssertEqual(whole.fileSizeAtOpen, file.size)
            XCTAssertTrue(eof.data.isEmpty)
            try await client.disconnect() // Closes active guest file gracefully.
        } catch { await client.close(); throw error }
    }
}

func readDisposablePassword(_ path: String) throws -> String {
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
#endif
