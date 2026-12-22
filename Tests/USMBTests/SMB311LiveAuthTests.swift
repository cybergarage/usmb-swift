// SPDX-License-Identifier: Apache-2.0
#if os(macOS) && canImport(Network)
import CryptoKit
import Foundation
import XCTest
@testable import USMB

private enum SMB311FixtureError: Error, Equatable {
    case mustEncrypt, invalidFinalSignature, helperFailure, malformedLogoff, exhausted
}

/// Test-only orchestration with ephemeral loopback credentials; not a production
/// authentication provider or independent NTLM server-identity assertion.
@MainActor
final class SMB311LiveAuthTests: XCTestCase {
    func testSambaAuthenticatedAndEncryptedReadOnlyOperations() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let file = env["USMB_TEST_AUTH_FILE"], let portText = env["USMB_TEST_LOOPBACK_PORT"],
              let helper = env["USMB_TEST_CMAC_HELPER"]
        else { throw XCTSkip("Run the isolated SMB3_11 fixture with --swift-auth311") }
        guard let port = UInt16(portText), port >= 1024 else { return XCTFail("Invalid fixture port") }
        let password = try readDisposablePassword(file)
        let transport = try SMB2NetworkTransport(host: "127.0.0.1", port: port)
        try await exercise(transport, password: password, helper: helper)

        let tampered = try SMB2NetworkTransport(host: "127.0.0.1", port: port)
        do {
            try await exercise(tampered, password: password, helper: helper, tamperEncryptedReply: true)
            XCTFail("A corrupted encrypted Samba reply was accepted")
        } catch let error as SMB311ProtectionError {
            XCTAssertEqual(error, .badTag)
        }

        let wrong = String(repeating: password.first == "0" ? "1" : "0", count: 48)
        let rejected = try SMB2NetworkTransport(host: "127.0.0.1", port: port)
        do {
            try await exercise(rejected, password: wrong, helper: helper)
            XCTFail("Samba unexpectedly accepted the wrong fixture password")
        } catch let error as USMBError {
            XCTAssertEqual(error, .serverStatus(.init(rawValue: 0xc000_006d)))
        }
    }

    private func exercise(_ transport: any SMB2Transport, password: String, helper: String,
                          tamperEncryptedReply: Bool = false) async throws {
        let provider = ExplicitNTLMProvider(credentials: try fixtureNTLMCredentials(password))
        do {
            let request = SMB311NegotiateRequest(signingProfile: .aes128CMAC)
            let rawNegotiate = try await transport.exchange(request.packet)
            let negotiated = try SMB311Negotiation(decoding: rawNegotiate, request: request)
            var transcript = negotiated.preauthenticationHash
            var nextToken = try await provider.step(serverToken: negotiated.securityBlob)
            var credits = Int(negotiated.creditsGranted)
            var sessionID: UInt64 = 0
            for messageID in UInt64(1)...8 {
                guard credits > 0, let next = nextToken else { throw SMB311FixtureError.exhausted }
                let setup = try SMB2SessionSetupRequest(messageID: messageID, sessionID: sessionID, token: next,
                    supportsMultiCredit: negotiated.capabilities.contains(.largeMTU))
                let wire = setup.encode()
                transcript = updated(transcript, with: wire)
                let reply = try await transport.exchange(wire)
                let setupReply = try SMB2SessionSetupReply(decoding: reply, request: setup, allowEncryptedSuccess: true)
                sessionID = setupReply.header.sessionID
                credits = credits - 1 + Int(setupReply.header.credits)
                if setupReply.header.status == .moreProcessingRequired {
                    guard setupReply.header.flags == 1 else { throw SMB311FixtureError.invalidFinalSignature }
                    transcript = updated(transcript, with: reply)
                    nextToken = try await provider.step(serverToken: setupReply.token)
                    continue
                }
                guard setupReply.header.flags == 9 else { throw SMB311FixtureError.invalidFinalSignature }
                guard setupReply.sessionFlags == 4 else { throw SMB311FixtureError.mustEncrypt }
                if !setupReply.token.isEmpty {
                    guard try await provider.step(serverToken: setupReply.token) == nil
                    else { throw USMBError.authenticationIncomplete }
                }
                let key = try await provider.completedSessionKey()
                // The signing response itself is excluded from this hash context.
                let keys = try SMB311TrafficKeys(sessionKey: key, sessionPreauthenticationHash: transcript)
                try verifyCMAC(reply, using: keys.signing, helper: helper)
                var tampered = reply
                tampered[48] ^= 1
                do {
                    try verifyCMAC(tampered, using: keys.signing, helper: helper)
                    XCTFail("The fixture verifier accepted the modified CMAC")
                    throw SMB311FixtureError.helperFailure
                } catch SMB311FixtureError.invalidFinalSignature { /* required */ }
                await provider.discard()

                let protector = try SMB311Protection(keys: keys, sessionID: sessionID)
                try await encryptedReadOnly(transport, protector: protector, sessionID: sessionID,
                                            initialID: messageID + 1, initialCredits: credits,
                                            multiCredit: negotiated.capabilities.contains(.largeMTU),
                                            tamperEncryptedReply: tamperEncryptedReply)
                await transport.close()
                return
            }
            throw SMB311FixtureError.exhausted
        } catch {
            await provider.discard()
            await transport.close()
            throw error
        }
    }

    private func encryptedReadOnly(
        _ transport: any SMB2Transport, protector: SMB311Protection, sessionID: UInt64,
        initialID: UInt64, initialCredits: Int, multiCredit: Bool, tamperEncryptedReply: Bool
    ) async throws {
        var id = initialID
        var credits = initialCredits
        var tamper = tamperEncryptedReply
        func sendEncrypted(_ wire: Data) async throws -> SMB311AuthenticatedReply {
            guard credits > 0 else { throw SMB311FixtureError.exhausted }
            let protected = try await protector.protectRequest(wire, mode: .encrypted)
            var received = try await transport.exchange(protected)
            if tamper {
                tamper = false
                // Corrupt only the local synthetic test's encrypted response tag.
                guard received.count >= 52, received[0] == 0xfd else { throw SMB311FixtureError.helperFailure }
                received[4] ^= 1
            }
            let verified = try await protector.verifyEncryptedReply(received)
            let header = try SMB2Header(decoding: verified.packet)
            id += 1
            credits = credits - 1 + Int(header.credits)
            return verified
        }

        func roundTrip(_ command: SMB2Command, tree: UInt32? = nil, body: Data) async throws -> Data {
            guard credits > 0 else { throw SMB311FixtureError.exhausted }
            var wire = SMB2Header.synchronousRequest(
                command: command, messageID: id, sessionID: sessionID, creditCharge: multiCredit ? 1 : 0)
            if let tree {
                var field = WireWriter(); field.put(tree)
                wire.replaceSubrange(36..<40, with: field.data)
            }
            wire.append(body)
            let verified = try await sendEncrypted(wire)
            let header = try SMB2Header(decoding: verified.packet)
            guard header.status == .success else { throw USMBError.serverStatus(header.status) }
            if let tree, header.treeID != tree { throw USMBError.correlationMismatch }
            return verified.packet
        }
        let path = try SMB2SharePath(server: "127.0.0.1", share: "fixtures").encoded
        var connect = WireWriter()
        connect.put(UInt16(9)); connect.put(UInt16(0))
        connect.put(UInt16(72)); connect.put(UInt16(path.count)); connect.data.append(path)
        let treeBytes = try await roundTrip(.treeConnect, body: connect.data)
        let treeID = try SMB2Header(decoding: treeBytes).treeID
        let tree = WireReader(treeBytes)
        guard treeID != 0, tree.count == 80, tree.le(64, as: UInt16.self) == 16,
              tree.data[66] == 1, tree.le(68, as: UInt32.self) & 3 == 0,
              tree.le(72, as: UInt32.self) & 8 == 0
        else { throw SMB2TreeWireError.unsupportedShare }
        func fileExchange() -> SMB2ReadExchange {
            SMB2ReadExchange(messageID: id, sessionID: sessionID, treeID: treeID,
                             supportsMultiCredit: multiCredit)
        }
        func close(_ file: SMB2ReadFileID) async throws {
            let request = SMB2ReadFileClose(exchange: fileExchange(), file: file)
            _ = try await request.decode(sendEncrypted(request.encodeForEncryption()))
        }
        func list(_ path: SMB2ReadOnlyPath?) async throws -> (entries: [SMB2DirectoryEntry], pages: Int) {
            let open = SMB2ReadOnlyOpen(exchange: fileExchange(), directory: path)
            let directory = try await open.decode(sendEncrypted(open.encodeForEncryption())).id
            var entries: [SMB2DirectoryEntry] = []
            for pageNumber in 0..<10 { // Synthetic fixture has at most 20 files.
                let request = SMB2QueryDirectory(exchange: fileExchange(), fileID: directory,
                                                 restart: pageNumber == 0, maximumBytes: 576)
                let page = try await request.decode(sendEncrypted(request.encodeForEncryption()))
                if page.finished {
                    try await close(directory)
                    return (entries, pageNumber)
                }
                entries += page.entries
            }
            throw SMB311FixtureError.exhausted
        }

        let root = try await list(nil)
        XCTAssertTrue(root.entries.contains { $0.name == "nested" && $0.isDirectory })
        let nested = try await list(SMB2ReadOnlyPath(components: ["nested"]))
        XCTAssertEqual(nested.entries.map(\.name), ["sample.txt"])
        XCTAssertEqual(nested.entries.first?.isDirectory, false)
        let paged = try await list(SMB2ReadOnlyPath(components: ["paged"]))
        XCTAssertGreaterThan(paged.pages, 1)
        XCTAssertEqual(paged.entries.map(\.name).sorted(), (0..<20).map { String(format: "entry-%02d.txt", $0) })

        let open = try SMB2ReadOnlyOpen(exchange: fileExchange(), path: SMB2ReadOnlyPath(components: ["nested", "sample.txt"]))
        let file = try await open.decode(sendEncrypted(open.encodeForEncryption()))
        let request = try SMB2BoundedRead(exchange: fileExchange(), file: file.id, offset: 0, count: 4096)
        let data = try await request.decode(sendEncrypted(request.encodeForEncryption())).data
        XCTAssertEqual(data, Data("uSMB interoperability fixture\n".utf8))
        XCTAssertEqual(file.size, UInt64(data.count))
        let eof = try SMB2BoundedRead(exchange: fileExchange(), file: file.id, offset: file.size, count: 1)
        let terminal = try await eof.decode(sendEncrypted(eof.encodeForEncryption()))
        XCTAssertTrue(terminal.data.isEmpty)
        try await close(file.id)

        var simpleBody = WireWriter()
        simpleBody.put(UInt16(4)); simpleBody.put(UInt16(0))
        let disconnect = try await roundTrip(.treeDisconnect, tree: treeID, body: simpleBody.data)
        guard disconnect.count == 68, disconnect.suffix(4) == simpleBody.data
        else { throw SMB2TreeWireError.malformedReply }
        let logoff = try await roundTrip(.logoff, tree: 0, body: simpleBody.data)
        guard logoff.count == 68, logoff.suffix(4) == simpleBody.data
        else { throw SMB311FixtureError.malformedLogoff }
    }

    private func updated(_ transcript: Data, with packet: Data) -> Data {
        Data(SHA512.hash(data: transcript + packet))
    }

    private func verifyCMAC(_ packet: Data, using key: SymmetricKey, helper: String) throws {
        guard (64...1_048_576).contains(packet.count), key.bitCount == 128
        else { throw SMB311FixtureError.helperFailure }
        var canonical = Data(packet)
        let tag = canonical.subdata(in: 48..<64)
        canonical.resetBytes(in: 48..<64)
        var input = key.withUnsafeBytes { Data($0) }
        input.append(tag)
        var size = UInt32(canonical.count).bigEndian
        withUnsafeBytes(of: &size) { input.append(contentsOf: $0) }
        input.append(canonical)
        defer { input.resetBytes(in: 0..<input.count) }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: helper)
        process.environment = [:]
        let pipe = Pipe()
        process.standardInput = pipe
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        do {
            try pipe.fileHandleForWriting.write(contentsOf: input)
            try pipe.fileHandleForWriting.close()
        } catch {
            try? pipe.fileHandleForWriting.close()
            if process.isRunning { process.terminate() }
            process.waitUntilExit()
            throw SMB311FixtureError.helperFailure
        }
        process.waitUntilExit()
        guard process.terminationReason == .exit else { throw SMB311FixtureError.helperFailure }
        switch process.terminationStatus {
        case 0: return
        case 1: throw SMB311FixtureError.invalidFinalSignature
        default: throw SMB311FixtureError.helperFailure
        }
    }
}
#endif
