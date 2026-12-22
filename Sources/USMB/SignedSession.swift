#if canImport(CryptoKit)
import Foundation

/// A validated SMB 2.1 session over one transport. Only signed LOGOFF is
/// currently exposed; share and file operations are not yet implemented.
public actor SMB21SignedSession {
    public nonisolated let negotiation: SMB2Negotiation
    public nonisolated let sessionID: UInt64
    private let transport: any SMB2Transport
    private let key: SMB21SigningKey
    private let restrictedShare: SMB2SharePath?
    private var nextMessageID: UInt64
    private var remainingCredits: Int

    struct DiskTree: Equatable, Sendable {
        let treeID: UInt32
        // A newly connected tree can reuse a server-issued tree ID.
        fileprivate let generation: UUID
    }
    enum TreeStateError: Error, Equatable { case alreadyConnected, inactiveTree }
    private var activeTree: DiskTree?
    struct ReadFile: Equatable, Sendable {
        let size: UInt64
        fileprivate let id: SMB2ReadFileID
        fileprivate let generation: UUID
    }
    enum FileStateError: Error, Equatable { case alreadyOpen, inactiveFile }
    private var activeFile: ReadFile?
    struct Directory: Equatable, Sendable {
        fileprivate let id: SMB2ReadFileID
        fileprivate let generation: UUID
    }
    private struct DirectoryCursor: Sendable {
        let directory: Directory
        var started = false
        var finished = false
        var recentPages: [[String]] = []
    }
    private var directoryCursor: DirectoryCursor?
    private enum State: Equatable, Sendable { case open, connectingTree, disconnectingTree, fileOperation, loggingOff, closed }
    private var state = State.open

    private init(negotiation: SMB2Negotiation, sessionID: UInt64, transport: any SMB2Transport,
                 key: SMB21SigningKey, nextMessageID: UInt64, remainingCredits: Int,
                 restrictedShare: SMB2SharePath?) {
        self.negotiation = negotiation
        self.sessionID = sessionID
        self.transport = transport
        self.key = key
        self.restrictedShare = restrictedShare
        self.nextMessageID = nextMessageID
        self.remainingCredits = remainingCredits
    }

    deinit {
        guard state != .closed else { return }
        let transport = self.transport
        Task { await transport.close() }
    }

    /// Consumes the fresh transport and provider. The provider must already
    /// be bound to the caller's intended server and must finish peer
    /// authentication before returning a key. No default mechanism is used.
    /// The mechanism must cooperate with cancellation and enforce its own
    /// deadlines. Network transport deadlines apply per wire exchange.
    public static func establish(over transport: any SMB2Transport,
                                 authenticatingWith provider: any SMB2AuthenticationProvider,
                                 clientID: UUID = UUID()) async throws -> SMB21SignedSession {
        try await establish(over: transport, clientID: clientID, restrictedShare: nil,
                            step: { try await provider.step(serverToken: $0) },
                            completedKey: { try await provider.completedSigningKey() },
                            discard: { await provider.discard() })
    }

    #if canImport(Network)
    /// Explicitly authorized NTLMv2-only route. It never uses the independent
    /// peer-identity contract of the public injected-provider API.
    static func connectExplicitNTLM(to endpoint: ExplicitNTLMEndpoint,
                                    credentials: ExplicitNTLMCredentials) async throws -> SMB21SignedSession {
        try Task.checkCancellation()
        let transport = try SMB2NetworkTransport(host: endpoint.path.server, port: endpoint.port)
        let provider = ExplicitNTLMProvider(credentials: credentials)
        return try await establish(over: transport, clientID: UUID(), restrictedShare: endpoint.path,
                                   step: { try await provider.step(serverToken: $0) },
                                   completedKey: { try await provider.completedSigningKey() },
                                   discard: { await provider.discard() })
    }
    #endif

    private static func establish(
        over transport: any SMB2Transport, clientID: UUID, restrictedShare: SMB2SharePath?,
        step: @Sendable (Data?) async throws -> Data?,
        completedKey: @Sendable () async throws -> SMB21SigningKey,
        discard: @Sendable () async -> Void
    ) async throws -> SMB21SignedSession {
        var discarded = false
        do {
            try Task.checkCancellation()
            let packet = try await transport.exchange(SMB2NegotiateRequest(clientID: clientID).encode())
            try Task.checkCancellation()
            let negotiated = try SMB2Negotiation(decoding: packet, messageID: 0)
            var token = try await step(negotiated.securityBlob.isEmpty ? nil : negotiated.securityBlob)
            var credits = Int(negotiated.creditsGranted)
            var sessionID: UInt64 = 0
            for messageID in UInt64(1)...8 {
                try Task.checkCancellation()
                guard let outgoing = token else { throw USMBError.authenticationIncomplete }
                guard credits > 0 else { throw USMBError.creditExhausted }
                let request = try SMB2SessionSetupRequest(
                    messageID: messageID, sessionID: sessionID, token: outgoing,
                    supportsMultiCredit: negotiated.capabilities.contains(.largeMTU))
                let rawReply = try await transport.exchange(request.encode())
                try Task.checkCancellation()
                let reply = try SMB2SessionSetupReply(decoding: rawReply, request: request)
                sessionID = reply.header.sessionID
                credits = credits - 1 + Int(reply.header.credits)

                switch reply.header.status {
                case .moreProcessingRequired:
                    // No established signing key exists yet. Accept only the
                    // standard unsigned challenge, never an unsigned success.
                    guard reply.header.flags == 1 else { throw USMBError.invalidSignature }
                    guard messageID < 8 else { throw USMBError.authenticationRoundLimit }
                    token = try await step(reply.token)
                case .success:
                    guard reply.header.flags == 9 else { throw USMBError.invalidSignature }
                    if !reply.token.isEmpty,
                       try await step(reply.token) != nil {
                        throw USMBError.authenticationIncomplete
                    }
                    try Task.checkCancellation()
                    let key = try await completedKey()
                    try reply.verifySuccess(using: key)
                    discarded = true
                    await discard()
                    try Task.checkCancellation()
                    return SMB21SignedSession(negotiation: negotiated, sessionID: sessionID,
                                              transport: transport, key: key, nextMessageID: messageID + 1,
                                              remainingCredits: credits, restrictedShare: restrictedShare)
                default:
                    throw USMBError.serverStatus(reply.header.status)
                }
            }
            throw USMBError.authenticationRoundLimit
        } catch {
            await transport.close()
            if !discarded { await discard() }
            throw error
        }
    }

    /// One direct disk tree per session. A stale handle is never sent to the server.
    func connectDisk(_ path: SMB2SharePath) async throws -> DiskTree {
        try requireIdle()
        if let restrictedShare, path != restrictedShare { throw ExplicitNTLMError.wrongShare }
        guard activeTree == nil else { throw TreeStateError.alreadyConnected }
        state = .connectingTree
        do {
            let request = SMB2TreeConnectRequest(messageID: try reserveRequest(), sessionID: sessionID,
                                                 path: path, supportsMultiCredit: supportsMultiCredit)
            let packet = try await transport.exchange(request.encode(using: key))
            try checkReply(while: .connectingTree)
            let reply = try SMB2TreeConnectReply(decoding: packet, request: request, using: key)
            remainingCredits += Int(reply.creditsGranted)
            let tree = DiskTree(treeID: reply.treeID, generation: UUID())
            activeTree = tree
            state = .open
            return tree
        } catch {
            await close()
            throw error
        }
    }

    func disconnectDisk(_ tree: DiskTree) async throws {
        try requireIdle()
        guard activeTree == tree else { throw TreeStateError.inactiveTree }
        guard activeFile == nil, directoryCursor == nil else { throw FileStateError.alreadyOpen }
        state = .disconnectingTree
        do {
            let request = SMB2TreeDisconnectRequest(messageID: try reserveRequest(), sessionID: sessionID,
                                                    treeID: tree.treeID, supportsMultiCredit: supportsMultiCredit)
            let packet = try await transport.exchange(request.encode(using: key))
            try checkReply(while: .disconnectingTree)
            remainingCredits += Int(try request.verifyReply(packet, using: key))
            activeTree = nil
            state = .open
        } catch {
            await close()
            throw error
        }
    }

    func openReadOnly(_ path: SMB2ReadOnlyPath, on tree: DiskTree) async throws -> ReadFile {
        try requireIdle()
        guard activeTree == tree else { throw TreeStateError.inactiveTree }
        guard activeFile == nil, directoryCursor == nil else { throw FileStateError.alreadyOpen }
        state = .fileOperation
        do {
            let operation = SMB2ReadOnlyOpen(exchange: try fileExchange(tree), path: path)
            let reply = try await transport.exchange(operation.encode(using: key))
            try checkReply(while: .fileOperation)
            let result = try operation.decode(reply, using: key)
            remainingCredits += Int(result.credits)
            let file = ReadFile(size: result.size, id: result.id, generation: UUID())
            activeFile = file
            state = .open
            return file
        } catch {
            await close()
            throw error
        }
    }

    func read(_ file: ReadFile, offset: UInt64, count: Int) async throws -> Data {
        try requireIdle()
        guard let tree = activeTree, activeFile == file else { throw FileStateError.inactiveFile }
        guard count > 0, count <= Int(min(negotiation.maxReadSize, UInt32(SMB2BoundedRead.maximumChunk))),
              offset <= UInt64.max - UInt64(count) else { throw SMB2ReadWireError.invalidRange }
        state = .fileOperation
        do {
            let operation = try SMB2BoundedRead(exchange: fileExchange(tree), file: file.id, offset: offset, count: count)
            let reply = try await transport.exchange(operation.encode(using: key))
            try checkReply(while: .fileOperation)
            let result = try operation.decode(reply, using: key)
            remainingCredits += Int(result.credits)
            state = .open
            return result.data
        } catch {
            await close()
            throw error
        }
    }

    func closeFile(_ file: ReadFile) async throws {
        try requireIdle()
        guard let tree = activeTree, activeFile == file else { throw FileStateError.inactiveFile }
        state = .fileOperation
        do {
            let operation = SMB2ReadFileClose(exchange: try fileExchange(tree), file: file.id)
            let reply = try await transport.exchange(operation.encode(using: key))
            try checkReply(while: .fileOperation)
            remainingCredits += Int(try operation.decode(reply, using: key))
            activeFile = nil
            state = .open
        } catch {
            await close()
            throw error
        }
    }

    /// Opening nil selects the share root. Only one regular-file or directory
    /// handle can be open, and each pager call performs at most one wire request.
    func openDirectory(_ path: SMB2ReadOnlyPath?, on tree: DiskTree) async throws -> Directory {
        try requireIdle()
        guard activeTree == tree else { throw TreeStateError.inactiveTree }
        guard activeFile == nil, directoryCursor == nil else { throw FileStateError.alreadyOpen }
        state = .fileOperation
        do {
            let operation = SMB2ReadOnlyOpen(exchange: try fileExchange(tree), directory: path)
            let reply = try await transport.exchange(operation.encode(using: key))
            try checkReply(while: .fileOperation)
            let result = try operation.decode(reply, using: key)
            remainingCredits += Int(result.credits)
            let directory = Directory(id: result.id, generation: UUID())
            directoryCursor = DirectoryCursor(directory: directory)
            state = .open
            return directory
        } catch {
            await close()
            throw error
        }
    }

    func nextDirectoryPage(_ directory: Directory, maximumBytes: Int? = nil)
        async throws -> (entries: [SMB2DirectoryEntry], finished: Bool) {
        try requireIdle()
        guard let tree = activeTree, var cursor = directoryCursor, cursor.directory == directory
        else { throw FileStateError.inactiveFile }
        guard !cursor.finished else { return ([], true) }
        let limit = min(Int(negotiation.maxTransactionSize), SMB2QueryDirectory.bufferSize)
        let requested = maximumBytes ?? limit
        guard requested >= 576, requested <= limit else { throw SMB2ReadWireError.invalidRange }
        state = .fileOperation
        do {
            let request = SMB2QueryDirectory(exchange: try fileExchange(tree), fileID: directory.id,
                                             restart: !cursor.started, maximumBytes: requested)
            let reply = try await transport.exchange(request.encode(using: key))
            try checkReply(while: .fileOperation)
            let page = try request.decode(reply, using: key)
            remainingCredits += Int(page.credits)
            if !page.finished {
                guard !cursor.recentPages.contains(page.names) else { throw SMB2DirectoryWireError.repeatedPage }
                if cursor.recentPages.count == 8 { cursor.recentPages.removeFirst() }
                cursor.recentPages.append(page.names)
            }
            cursor.started = true
            cursor.finished = page.finished
            directoryCursor = cursor
            state = .open
            return (page.entries, page.finished)
        } catch {
            await close()
            throw error
        }
    }

    func closeDirectory(_ directory: Directory) async throws {
        try requireIdle()
        guard let tree = activeTree, directoryCursor?.directory == directory
        else { throw FileStateError.inactiveFile }
        state = .fileOperation
        do {
            let operation = SMB2ReadFileClose(exchange: try fileExchange(tree), file: directory.id)
            let reply = try await transport.exchange(operation.encode(using: key))
            try checkReply(while: .fileOperation)
            remainingCredits += Int(try operation.decode(reply, using: key))
            directoryCursor = nil
            state = .open
        } catch {
            await close()
            throw error
        }
    }

    private func fileExchange(_ tree: DiskTree) throws -> SMB2ReadExchange {
        SMB2ReadExchange(messageID: try reserveRequest(), sessionID: sessionID,
                         treeID: tree.treeID, supportsMultiCredit: supportsMultiCredit)
    }

    private var supportsMultiCredit: Bool { negotiation.capabilities.contains(.largeMTU) }

    private func requireIdle() throws {
        switch state {
        case .open: return
        case .closed: throw USMBError.transportClosed
        case .connectingTree, .disconnectingTree, .fileOperation, .loggingOff: throw USMBError.transportBusy
        }
    }

    private func reserveRequest() throws -> UInt64 {
        try Task.checkCancellation()
        guard remainingCredits > 0 else { throw USMBError.creditExhausted }
        guard nextMessageID < UInt64.max else { throw USMBError.transportClosed }
        let id = nextMessageID
        nextMessageID += 1
        remainingCredits -= 1
        return id
    }

    private func checkReply(while expected: State) throws {
        try Task.checkCancellation()
        guard state == expected else { throw USMBError.transportClosed }
    }

    /// Send and verify LOGOFF, then close even when the exchange fails.
    public func logoff() async throws {
        try requireIdle()
        state = .loggingOff
        do {
            let id = try reserveRequest()
            var writer = WireWriter(data: SMB2Header.synchronousRequest(
                command: .logoff, messageID: id, sessionID: sessionID,
                creditCharge: supportsMultiCredit ? 1 : 0))
            writer.put(UInt16(4))
            writer.put(UInt16(0))
            let packet = try await transport.exchange(key.sign(writer.data))
            try checkReply(while: .loggingOff)
            let header = try SMB2Header(decoding: packet)
            guard header.command == .logoff, header.messageID == id,
                  header.sessionID == sessionID, header.treeID == 0, header.nextCommand == 0
            else { throw USMBError.correlationMismatch }
            guard header.flags == 9 else { throw USMBError.invalidSignature }
            try key.verify(packet)
            guard header.status == .success else { throw USMBError.serverStatus(header.status) }
            let bytes = WireReader(packet)
            guard bytes.count == 68, bytes.le(64, as: UInt16.self) == 4
            else { throw USMBError.malformedLogoff }
        } catch {
            await close()
            throw error
        }
        await close()
    }

    public func close() async {
        guard state != .closed else { return }
        state = .closed
        activeTree = nil
        activeFile = nil
        directoryCursor = nil
        await transport.close()
    }
}
#endif
