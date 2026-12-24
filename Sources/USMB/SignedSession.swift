#if canImport(CryptoKit)
import Foundation

/// Public establishment is a validated signed SMB 2.1 session over a fresh transport.
/// The private session engine is also used by the separately opted-in guest client.
/// Disk and enumeration operations are exposed only through the read-only facade.
public actor SMB21SignedSession {
    public nonisolated let negotiation: SMB2Negotiation
    public nonisolated let sessionID: UInt64
    private let transport: any SMB2Transport
    private let key: any SMB21WireProtection
    nonisolated let access: SMB21SessionAccess
    private let restrictedShare: SMB2SharePath?
    private var nextMessageID: UInt64
    private var remainingCredits: Int
    private var activePipe: SMB2ReadFileID?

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
                 key: any SMB21WireProtection, nextMessageID: UInt64, remainingCredits: Int,
                 restrictedShare: SMB2SharePath?, access: SMB21SessionAccess = .signedAuthenticated) {
        self.negotiation = negotiation
        self.sessionID = sessionID
        self.transport = transport
        self.key = key
        self.access = access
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

    /// Fresh credential-free negotiation. Never invoked by signed authentication or on failure.
    #if canImport(Network)
    static func connectGuest(to endpoint: ExplicitNTLMEndpoint) async throws -> SMB21SignedSession {
        guard GuestIPv4.isAllowed(endpoint.path.server) else { throw SMB21GuestError.invalidLocalIPv4 }
        try Task.checkCancellation()
        let transport = try SMB2NetworkTransport(host: endpoint.path.server, port: endpoint.port)
        return try await establishGuest(over: transport, restrictedShare: endpoint.path)
    }
    #endif

    static func establishGuest(over transport: any SMB2Transport, restrictedShare: SMB2SharePath,
                               clientID: UUID = UUID()) async throws -> SMB21SignedSession {
        do {
            try Task.checkCancellation()
            let negotiated = try SMB2Negotiation(decoding: await transport.exchange(
                SMB2NegotiateRequest(clientID: clientID).encode(requireSigning: false)), messageID: 0)
            guard !negotiated.securityMode.contains(.signingRequired) else { throw SMB21GuestError.signingRequired }
            try SPNEGO.requireNTLM(inOffer: negotiated.securityBlob)
            let key = SMB21GuestWireProtection()
            var credits = Int(negotiated.creditsGranted)
            let multi = negotiated.capabilities.contains(.largeMTU)
            let first = try SMB2SessionSetupRequest(messageID: 1,
                token: SPNEGO.initial(mechanismToken: NTLMAnonymousMessage.negotiate()),
                supportsMultiCredit: multi, requireSigning: false)
            try Task.checkCancellation()
            let challengePacket = try await transport.exchange(first.encode())
            let challenge = try SMB2SessionSetupReply(decoding: challengePacket, request: first, allowEncryptedSuccess: false)
            guard challenge.header.status == .moreProcessingRequired, challenge.header.flags == 1 else {
                throw SMB21GuestError.unexpectedAuthentication
            }
            try key.verify(challengePacket)
            credits = credits - 1 + Int(challenge.header.credits)
            guard credits > 0 else { throw USMBError.creditExhausted }
            let anonymous = try NTLMAnonymousMessage.authenticate(challenge: SPNEGO.challenge(from: challenge.token))
            let second = try SMB2SessionSetupRequest(messageID: 2, sessionID: challenge.header.sessionID,
                token: SPNEGO.anonymousResponse(mechanismToken: anonymous),
                supportsMultiCredit: multi, requireSigning: false)
            try Task.checkCancellation()
            let finalPacket = try await transport.exchange(second.encode())
            try Task.checkCancellation()
            let final = try SMB2SessionSetupReply(decoding: finalPacket, request: second,
                                                  allowEncryptedSuccess: false, allowGuestSuccess: true)
            guard final.header.status == .success, final.header.flags == 1 else { throw SMB21GuestError.unexpectedAuthentication }
            try key.verify(finalPacket)
            let access: SMB21SessionAccess
            switch final.sessionFlags {
            case 1: access = .unsignedGuest
            case 2: access = .unsignedAnonymous
            case 0:
                // MS-SMB2 3.3.5.5.3 permits anonymous IS_NULL to be omitted.
                // We sent only an anonymous token, so an unsigned success is
                // necessarily unverified and never classified as authenticated.
                access = .unsignedUnclassified
            default: throw SMB21GuestError.unexpectedAuthentication
            }
            try SPNEGO.requireAnonymousComplete(final.token)
            credits = credits - 1 + Int(final.header.credits)
            return SMB21SignedSession(negotiation: negotiated, sessionID: final.header.sessionID,
                                      transport: transport, key: key, nextMessageID: 3,
                                      remainingCredits: credits, restrictedShare: restrictedShare, access: access)
        } catch {
            await transport.close()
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

    /// Internal-only fixed IPC$ tree, srvsvc pipe, and NetrShareEnum. No
    /// general pipe/IOCTL interface escapes the session.
    func enumerateShares(_ path: SMB2SharePath) async throws -> [SMBListedShare] {
        try requireIdle()
        guard path.share == "IPC$", restrictedShare == path,
              activeTree == nil, activeFile == nil, directoryCursor == nil else { throw ExplicitNTLMError.wrongShare }
        state = .fileOperation
        do {
            let request = SMB2TreeConnectRequest(messageID: try reserveRequest(), sessionID: sessionID,
                                                 path: path, supportsMultiCredit: supportsMultiCredit)
            let response = try await transport.exchange(request.encode(using: key))
            try checkReply(while: .fileOperation)
            let reply = try SMB2TreeConnectReply(decoding: response, request: request, using: key, expectedType: 2)
            remainingCredits += Int(reply.creditsGranted)
            let tree = DiskTree(treeID: reply.treeID, generation: UUID())
            let opened = SMBSharePipeOpen(exchange: try fileExchange(tree))
            let openResponse = try await transport.exchange(opened.encode(using: key))
            try checkReply(while: .fileOperation)
            let (pipe, openCredits) = try opened.decode(openResponse, using: key)
            remainingCredits += Int(openCredits)
            activePipe = pipe

            let bind = try await pipeFragments(SMBShareRPC.bind(call: 1), call: 1, tree: tree, pipe: pipe)
            guard bind.count == 1 else { throw SMBShareEnumerationError.malformedRPC }
            let limits = try SMBShareRPC.verifyBind(bind[0])
            var resume: UInt32 = 0
            var handles = Set<UInt32>()
            var names = Set<String>()
            var result = [SMBListedShare]()
            var seenEntries = 0
            var finished = false
            for pageIndex in 0..<SMBShareRPC.maximumPages {
                let call = UInt32(pageIndex + 2)
                let query = SMBShareRPC.enumerate(call: call, resume: resume)
                guard query.count <= limits.send else { throw SMBShareEnumerationError.limitExceeded }
                let fragments = try await pipeFragments(query, call: call, tree: tree, pipe: pipe, fragmentLimit: limits.receive)
                var stub = Data()
                for fragment in fragments {
                    let r = WireReader(fragment.body)
                    if fragment.type == 3 {
                        guard fragments.count == 1, r.count >= 16, r.le(4, as: UInt16.self) == 0 else { throw SMBShareEnumerationError.malformedRPC }
                        throw SMBShareEnumerationError.rpcFault(r.le(8))
                    }
                    guard fragment.type == 2, r.count >= 8, r.le(4, as: UInt16.self) == 0,
                          Int(r.le(0, as: UInt32.self)) <= SMBShareRPC.maximumStub,
                          r.count - 8 <= SMBShareRPC.maximumStub - stub.count
                    else { throw SMBShareEnumerationError.malformedRPC }
                    stub.append(r.data.dropFirst(8))
                }
                let page = try SMBShareRPC.decodePage(stub)
                seenEntries += page.entryCount
                guard seenEntries <= SMBShareRPC.maximumEntries else { throw SMBShareEnumerationError.limitExceeded }
                for share in page.shares {
                    guard names.insert(share.name.lowercased()).inserted else { throw SMBShareEnumerationError.incompleteEnumeration }
                    result.append(share)
                }
                if !page.more { finished = true; break }
                guard let next = page.resume, handles.insert(next).inserted else { throw SMBShareEnumerationError.incompleteEnumeration }
                resume = next
            }
            guard finished else { throw SMBShareEnumerationError.limitExceeded }
            let closeRequest = SMB2ReadFileClose(exchange: try fileExchange(tree), file: pipe)
            let closeReply = try await transport.exchange(closeRequest.encode(using: key))
            try checkReply(while: .fileOperation)
            remainingCredits += Int(try closeRequest.decode(closeReply, using: key))
            activePipe = nil
            let disconnect = SMB2TreeDisconnectRequest(messageID: try reserveRequest(), sessionID: sessionID,
                                                       treeID: tree.treeID, supportsMultiCredit: supportsMultiCredit)
            let disconnectReply = try await transport.exchange(disconnect.encode(using: key))
            try checkReply(while: .fileOperation)
            remainingCredits += Int(try disconnect.verifyReply(disconnectReply, using: key))
            state = .open
            return result
        } catch {
            await close()
            throw error
        }
    }

    private func pipeFragments(_ payload: Data, call: UInt32, tree: DiskTree,
                               pipe: SMB2ReadFileID, fragmentLimit: Int = SMBShareRPC.maximumFragment) async throws -> [SMBShareRPC.Fragment] {
        let max = Int(min(negotiation.maxTransactionSize, 65_536))
        guard max >= 4280 else { throw SMBShareEnumerationError.limitExceeded }
        let request = SMBSharePipeExchange(exchange: try fileExchange(tree), pipe: pipe, maximum: max, payload: payload)
        let packet = try await pipeExchange(request.encode(using: key))
        try checkReply(while: .fileOperation)
        let (first, credits) = try request.decode(packet, using: key)
        remainingCredits += Int(credits)
        var buffer = first, fragments = [SMBShareRPC.Fragment]()
        var received = first.count
        for _ in 0..<256 {
            while let fragment = try SMBShareRPC.takeFragment(from: &buffer, call: call, limit: fragmentLimit) {
                guard (fragment.flags & 1 != 0) == fragments.isEmpty, fragments.count < 256,
                      fragments.first.map({ $0.type == fragment.type }) ?? true
                else { throw SMBShareEnumerationError.malformedRPC }
                fragments.append(fragment)
                if fragment.flags & 2 != 0 {
                    guard buffer.isEmpty else { throw SMBShareEnumerationError.malformedRPC }
                    return fragments
                }
            }
            // Continue only on the exact same pipe. No file write requests.
            let read = try SMB2BoundedRead(exchange: fileExchange(tree), file: pipe, offset: 0,
                                           count: Int(min(negotiation.maxReadSize, 65_536)))
            let reply = try await pipeExchange(read.encode(using: key))
            try checkReply(while: .fileOperation)
            let (data, credits) = try decodeSMBPipeRead(reply, request: read, key: key)
            remainingCredits += Int(credits)
            guard !data.isEmpty, data.count <= SMBShareRPC.maximumStub - received else {
                throw SMBShareEnumerationError.limitExceeded
            }
            received += data.count
            buffer.append(data)
        }
        throw SMBShareEnumerationError.limitExceeded
    }

    private func pipeExchange(_ request: Data) async throws -> SMBPipeReply {
        #if canImport(Network)
        if let network = transport as? SMB2NetworkTransport { return try await network.exchangePipe(request) }
        #endif
        return SMBPipeReply(packet: try await transport.exchange(request), pending: nil)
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

    /// Send and validate LOGOFF using the session protection, then close even on error.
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
            guard header.flags == key.responseFlags else { throw USMBError.invalidSignature }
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
        activePipe = nil
        activeFile = nil
        directoryCursor = nil
        await transport.close()
    }
}
#endif
