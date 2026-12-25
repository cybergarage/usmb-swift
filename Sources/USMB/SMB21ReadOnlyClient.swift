// SPDX-License-Identifier: Apache-2.0
#if canImport(Network) && canImport(CryptoKit)
import Foundation

/// Errors for local client validation and lifecycle. Wire/server errors may
/// also be returned and invalidate the connection.
public enum SMB21ReadOnlyError: Error, Equatable, Sendable {
    case invalidEndpoint, unsupportedTrust, invalidCredentials, invalidPath, invalidRange
    case busy, closed, directoryAlreadyOpen, inactiveDirectory
}

/// One SMB 2.1 direct disk share. The ordinary authenticated route always requires signing.
/// Only the explicitly separate guest route uses unauthenticated unsigned SMB.
/// There is no discovery, alternate protocol, credential storage, or write API.
public actor SMB21ReadOnlyClient {
    public enum EndpointTrust: Sendable {
        /// Supply only a host, port and share you control or independently trust.
        /// NTLM does not itself independently authenticate the server's identity.
        case callerTrustsThisEndpoint
        case requireIndependentServerIdentity
    }

    public struct Endpoint: Sendable {
        public let host: String
        public let port: UInt16
        public let share: String
        fileprivate let internalEndpoint: ExplicitNTLMEndpoint

        public init(host: String, port: UInt16, share: String, trust: EndpointTrust) throws {
            guard case .callerTrustsThisEndpoint = trust else { throw SMB21ReadOnlyError.unsupportedTrust }
            do {
                internalEndpoint = try ExplicitNTLMEndpoint(host: host, port: port, share: share,
                                                            trust: .callerTrustsThisEndpoint)
            } catch { throw SMB21ReadOnlyError.invalidEndpoint }
            self.host = host; self.port = port; self.share = share
        }
    }

    /// This opt-in is deliberately separate from EndpointTrust. Guest mode
    /// cannot verify server identity or protect traffic from modifications.
    public enum GuestTrust: Sendable {
        case callerAcceptsUnsignedUnauthenticatedLocalEndpoint
    }

    public struct GuestEndpoint: Sendable {
        public let host: String
        public let port: UInt16
        public let share: String
        fileprivate let internalEndpoint: ExplicitNTLMEndpoint

        public init(host: String, port: UInt16 = 445, share: String, trust: GuestTrust) throws {
            guard GuestIPv4.isAllowed(host) else { throw SMB21GuestError.invalidLocalIPv4 }
            do {
                internalEndpoint = try ExplicitNTLMEndpoint(host: host, port: port, share: share,
                                                            trust: .callerTrustsThisEndpoint)
            } catch { throw SMB21ReadOnlyError.invalidEndpoint }
            self.host = host; self.port = port; self.share = share
        }
    }

    public struct GuestShareListing: Sendable, Equatable {
        public let access: SMB21SessionAccess
        public let shares: [SMBListedShare]
    }

    /// List visible disk shares using a fresh unsigned, credential-free IPC$
    /// connection. A server may deny enumeration even if it permits a share.
    public static func guestShares(host: String, port: UInt16 = 445,
                                   trust: GuestTrust) async throws -> GuestShareListing {
        let endpoint = try GuestEndpoint(host: host, port: port, share: "IPC$", trust: trust)
        let session = try await SMB21SignedSession.connectGuest(to: endpoint.internalEndpoint)
        do {
            let shares = try await session.enumerateShares(endpoint.internalEndpoint.path)
            try await session.logoff()
            return GuestShareListing(access: session.access, shares: shares)
        } catch { await session.close(); throw error }
    }

    /// A one-connection credential passed by the caller. No Codable support,
    /// persistence or diagnostic reflection is provided.
    public struct Credentials: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
        fileprivate let value: ExplicitNTLMCredentials

        public init(user: String, domain: String, password: String) throws {
            do { value = try ExplicitNTLMCredentials(user: user, domain: domain, password: password) }
            catch { throw SMB21ReadOnlyError.invalidCredentials }
        }

        public var description: String { "SMB21ReadOnlyClient.Credentials(<redacted>)" }
        public var debugDescription: String { description }
        public var customMirror: Mirror { Mirror(self, children: [:]) }
    }

    /// Enumerate visible disk shares from the explicitly trusted server.
    /// The credentials are used only for a fresh signed IPC$ connection.
    public static func shares(host: String, port: UInt16 = 445, trust: EndpointTrust,
                              credentials: Credentials) async throws -> [SMBListedShare] {
        guard case .callerTrustsThisEndpoint = trust else { throw SMBShareEnumerationError.unsupportedTrust }
        let endpoint: ExplicitNTLMEndpoint
        do { endpoint = try ExplicitNTLMEndpoint(host: host, port: port, share: "IPC$", trust: .callerTrustsThisEndpoint) }
        catch { throw SMBShareEnumerationError.invalidEndpoint }
        let session = try await SMB21SignedSession.connectExplicitNTLM(to: endpoint, credentials: credentials.value)
        do {
            let shares = try await session.enumerateShares(endpoint.path)
            try await session.logoff()
            return shares
        } catch { await session.close(); throw error }
    }

    /// An opaque handle scoped to the client that opened it.
    public struct Directory: Sendable, Equatable {
        fileprivate let handle: SMB21SignedSession.Directory
    }

    public struct DirectoryEntry: Equatable, Sendable {
        public let name: String
        public let isDirectory: Bool
        public let size: UInt64
    }

    public struct DirectoryPage: Equatable, Sendable {
        public let entries: [DirectoryEntry]
        public let finished: Bool
    }

    public struct FileMetadata: Equatable, Sendable {
        /// File size observed when this operation opened the file.
        public let size: UInt64
    }

    public struct FileRead: Equatable, Sendable {
        public let data: Data
        public let fileSizeAtOpen: UInt64
    }

    /// An opaque open regular-file handle scoped to the client that opened it.
    public struct File: Equatable, Sendable {
        fileprivate let handle: SMB21SignedSession.ReadFile

        /// The size reported when the file was opened, not a snapshot guarantee.
        public var size: UInt64 { handle.size }
    }

    /// Local validation errors for a persistent open-file handle. These do not
    /// invalidate the client. The existing SMB21ReadOnlyError cases are unchanged.
    public enum FileHandleError: Error, Equatable, Sendable {
        case fileAlreadyOpen, inactiveFile
    }

    private enum State: Equatable { case idle, busy, closed }
    private let session: SMB21SignedSession
    private let tree: SMB21SignedSession.DiskTree
    private var state = State.idle
    private var directory: Directory?
    private var file: File?
    public nonisolated let access: SMB21SessionAccess
    public nonisolated let maximumReadBytes: Int
    public nonisolated let maximumDirectoryPageBytes: Int

    init(session: SMB21SignedSession, tree: SMB21SignedSession.DiskTree) {
        self.session = session; self.tree = tree
        access = session.access
        maximumReadBytes = min(Int(session.negotiation.maxReadSize), SMB2BoundedRead.maximumChunk)
        maximumDirectoryPageBytes = min(Int(session.negotiation.maxTransactionSize), SMB2QueryDirectory.bufferSize)
    }

    /// Explicit SMB 2.1/NTLMv2 only, to the exact supplied endpoint. The
    /// server must support signing; no unsigned or SMB3 fallback is made.
    public static func connect(to endpoint: Endpoint, credentials: Credentials) async throws -> SMB21ReadOnlyClient {
        try Task.checkCancellation()
        let session = try await SMB21SignedSession.connectExplicitNTLM(to: endpoint.internalEndpoint,
                                                                      credentials: credentials.value)
        do {
            let tree = try await session.connectDisk(endpoint.internalEndpoint.path)
            try Task.checkCancellation()
            return SMB21ReadOnlyClient(session: session, tree: tree)
        } catch {
            await session.close()
            throw error
        }
    }

    /// Credential-free SMB 2.1, only on a separately trusted local IPv4
    /// endpoint. Guest or null sessions are expressly unsigned and not encrypted.
    /// No fallback from authenticated access and no server policy changes.
    public static func connectGuest(to endpoint: GuestEndpoint) async throws -> SMB21ReadOnlyClient {
        try Task.checkCancellation()
        let session = try await SMB21SignedSession.connectGuest(to: endpoint.internalEndpoint)
        do {
            let tree = try await session.connectDisk(endpoint.internalEndpoint.path)
            try Task.checkCancellation()
            return SMB21ReadOnlyClient(session: session, tree: tree)
        } catch {
            await session.close()
            throw error
        }
    }

    /// Empty components select the share root. One directory can be open
    /// at a time; close it before opening a file or another directory.
    public func openDirectory(components: [String] = []) async throws -> Directory {
        try requireIdle()
        guard directory == nil else { throw SMB21ReadOnlyError.directoryAlreadyOpen }
        guard file == nil else { throw FileHandleError.fileAlreadyOpen }
        let path: SMB2ReadOnlyPath? = components.isEmpty ? nil : try Self.path(components)
        state = .busy
        let handle = try await perform {
            try await self.session.openDirectory(path, on: self.tree)
        }
        try finishOperation()
        let opened = Directory(handle: handle)
        directory = opened
        return opened
    }

    /// Requests at most one bounded page. An empty page is not end-of-list
    /// unless `finished` is true (e.g. dot and reparse entries are filtered).
    public func nextPage(_ handle: Directory, maximumBytes: Int? = nil) async throws -> DirectoryPage {
        try requireIdle()
        guard directory == handle else { throw SMB21ReadOnlyError.inactiveDirectory }
        let limit = maximumBytes ?? maximumDirectoryPageBytes
        guard limit >= 576, limit <= maximumDirectoryPageBytes
        else { throw SMB21ReadOnlyError.invalidRange }
        state = .busy
        let page = try await perform {
            try await self.session.nextDirectoryPage(handle.handle, maximumBytes: limit)
        }
        try finishOperation()
        return DirectoryPage(entries: page.entries.map {
            DirectoryEntry(name: $0.name, isDirectory: $0.isDirectory, size: $0.size)
        }, finished: page.finished)
    }

    public func closeDirectory(_ handle: Directory) async throws {
        try requireIdle()
        guard directory == handle else { throw SMB21ReadOnlyError.inactiveDirectory }
        state = .busy
        try await perform {
            try await self.session.closeDirectory(handle.handle)
        }
        try finishOperation()
        directory = nil
    }

    /// Opens an existing regular file read-only, observes size, and closes it.
    public func fileMetadata(components: [String]) async throws -> FileMetadata {
        try requireFileSlot()
        let path = try Self.path(components)
        state = .busy
        let metadata = try await perform {
            let file = try await self.session.openReadOnly(path, on: self.tree)
            try await self.session.closeFile(file)
            return FileMetadata(size: file.size)
        }
        try finishOperation()
        return metadata
    }

    /// Opens an existing regular file read-only, reads at most one chunk,
    /// then closes it. An empty result is EOF; a short nonempty read alone
    /// does not necessarily establish EOF. Reopening can observe file changes.
    public func read(components: [String], offset: UInt64, maximumBytes: Int) async throws -> FileRead {
        try requireFileSlot()
        guard (1...maximumReadBytes).contains(maximumBytes), offset <= UInt64.max - UInt64(maximumBytes)
        else { throw SMB21ReadOnlyError.invalidRange }
        let path = try Self.path(components)
        state = .busy
        let result = try await perform {
            let file = try await self.session.openReadOnly(path, on: self.tree)
            let bytes = try await self.session.read(file, offset: offset, count: maximumBytes)
            try await self.session.closeFile(file)
            return FileRead(data: bytes, fileSizeAtOpen: file.size)
        }
        try finishOperation()
        return result
    }

    /// Opens an existing regular file with read-only access and retains its
    /// server handle. Close it before opening a directory or another file.
    public func openFile(components: [String]) async throws -> File {
        try requireFileSlot()
        let path = try Self.path(components)
        state = .busy
        let handle = try await perform {
            try await self.session.openReadOnly(path, on: self.tree)
        }
        try finishOperation()
        let opened = File(handle: handle)
        file = opened
        return opened
    }

    /// Reads one bounded byte range from an already open regular file. Offsets
    /// may be nonsequential. Empty means EOF; a short nonempty read alone does
    /// not establish EOF. File size is the value observed on opening, not a
    /// new stat or a guarantee against concurrent modifications.
    public func read(_ handle: File, offset: UInt64, maximumBytes: Int) async throws -> FileRead {
        try requireIdle()
        guard file == handle else { throw FileHandleError.inactiveFile }
        guard (1...maximumReadBytes).contains(maximumBytes), offset <= UInt64.max - UInt64(maximumBytes)
        else { throw SMB21ReadOnlyError.invalidRange }
        state = .busy
        let bytes = try await perform {
            try await self.session.read(handle.handle, offset: offset, count: maximumBytes)
        }
        try finishOperation()
        return FileRead(data: bytes, fileSizeAtOpen: handle.size)
    }

    /// Releases an open file. A stale or another client's handle is rejected
    /// locally without affecting the connection or sending a wire request.
    public func closeFile(_ handle: File) async throws {
        try requireIdle()
        guard file == handle else { throw FileHandleError.inactiveFile }
        state = .busy
        try await perform {
            try await self.session.closeFile(handle.handle)
        }
        try finishOperation()
        file = nil
    }

    /// Gracefully closes any open file or directory, then sends protected
    /// (signed in authenticated mode) disconnect and logoff. Use `close()`
    /// to abort an in-flight operation immediately.
    public func disconnect() async throws {
        if state == .closed { return }
        try requireIdle()
        let active = directory
        let activeFile = file
        state = .busy
        try await perform {
            if let active { try await self.session.closeDirectory(active.handle) }
            if let activeFile { try await self.session.closeFile(activeFile.handle) }
            try await self.session.disconnectDisk(self.tree)
            try await self.session.logoff()
        }
        try finishOperation()
        directory = nil
        file = nil
        state = .closed
    }

    public func close() async {
        state = .closed
        directory = nil
        file = nil
        await session.close()
    }

    private static func path(_ components: [String]) throws -> SMB2ReadOnlyPath {
        do { return try SMB2ReadOnlyPath(components: components) }
        catch { throw SMB21ReadOnlyError.invalidPath }
    }

    private func requireIdle() throws {
        switch state {
        case .idle: return
        case .busy: throw SMB21ReadOnlyError.busy
        case .closed: throw SMB21ReadOnlyError.closed
        }
    }

    private func requireFileSlot() throws {
        try requireIdle()
        guard directory == nil else { throw SMB21ReadOnlyError.directoryAlreadyOpen }
        guard file == nil else { throw FileHandleError.fileAlreadyOpen }
    }

    // Keep the busy state through any hop back to the caller, then commit
    // actor-local handles and release it without an intervening suspension.
    private func finishOperation() throws {
        guard state == .busy else { throw SMB21ReadOnlyError.closed }
        state = .idle
    }

    private func perform<T: Sendable>(_ block: @Sendable () async throws -> T) async throws -> T {
        do {
            guard state == .busy else { throw SMB21ReadOnlyError.closed }
            try Task.checkCancellation()
            let result = try await block()
            try Task.checkCancellation()
            guard state == .busy else { throw SMB21ReadOnlyError.closed }
            return result
        } catch {
            await close()
            throw error
        }
    }
}
#endif
