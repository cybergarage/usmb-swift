// SPDX-License-Identifier: Apache-2.0
#if os(macOS)
import Darwin
import Foundation
import USMB

@main
enum CLI {
    private static let usage = """
    Usage:
      usmb --host HOST --port PORT --share SHARE --trust-endpoint [--credentials-stdin | --guest]
           [--offset N] [--length N] list|stat|read [-- PATH_COMPONENT...]
      usmb --host HOST --port PORT --trust-endpoint [--credentials-stdin | --guest] shares

    SMB 2.1 only; signing mandatory by default, no encryption or independent NTLM server identity.
    --guest explicitly selects UNSIGNED, credential-free access on a trusted local IPv4 literal.
    Guest and anonymous access have no integrity or confidentiality; never automatic fallback.
    --trust-endpoint means you control or independently trust this exact endpoint.
    Enter credentials at no-echo prompts, or provide three UTF-8 stdin lines:
    username, domain (may be empty), password. No credential flags or environment values.
    list: NDJSON entries (empty path means root). stat: JSON size of an existing regular file.
    shares: NDJSON visible disk shares; guest listing only when server permits it.
    read: binary stdout; optional --offset and --length limit the range.
    """

    private enum Failure: Error {
        case arguments, trust, credentials, changedOrTruncated
    }

    private enum Command: String { case list, stat, read, shares }

    private struct Arguments {
        let endpoint: SMB21ReadOnlyClient.Endpoint?
        let host: String
        let port: UInt16
        let command: Command
        let components: [String]
        let fromStdin: Bool
        let guest: Bool
        let guestEndpoint: SMB21ReadOnlyClient.GuestEndpoint?
        let offset: UInt64
        let length: UInt64?

        init(_ arguments: [String]) throws {
            var flags = Set<String>()
            var values: [String: String] = [:]
            var index = 0
            var selected: Command?
            while index < arguments.count {
                let option = arguments[index]
                index += 1
                if let command = Command(rawValue: option) {
                    selected = command
                    break
                }
                guard flags.insert(option).inserted else { throw Failure.arguments }
                switch option {
                case "--trust-endpoint", "--credentials-stdin", "--guest":
                    continue
                case "--host", "--port", "--share", "--offset", "--length":
                    guard index < arguments.count, !arguments[index].hasPrefix("--") else { throw Failure.arguments }
                    values[option] = arguments[index]
                    index += 1
                default:
                    throw Failure.arguments
                }
            }
            guard flags.contains("--trust-endpoint") else { throw Failure.trust }
            guard let selected, let host = values["--host"], let rawPort = values["--port"],
                  let port = UInt16(rawPort), port > 0
            else { throw Failure.arguments }
            if index < arguments.count {
                guard arguments[index] == "--" else { throw Failure.arguments }
                index += 1
            }
            components = Array(arguments[index...])
            guard selected == .list || selected == .shares || !components.isEmpty else { throw Failure.arguments }
            self.host = host; self.port = port
            command = selected
            fromStdin = flags.contains("--credentials-stdin")
            guest = flags.contains("--guest")
            guard !guest || !fromStdin else { throw Failure.arguments }
            if let rawOffset = values["--offset"] {
                guard selected == .read, let offset = UInt64(rawOffset) else { throw Failure.arguments }
                self.offset = offset
            } else { offset = 0 }
            if let rawLength = values["--length"] {
                guard selected == .read, let length = UInt64(rawLength), length > 0
                else { throw Failure.arguments }
                self.length = length
            } else { length = nil }
            if selected == .shares {
                guard values["--share"] == nil, components.isEmpty else { throw Failure.arguments }
                endpoint = nil
                guestEndpoint = nil
                // Validate the server before prompting for secrets or connecting.
                if guest {
                    _ = try SMB21ReadOnlyClient.GuestEndpoint(host: host, port: port, share: "IPC$",
                                                             trust: .callerAcceptsUnsignedUnauthenticatedLocalEndpoint)
                } else {
                    _ = try SMB21ReadOnlyClient.Endpoint(host: host, port: port, share: "IPC$", trust: .callerTrustsThisEndpoint)
                }
            } else {
                guard let share = values["--share"] else { throw Failure.arguments }
                if guest {
                    endpoint = nil
                    guestEndpoint = try SMB21ReadOnlyClient.GuestEndpoint(host: host, port: port, share: share,
                                                                         trust: .callerAcceptsUnsignedUnauthenticatedLocalEndpoint)
                } else {
                    guestEndpoint = nil
                    endpoint = try SMB21ReadOnlyClient.Endpoint(host: host, port: port, share: share,
                                                               trust: .callerTrustsThisEndpoint)
                }
            }
        }
    }

    struct DirectoryJSON: Encodable {
        let name: String
        let isDirectory: Bool
        let size: UInt64
    }

    struct MetadataJSON: Encodable {
        let size: UInt64
    }

    static func main() async {
        // A downstream consumer closing stdout is an I/O error; unwind the
        // connection normally instead of dying before the close path runs.
        signal(SIGPIPE, SIG_IGN)
        let arguments = Array(CommandLine.arguments.dropFirst())
        if arguments == ["--help"] || arguments == ["-h"] {
            do { try output(Data((usage + "\n").utf8)) } catch { exit(1) }
            return
        }
        var guestRequested = false
        do {
            let options = try Arguments(arguments)
            guestRequested = options.guest
            if options.guest {
                try FileHandle.standardError.write(contentsOf: Data("usmb: Guest mode: unsigned, unauthenticated, unencrypted connection.\n".utf8))
            }
            if options.command == .shares {
                let shares: [SMBListedShare]
                if options.guest {
                    let listing = try await SMB21ReadOnlyClient.guestShares(host: options.host, port: options.port,
                                                                          trust: .callerAcceptsUnsignedUnauthenticatedLocalEndpoint)
                    shares = listing.shares
                    try guestAccess(listing.access)
                } else {
                    shares = try await SMB21ReadOnlyClient.shares(host: options.host, port: options.port,
                                                                 trust: .callerTrustsThisEndpoint, credentials: credentials(options))
                }
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.sortedKeys]
                for share in shares { try output(encoder.encode(share) + Data([10])) }
                return
            }
            let client: SMB21ReadOnlyClient
            if let endpoint = options.guestEndpoint {
                client = try await SMB21ReadOnlyClient.connectGuest(to: endpoint)
            } else if let endpoint = options.endpoint {
                client = try await SMB21ReadOnlyClient.connect(to: endpoint, credentials: credentials(options))
            } else { throw Failure.arguments }
            do {
                if options.guest { try guestAccess(client.access) }
                try await run(options, on: client)
                try await client.disconnect()
            } catch {
                await client.close()
                throw error
            }
        } catch {
            // Print fixed explanations or numeric status; never describe user
            // arguments, Swift errors, credential/token/key values, or paths.
            let code: Int32
            let message: String
            switch error {
            case Failure.trust:
                code = 2; message = "Specify --trust-endpoint only for an endpoint you independently trust."
            case Failure.arguments, SMB21ReadOnlyError.invalidEndpoint, SMB21ReadOnlyError.invalidPath,
                 SMB21ReadOnlyError.invalidRange:
                code = 2; message = "Invalid options, endpoint, path, or range. See --help."
            case SMB21GuestError.invalidLocalIPv4:
                code = 2; message = "Guest mode requires a trusted local IPv4 literal."
            case SMB21GuestError.signingRequired:
                code = 1; message = "Guest mode rejected: server requires signing."
            case SMB21GuestError.unexpectedAuthentication:
                code = 1; message = "Server did not establish a compatible credential-free session."
            case Failure.credentials, SMB21ReadOnlyError.invalidCredentials:
                code = 2; message = "Could not read valid credentials."
            case Failure.changedOrTruncated:
                code = 1; message = "The remote file changed or was truncated during the read."
            case SMBShareEnumerationError.malformedRPC:
                code = 1; message = "Malformed share enumeration RPC response."
            case SMBShareEnumerationError.rejectedBind:
                code = 1; message = "Share enumeration RPC bind rejected."
            case SMBShareEnumerationError.limitExceeded:
                code = 1; message = "Share enumeration safety limit exceeded."
            case SMBShareEnumerationError.incompleteEnumeration:
                code = 1; message = "Share enumeration could not complete."
            case SMBShareEnumerationError.serverStatus(let status):
                code = 1; message = String(format: "Share enumeration rejected (0x%08x).", status)
            case SMBShareEnumerationError.rpcFault(let status):
                code = 1; message = String(format: "Share enumeration RPC fault (0x%08x).", status)
            case USMBError.correlationMismatch:
                code = 1; message = "SMB reply correlation failed."
            case USMBError.invalidSignature:
                code = 1; message = "SMB reply signature verification failed."
            case USMBError.serverStatus(let status):
                code = 1; message = String(format: "SMB request rejected (0x%08x).", status.rawValue)
            default:
                code = 1; message = guestRequested ? "The unsigned guest SMB 2.1 operation did not complete." : "The signed SMB 2.1 operation did not complete."
            }
            try? FileHandle.standardError.write(contentsOf: Data(("usmb: " + message + "\n").utf8))
            exit(code)
        }
    }

    private static func guestAccess(_ access: SMB21SessionAccess) throws {
        let label: String
        switch access {
        case .unsignedGuest: label = "guest"
        case .unsignedAnonymous: label = "anonymous (null)"
        case .unsignedUnclassified: label = "unclassified (no guest/null flag)"
        case .signedAuthenticated: throw SMB21GuestError.unexpectedAuthentication
        }
        try FileHandle.standardError.write(contentsOf: Data(("usmb: Unsigned session: " + label + " session.\n").utf8))
    }

    private static func credentials(_ options: Arguments) throws -> SMB21ReadOnlyClient.Credentials {
        let user: String
        let domain: String
        let password: String
        if options.fromStdin {
            guard isatty(STDIN_FILENO) == 0 else { throw Failure.credentials }
            user = try stdinLine(maximum: 256)
            domain = try stdinLine(maximum: 1024)
            password = try stdinLine(maximum: 4096)
        } else {
            user = try prompt("Username: ", maximum: 256)
            domain = try prompt("Domain (empty if none): ", maximum: 1024)
            password = try prompt("Password: ", maximum: 4096)
        }
        return try SMB21ReadOnlyClient.Credentials(user: user, domain: domain, password: password)
    }

    private static func stdinLine(maximum: Int) throws -> String {
        var bytes = Data()
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        while let byte = try FileHandle.standardInput.read(upToCount: 1)?.first {
            if byte == 10 {
                guard let result = String(data: bytes, encoding: .utf8) else { throw Failure.credentials }
                return result
            }
            guard byte != 0, bytes.count < maximum else { throw Failure.credentials }
            bytes.append(byte)
        }
        throw Failure.credentials
    }

    private static func prompt(_ label: String, maximum: Int) throws -> String {
        // An extra byte beyond the accepted limit ensures truncation is rejected.
        var buffer = [CChar](repeating: 0, count: maximum + 2)
        defer { _ = buffer.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
        return try label.withCString { title in
            try buffer.withUnsafeMutableBufferPointer { input in
                guard let base = input.baseAddress,
                      readpassphrase(title, base, input.count, RPP_REQUIRE_TTY) != nil
                else { throw Failure.credentials }
                let count = strlen(base)
                guard count <= maximum,
                      let value = String(bytes: input.prefix(count).map { UInt8(bitPattern: $0) }, encoding: .utf8)
                else { throw Failure.credentials }
                return value
            }
        }
    }

    private static func run(_ options: Arguments, on client: SMB21ReadOnlyClient) async throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        switch options.command {
        case .shares: throw Failure.arguments
        case .list:
            let directory = try await client.openDirectory(components: options.components)
            while true {
                let page = try await client.nextPage(directory)
                for entry in page.entries {
                    try output(encoder.encode(DirectoryJSON(name: entry.name, isDirectory: entry.isDirectory,
                                                           size: entry.size)) + Data([10]))
                }
                if page.finished { break }
            }
            try await client.closeDirectory(directory)
        case .stat:
            let file = try await client.fileMetadata(components: options.components)
            try output(encoder.encode(MetadataJSON(size: file.size)) + Data([10]))
        case .read:
            let file = try await client.fileMetadata(components: options.components)
            var offset = options.offset
            guard offset < file.size else { return }
            let available = file.size - offset
            var remaining = min(options.length ?? available, available)
            while remaining > 0 {
                let count = Int(min(UInt64(client.maximumReadBytes), remaining))
                let result = try await client.read(components: options.components, offset: offset, maximumBytes: count)
                guard result.fileSizeAtOpen == file.size, !result.data.isEmpty
                else { throw Failure.changedOrTruncated }
                try output(result.data)
                let got = UInt64(result.data.count)
                offset += got
                remaining -= got
            }
        }
    }

    private static func output(_ bytes: Data) throws {
        try FileHandle.standardOutput.write(contentsOf: bytes)
    }
}
#else
import Foundation

@main
enum CLI {
    static func main() {
        try? FileHandle.standardError.write(contentsOf: Data("The usmb command runs on macOS only.\n".utf8))
    }
}
#endif
