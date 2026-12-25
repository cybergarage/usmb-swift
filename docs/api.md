# Read-only client API

The public read-only client is for a **specific trusted endpoint** only. It cannot independently verify the server's identity using NTLM. Its authenticated route requires explicit endpoint approval and caller-supplied credentials; it does not scan, read OS credentials, persist secrets, or retry with another dialect, guest, or unsigned SMB. The separately opted-in credential-free route is explained in [guest access](guest-access.md). Use only a trusted network and a server/share you control or can independently trust. SMB signing does not encrypt file contents.

```swift
import USMB

let target = try SMB21ReadOnlyClient.Endpoint(
    host: "files.example.test", port: 445, share: "photos",
    trust: .callerTrustsThisEndpoint)
let credentials = try SMB21ReadOnlyClient.Credentials(
    user: suppliedUser, domain: suppliedDomain, password: suppliedPassword)
let client = try await SMB21ReadOnlyClient.connect(to: target, credentials: credentials)
do {
    let directory = try await client.openDirectory()
    while true {
        let page = try await client.nextPage(directory)
        for entry in page.entries { print(entry.name) }
        if page.finished { break }
    }
    try await client.closeDirectory(directory)
    // Components are relative to this share; not a free-form path or URL.
    let firstChunk = try await client.read(components: ["holiday.jpg"], offset: 0, maximumBytes: 4096)
    print(firstChunk.data.count)
    try await client.disconnect()
} catch {
    await client.close()
    throw error
}
```

The client offers one active directory cursor or persistent regular-file handle at a time, with bounded pages, file-size metadata, and read-only byte ranges. The one-shot path-based file calls open an existing regular file, then close it; no writes, deletes or truncation are possible. Distinguish an empty filtered page from completed enumeration using `finished`. A short read can contain more available data after that chunk; use `data.count` to advance and an empty read to detect EOF. The contents may change between calls, even with a retained handle. Cancellation or unverified wire replies invalidate the client; network/credential errors are not automatically retried.

### Process a file without buffering it all

For media or large files, consume each bounded range before asking for the next. The chunk limit is the lower of the server's negotiated maximum and 64 KiB. This example hashes each chunk and does not hold the entire file in memory:

```swift
import CryptoKit
import Foundation

do {
    let file = try await client.openFile(components: ["album", "写真.jpg"])
    let chunkSize = min(32 * 1024, client.maximumReadBytes)
    var offset: UInt64 = 0
    var hash = SHA256()
    while offset < file.size {
        let count = Int(min(UInt64(chunkSize), file.size - offset))
        let part = try await client.read(file, offset: offset, maximumBytes: count)
        guard !part.data.isEmpty else {
            throw CocoaError(.fileReadCorruptFile)
        }
        hash.update(data: part.data) // Or pass bytes to a bounded consumer.
        offset += UInt64(part.data.count)
    }
    let digest = hash.finalize()
    print(digest)
    try await client.closeFile(file)
    try await client.disconnect()
} catch {
    await client.close()
    throw error
}
```

The persistent handle avoids opening and closing the remote file for every range while the connection is alive. It is not an SMB durable or persistent handle across reconnects. It supports nonsequential offsets for consumers that seek. The original `read(components:offset:maximumBytes:)` behaves exactly as before and reopens the file on each call. `File.size` and the range result's `fileSizeAtOpen` are the size observed when opening that specific handle: no snapshot or unchanged-content guarantee. The example reads only that opening size and rejects early EOF. Applications should reject inconsistent or unexpectedly short data, bound retained buffers, and enforce their own time budgets. Each request remains sequential and at most 64 KiB (or the lower negotiated limit); throughput depends on the server and network, and is not guaranteed for all bitrates.

Use one owner per open file. Schedule ranges individually, and serialize them, including multiple overlapping or out-of-order consumer requests. `FileHandleError.fileAlreadyOpen` rejects a second file or directory or a one-shot file operation while a persistent handle is open; `FileHandleError.inactiveFile` rejects an inactive, stale or another client's handle. These validations, like range validation, do not send wire traffic or close the client. A directory must still be closed before any file operation.

On normal completion, `closeFile(_:)` releases the handle and `disconnect()` releases the connection; `disconnect()` also closes an active file or directory. Cancel an in-flight task or call `close()` to abort the connection. In a seekable media loader, an individual obsolete demand can be discarded without cancelling the shared transport: let the bounded outstanding read finish, discard its data, then handle the next demand. Reserve connection cancellation for ending the playback owner or a terminal failure. Reconnect explicitly after timeout, denial or transport loss; the client does not silently retry or resume. The same file API is available in the explicitly opted-in guest route; its unsigned/unencrypted trust limitations are unchanged.

## API surface

| Operation | Purpose |
| --- | --- |
| `connect(to:credentials:)` | Authenticate and connect to an exact trusted disk share, signed |
| `connectGuest(to:)`, `guestShares(host:port:trust:)` | Explicit unsigned credential-free access, local IPv4 only |
| `access` | Report authenticated/signed, unsigned guest, unsigned anonymous, or unsigned unclassified session |
| `openDirectory(components:)`, `nextPage(_:maximumBytes:)`, `closeDirectory(_:)` | Enumerate one directory in bounded pages |
| `fileMetadata(components:)` | Observe file size |
| `read(components:offset:maximumBytes:)` | Open, read one bounded byte range and close |
| `openFile(components:)`, `read(_:offset:maximumBytes:)`, `closeFile(_:)` | Keep one read-only file handle open for bounded ranges and seeking |
| `disconnect()`, `close()` | Graceful logout using the selected mode, or immediate abort |

Use one operation and one active file or directory at a time per client. The client is an actor, but does not queue or multiplex concurrent operations. Multiple independent connections require separate clients. See [security](security.md) and [protocol](protocol.md).

## Versioning and compatibility

The initial stable release defines the source-level public interface of the `USMB` product. From 1.0.0, incompatible changes to this interface require a new major release, following [Semantic Versioning](https://semver.org/spec/v2.0.0.html). This is a source compatibility commitment, not a stable binary ABI or a promise of server compatibility beyond the documented protocol and tested configurations.

| Public API group | Types |
| --- | --- |
| Read-only client | `SMB21ReadOnlyClient` and its public nested types, `SMB21ReadOnlyError`, `SMB21SessionAccess`, `SMB21GuestError` |
| Transport and probe | `DirectTCP`, `DirectTCPDecoder`, `SMB2Transport`, `SMB2NetworkTransport`, `SMB2Negotiator` |
| Public wire metadata | `USMBError`, `SMBStatus`, `SMB2Command`, `SMB2Dialect`, `SMB2Capabilities`, `SMB2SecurityMode`, `SMB2Header`, `SMB2NegotiateRequest`, `SMB2Negotiation` |
| Advanced injected authentication | `SMB2SessionSetupRequest`, `SMB2SessionSetupReply`, `SMB21SigningKey`, `SMB2AuthenticationProvider`, `SMB21SignedSession` |

Applications should prefer the read-only client unless they specifically need lower-level protocol functionality. Protocol internals, private types, and internal SMB 3.1.1 experiments are not public API. The package may add new compatible features; it does not promise encrypted SMB 3 interoperability in the 1.0 release.

## Optional server discovery (iOS and macOS, since 1.1.0)

```swift
import USMB

let result = try await SMBDiscovery.search(timeout: 5)
for endpoint in result.endpoints {
    print(endpoint.host, endpoint.port, endpoint.names, endpoint.sources)
}
// For Bonjour without WS-Discovery: protocols: [.bonjour]
```

Call from an explicit foreground browse action; cancellation throws `CancellationError`. The API returns partial success with separate `bonjour` and `wsDiscovery` statuses (`complete`, `partial`, `failed`, `disabled`). Complete means the bounded browse ended without a detected error, not a complete network inventory. WSD only identifies candidate computers; the advertised or assumed endpoint needs independent trust and compatibility checks before authentication. Names are unauthenticated display hints. Optional Windows WSD metadata can supply a computer name; Bonjour names remain preferred, and missing metadata never discards the IP candidate. See [WS-Discovery metadata](ws-discovery-metadata.md), [commands](commands.md) and [iOS privacy requirements](getting-started.md).
