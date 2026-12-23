# USMB Swift

USMB (micro SMB) is an experimental Swift package for a small, read-only SMB client. It targets iOS 17+ and macOS 14+ using Swift 6, with no third-party dependencies.

## What works today

The package provides a signed read-only SMB 2.1 share client and a separate **unauthenticated SMB 2.1 NEGOTIATE probe**. The probe offers only SMB 2.1, requires the peer to advertise signing support, bounds Direct TCP frames, and checks the response against the request. The result contains the peer's *reported* capabilities, size limits, signing mode and mechanism data. These claims are not authenticated. The public probe itself does not authenticate a session or access files. The separate signed read-only client is described below. Do not treat a passing probe as evidence that a server's identity or share access has been verified.

```swift
import USMB

// Use only an SMB endpoint you are authorized to contact.
let transport = try SMB2NetworkTransport(host: "smb.example.test")
let result = try await SMB2Negotiator.probe(over: transport)
print(result.securityMode)
```

The example opens one TCP connection (default port 445) and closes it after negotiation or failure. It does not scan the network. Apple apps must handle applicable local-network privacy requirements themselves. The default network timeout is 10 seconds. The default maximum payload is 1 MiB; no configured maximum may exceed Direct TCP's 24-bit length. Implement `SMB2Transport` to unit-test the probe using an in-memory response without connecting anywhere.

## Signed read-only SMB 2.1 share

The public read-only client is for a **specific trusted endpoint** only. It cannot independently verify the server's identity using NTLM. It requires explicit endpoint approval and caller-supplied credentials; it does not scan, read OS credentials, persist secrets, or retry with another dialect, guest, or unsigned SMB. Use only a trusted network and a server/share you control or can independently trust. SMB signing does not encrypt file contents.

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

The client offers one directory cursor at a time, with bounded pages, file-size metadata, and read-only byte ranges. Each file call opens an existing regular file, then closes it; no writes, deletes or truncation are possible. Distinguish an empty filtered page from completed enumeration using `finished`. A short read can contain more available data after that chunk; use `data.count` to advance and an empty read to detect EOF. The file can change between calls. Cancellation or unverified wire replies invalidate the client; network/credential errors are not automatically retried.

### Process a file without buffering it all

For media or large files, consume each bounded range before asking for the next. The chunk limit is the lower of the server's negotiated maximum and 64 KiB. This example hashes each chunk and does not hold the entire file in memory:

```swift
import CryptoKit

let components = ["album", "写真.jpg"]
let chunkSize = min(32 * 1024, client.maximumReadBytes)
var offset: UInt64 = 0
var hash = SHA256()
while true {
    let part = try await client.read(components: components, offset: offset, maximumBytes: chunkSize)
    if part.data.isEmpty { break }
    hash.update(data: part.data)  // Or pass the bytes to a bounded consumer.
    offset += UInt64(part.data.count)
}
let digest = hash.finalize()
```

This API reopens the file at each offset; it is not a snapshot and does not provide an open-file stream handle. If the file can change, decide whether to stop or restart when its observed size changes, and enforce your application's byte or time budget. Cancel the task or call `close()` to abandon the connection. Reconnect explicitly after a timeout, remote permission error or transport loss; the client does not silently retry or resume.

### macOS SMB discovery

Open `Package.swift` in Xcode or run the SwiftPM executable on macOS:

```sh
swift run usmbsearch
swift run usmbsearch --timeout 10
```

`usmbsearch` browses Bonjour service advertisements (`_smb._tcp.local.`) using Apple's Foundation API. The browse and concurrent service resolutions share one bounded window (default 5 seconds, allowed 1–30), with at most 256 active services. Each output JSON line gives the advertised fully qualified hostname, port and sorted service names; repeat advertisements with the same DNS hostname and port are combined. It does not authenticate, connect to the SMB server, enumerate shares or sweep IP addresses. The hostname/port are **advertised data, not proof of TCP reachability, identity, dialect, or SMB signing/encryption compatibility**. Unadvertised servers will not appear; an empty result does not establish the absence of SMB. Unresolved advertisements or a reached cap can cause incomplete results (stderr warning), and a Bonjour browsing failure exits nonzero. Independently verify any endpoint before using `usmb`.

### macOS command-line example

```sh
swift run usmb --host files.example.test --port 445 --share photos --trust-endpoint list
swift run usmb --host files.example.test --port 445 --share photos --trust-endpoint stat -- album photo.jpg
swift run usmb --host files.example.test --port 445 --share photos --trust-endpoint \
  --offset 0 --length 65536 read -- album photo.jpg > first-chunk.bin
```

The commands ask for username, domain and password without echo. For noninteractive callers, `--credentials-stdin` reads exactly three newline-terminated UTF-8 input fields (username, domain, password; the domain may be empty). Deliver them from an approved secret source over a private pipe. There are no credential flags or environment variables, and the tool does not store credentials. `list` writes one JSON object per line, `stat` writes JSON, and `read` writes only binary file bytes to stdout. Redirected output can be partial on an error; keep it only if the process exits with status 0. SMB signing does not encrypt the file in transit. `--trust-endpoint` is not a certificate check.

### Integrating an iOS app

Link only the `USMB` SwiftPM library product, not the macOS executables. Access to a NAS on the LAN needs the app's own purpose string and physical-device permission testing; see Apple's [local network privacy guidance](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy). The USMB library uses direct TCP to one explicitly selected endpoint and does not browse Bonjour or request multicast; the separate macOS-only usmbsearch executable performs Bonjour discovery. The app must decide when to prompt for access and credentials, handle a denied permission and canceled playback, and avoid collecting credentials in app diagnostics. Simulator builds and disposable Samba interoperability are not App Store review, real-device, background playback, or multi-vendor NAS validation. The public client does not offer encrypted SMB 3 or independent NTLM server identity. Devices requiring those features are outside its supported scope.

## Session wire groundwork

The package also encodes and parses SMB 2.1 SESSION_SETUP token envelopes. On Apple platforms the low-level signer uses CryptoKit HMAC-SHA256, and the success verifier rejects unsigned, invalid-signature, guest, and null sessions. The one-shot probe still closes after NEGOTIATE. Separately, `SMB21SignedSession.establish` drives up to eight SESSION_SETUP exchanges on a fresh, exclusively owned transport using a caller-supplied provider. It returns only after the provider has completed mutual authentication and the final SMB response signature verifies. The public injected-provider API has no built-in mechanism or OS credential-store lookup. SMB signing verifies possession of the session key and message integrity; it is not mutual peer-identity proof. A future NTLM-only provider must not assert peer authentication on the strength of signing alone. It supports a signed LOGOFF with response-signature verification and closes the connection on failure, cancellation, or explicit close. This low-level injected-provider session type does not expose the tree and file operations; use the read-only share client for those. The state machine and cleanup are verified with synthetic tokens and keyed fixtures, and an opt-in isolated Samba fixture with a test-only provider.

See Microsoft [SESSION_SETUP request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5a3c2c28-d6b0-48ed-b917-a86b2ca4575f), [SESSION_SETUP response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/0324190f-a31b-4666-9fa9-5c624273a694), and [signature verification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5b570c0b-0854-4324-8fb5-d410692dde3e).

## Verify

```sh
swift test
xcodebuild -scheme USMB -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
```

References: Microsoft [MS-SMB2 §2.1 Direct TCP](https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2/1dfacde4-b5c7-4494-8a14-a09d3ab4cc83), [§2.2.1.2 Synchronous header](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fb188936-5050-48d3-b350-dc43059638a4), [§2.2.3 NEGOTIATE request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e14db7ff-763a-4263-8b10-0c3944f52fc5), and [§2.2.4 NEGOTIATE response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5). See [roadmap #1](https://github.com/cybergarage/usmb-swift/issues/1).

Apache License 2.0.

The internal NTLMv2 response primitive follows [MS-NLMP §3.3.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5e550938-91d4-459f-b67d-75d70009e3f3) and is checked against Microsoft's public fixtures for the [NT response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/fa2bc0f0-9efa-40d7-a165-adfccd7f6da7) and [session base key](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/54973495-20d2-49e8-9925-c399a403ed4a). It uses CommonCrypto MD4 and CryptoKit HMAC-MD5 only for this legacy protocol. This calculation performs no network or credential-store operations. The separate internal explicit-trust SMB 2.1 route uses it as part of session establishment. NTLMv1, NTLM key exchange, server identity verification and actual account interoperability are outside its scope. The internal implementation accepts ASCII usernames until Windows Unicode casing compatibility is verified; domains and passwords use their original UTF-16LE code units. Do not log credentials, response bytes or keys.

The internal NTLM Type 3 codec additionally validates the narrow signed, connection-oriented profile without key exchange, shares AV_PAIR validation with the challenge decoder, and computes the MIC over the retained Type 1 and Type 2 bytes plus Type 3 with its MIC field zeroed. See [MS-NLMP AUTHENTICATE_MESSAGE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/033d32cc-88f9-4483-9bf2-b273055038ce) and [challenge processing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/c0250a97-2940-40c7-82fb-20d208c71e96). The codec cannot satisfy nonzero channel bindings, constrained authentication or SingleHost. It does not negotiate SPNEGO, verify a peer's identity or connect to a server.

The signed session also has an internal, single-handle read-only file path for direct disk shares. The [SMB2 CREATE response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d166aa9e-0b53-410e-b35e-3933d8131927) is accepted only for an existing regular file, opened without write access, truncation, or create disposition. [SMB2 READ responses](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3e3d2f2c-0e2f-41ea-ad07-fbca6ffdfd90) are bounded to one credit per request (at most 64 KiB), verified against the requested range and signed before bytes are returned. Parent traversal and alternate data stream syntax are rejected; server-side filesystem path policy is still the server's responsibility. The opt-in Samba fixture verifies this internal path. The same internal handle lifecycle can list a share root or subdirectory via [SMB2 QUERY_DIRECTORY](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/10906442-294c-46d3-8515-c277efe1f752) and [MS-FSCC FileDirectoryInformation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/b38bf518-9057-4c88-9ddd-5e2d3976a64b). Each call fetches at most one signed, bounded page; the server's end status marks completion, and short repeated-page cycles fail closed. Entries with reparse points and dot names are not presented. The public read-only SMB 2.1 facade uses this signed path; SMB 3.1.1 remains an internal fixture only.

An independent internal SMB 3.1.1 NEGOTIATE probe validates a restricted suite: SHA-512 preauthentication integrity, AES-128-GCM cipher ID, and the AES-GMAC signing ID specified by [MS-SMB2 signing capabilities](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/cb9b5d66-b6be-4d18-aa66-8784a871cc10). It computes the [MS-SMB2 NEGOTIATE transcript](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3b29f3af-86f9-4962-8cf3-43471cb59363) over the exact two wire messages (no Direct TCP prefixes), then closes the transport. This does not implement SMB 3 authentication, signing, or encryption. Other dialects and missing/unsupported required algorithms are rejected. The existing SMB 2.1 implementation is separate and remains unchanged. Synthetic wire vectors validate a positive SMB 3.1.1 response. The pinned Samba 4.25.3 probe currently confirms negative interoperability for this exact suite rather than actual SMB 3.1.1 session support: it omits the encryption context when disabled and omits the selected signing context for the offered identifier when encryption is required.

The separate, internal SMB 3.1.1 protection code has synthetic known-answer fixtures and an opt-in isolated Samba integration proof. It derives AES-128 signing and directional cipher keys using the exact [MS-SMB2 KDF parameters](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/da4e579e-02ce-4e27-bbce-3fc816a3ff92) and [session key labels](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/7fd079ca-17e6-4f02-8449-46b606ea289c). CryptoKit implements [AES-GMAC signatures](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a3e9ea1e-53c8-4cff-94bd-d98fb20417c0) and [AES-GCM transform authentication](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d6ce2327-a4c9-4793-be66-7b5bad2175fa). The context permits only one synchronous, noncompound request and a correlated reply; cancellation PDUs, async/interim replies, and replays are out of scope and rejected. The isolated Samba proof drives the exact preauthentication transcript and verifies the signed final response using a test-only OpenSSL CMAC helper, then authenticates an encrypted tree connect, directory pagination and read-only file bytes/EOF, file close, tree disconnect and logoff. The encrypted replies must pass AEAD verification before reaching the existing read-only codecs. No production provider, shipping OpenSSL dependency, or public protected-session API is included. Each future authenticated session must own one protection context and replace keys before its 65,536-message operational budget is exhausted.


The SMB 2.1 client uses an internal NTLMv2 route that accepts one caller-supplied username, domain and password and requires the caller to explicitly trust the exact host, port and share. It sends no credentials to discovered targets, has no ambient credential lookup or persistence, and rejects independent-server-identity mode rather than pretending NTLM provides it. The SMB session and subsequent responses must be signed. The route rejects a mismatched share on the same session and never retries another protocol or guest access. The public injected-provider contract remains separate and unchanged. Credentials and mechanism state redact debugging and reflection output. Dropping a Swift credential value is not a guarantee of zeroization of all language/runtime memory copies. The narrowly scoped mechanism is validated with disposable Samba fixture accounts, not production accounts or unverified hosts.
