[![GitHub tag (latest SemVer)](https://img.shields.io/github/v/tag/cybergarage/usmb-swift)](https://github.com/cybergarage/usmb-swift/tags)
[![Verify uSMB](https://github.com/cybergarage/usmb-swift/actions/workflows/verify.yml/badge.svg)](https://github.com/cybergarage/usmb-swift/actions/workflows/verify.yml)
[![Swift 6](https://img.shields.io/badge/Swift-6.0%2B-orange?logo=swift)](https://www.swift.org/)
[![Platform](https://img.shields.io/badge/platform-iOS%2017%2B%20%7C%20macOS%2014%2B-lightgrey)](docs/getting-started.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

# uSMB Swift

A lightweight, Apple-native SMB client for Swift. uSMB (micro SMB) is designed for read-only access to network file shares from iOS and macOS applications.

**Apple platform APIs only. No third-party runtime dependencies. Apache License 2.0.** The distributed Swift package contains no GPL/LGPL-licensed SMB client library; Samba and OpenSSL are used only in independent development tests, not linked into the products.

## Features

- Signed SMB 2.1 sessions with NTLMv2 authentication to an explicitly trusted endpoint.
- Authenticated visible disk-share enumeration, read-only directory pagination, file metadata and bounded range reads (including persistent file handles for sequential and random access).
- Explicit opt-in guest/anonymous read-only SMB 2.1 for compatible local IPv4 servers; unsigned and unencrypted, never a fallback from authenticated access.
- Swift concurrency (async/await), explicit cancellation and fail-closed protocol handling.
- `usmb`: macOS share listing, file listing, metadata and binary file reads.
- `usmbsearch`: macOS parallel Bonjour and WS-Discovery browsing (Windows-compatible computer candidates, with optional computer-name metadata).
- Verified signed SMB access and file reads on Ubuntu Samba, QNAP NAS, Windows 10, and Windows 11; authenticated share enumeration on Windows 10/11 and isolated Samba.
- Verified WS-Discovery on macOS and physical iPhone against Windows 10, Windows 11, and QNAP NAS, with combined Bonjour discovery and deduplication.

SMB 3.1.1 support is experimental and internal; the public authenticated client supports SMB 2.1 only. SMB signing is not encryption or independent server authentication. See [supported features](docs/compatibility.md) and [security](docs/security.md).

## Requirements

| | |
| --- | --- |
| Swift | 6.0 or later |
| Platforms | iOS 17+ / macOS 14+ (CLI on macOS) |
| Network | Trusted SMB endpoint supporting SMB 2.1; NTLMv2/signing required by the default authenticated route |
| Runtime dependencies | Apple platform APIs only |

## Install

In Xcode, add the package URL:

```text
https://github.com/cybergarage/usmb-swift.git
```

Link the `USMB` library product. See [getting started](docs/getting-started.md) for SwiftPM and iOS integration.

## Quick start

```swift
import USMB

let endpoint = try SMB21ReadOnlyClient.Endpoint(
    host: "files.example.test", port: 445, share: "photos",
    trust: .callerTrustsThisEndpoint)
let credentials = try SMB21ReadOnlyClient.Credentials(
    user: suppliedUser, domain: suppliedDomain, password: suppliedPassword)
let client = try await SMB21ReadOnlyClient.connect(to: endpoint, credentials: credentials)
do {
    let chunk = try await client.read(
        components: ["holiday.jpg"], offset: 0, maximumBytes: 4096)
    print(chunk.data.count)
    try await client.disconnect()
} catch {
    await client.close()
    throw error
}
```

Select a server you independently trust. Credentials must be supplied by the caller. See the [API guide](docs/api.md) for pagination, metadata, large-file reading and error handling.

## macOS commands

```sh
swift run usmbsearch
swift run usmb --host files.example.test --port 445 --trust-endpoint shares
swift run usmb --host files.example.test --port 445 --share photos --trust-endpoint list
# Explicit guest opt-in: local IPv4 only, no credentials, unsigned traffic
swift run usmb --host 192.168.1.10 --port 445 --trust-endpoint --guest shares
```

`usmbsearch` browses Bonjour and IPv4 WS-Discovery; it does not authenticate. `usmb` prompts for credentials without echo by default; `--guest` never prompts or transmits credentials. See the [command reference](docs/commands.md).

## API stability

The first stable release targets the signed SMB 2.1 read-only client and its documented public interface. Releases follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html); see the [API compatibility policy](docs/api.md#versioning-and-compatibility). Internal SMB 3.1.1 experiments are outside this commitment.

## Documentation

| Guide | Description |
| --- | --- |
| [Getting started](docs/getting-started.md) | Install and integrate in iOS/macOS |
| [Client API](docs/api.md) | Directory and file operations, lifecycle, range reads |
| [Commands](docs/commands.md) | usmb and usmbsearch |
| [Share enumeration](docs/share-enumeration.md) | Visible disk-share listing |
| [Guest access](docs/guest-access.md) | Explicit unsigned, credential-free local access and limitations |
| [WS-Discovery metadata](docs/ws-discovery-metadata.md) | Optional Windows computer names and constraints |
| [Architecture](docs/architecture.md) | Protocol layers and Apple framework dependencies |
| [Protocol](docs/protocol.md) | SMB2/NTLM implementation, standards and SMB3 experiments |
| [Security](docs/security.md) | Endpoint trust, signing, credentials, library licenses |
| [Compatibility](docs/compatibility.md) | Supported features, tested servers and limitations |
| [Testing](docs/testing.md) | Unit tests, simulation and integration tests |
| [Changelog](CHANGELOG.md) | Release changes |
| [Release guide](docs/releasing.md) | SemVer, distribution and package indexing |

## License

[Apache License 2.0](LICENSE). See [security and dependencies](docs/security.md) for the separation between shipped code and independent test tooling.
