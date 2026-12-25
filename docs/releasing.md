# Release and distribution

## Release policy

The 1.x client is intentionally scoped to the documented SMB 2.1 read-only library and macOS commands, signed by default with separately opted-in guest access. SMB 3.1.1 work remains experimental and internal. No external runtime dependencies are introduced.

Before publishing:

1. Review the [API compatibility policy](api.md#versioning-and-compatibility), [security](security.md), and [tested server matrix](compatibility.md).
2. Require successful Swift test, simulator build and CI at the exact merged main commit; confirm package metadata and zero external package dependencies with `swift package dump-package`.
3. Confirm the changelog and release-notes match the tested code, platform requirements, and limitations. Verify the intended tag does not already exist.
4. With release authorization, publish the new semantic-version GitHub release at the verified main commit and check the public tag and release. SwiftPM resolves Git version tags as semantic versions; the dependency specification uses a numeric version such as `1.1.0`. See [SwiftPM publication](https://docs.swift.org/main/documentation/packagemanagerdocs/releasingpublishingapackage/).
5. From an independent consumer package or Xcode project resolve the version-tagged dependency; verify the library can be imported and built. Do not move a published tag to correct defects; use a new version.

## 1.3.0 release notes

Add `openFile(components:)`, `read(_:offset:maximumBytes:)` and `closeFile(_:)` for one retained read-only file on a connection. This permits sequential byte-range consumption and arbitrary seeks without reopening for every chunk. Existing path-based calls keep their behavior. The opening size is metadata, not a snapshot, and the retained handle is not durable across reconnects. The 64 KiB request limit, signed default, separate explicit guest mode and dependency-free scope are unchanged. See [client API](api.md#process-a-file-without-buffering-it-all).

## 1.2.1 release notes

Explicit credential-free guest/anonymous SMB 2.1 access for trusted local IPv4 literals. The authenticated API remains mandatory-signed; guest connections are unsigned, unencrypted and separately authorized. No automatic downgrade. See [guest access](guest-access.md) and [the isolated Samba interoperability results](compatibility.md#121-guest-access-isolated-testing). No physical guest NAS or iPhone compatibility claim is made.

## 1.2.0 release notes

This additive release introduces optional Windows computer-name enrichment and authenticated visible disk-share listing through `SMB21ReadOnlyClient.shares` and `usmb shares`. Both Windows 10 and Windows 11 passed the macOS physical-server share enumeration, directory listing, metadata and exact read tests; both supplied their names through WS-Discovery metadata. Isolated Samba pagination also passed. See [compatibility](compatibility.md#120-physical-server-regression-and-share-enumeration), [share enumeration](share-enumeration.md) and [WS-Discovery metadata](ws-discovery-metadata.md). No new runtime dependencies, mandatory signing unchanged, no public authenticated SMB 3 support.

## 1.1.0 release notes

This backward-compatible feature release introduces bounded Bonjour and IPv4 WS-Discovery Computer browsing. The signed SMB 2.1 read-only API and `v1.0.0` tag are retained. It fixes Windows interoperability for the SPNEGO MIC exchange and empty directory-termination response, retaining mandatory signing and reciprocal MIC verification. Windows 10 signed listing and exact read succeeded; post-release Windows 11 testing with the published tag also succeeded ([#34](https://github.com/cybergarage/usmb-swift/issues/34)). WS-Discovery against Windows 10, Windows 11 and QNAP, and combined Bonjour/WS-Discovery with QNAP deduplication, were verified on macOS and a physical iPhone. See the [discovery matrix](compatibility.md#physical-device-discovery). The discovery API is not server identity or reachability verification. No third-party runtime dependency was added.

## Swift Package Index

The [Swift Package Index](https://swiftpackageindex.com/) indexes public Swift packages, including version and platform compatibility. It is distinct from a source archive registry. After the first SemVer tag is public, submit the repository URL through [Add a Package](https://swiftpackageindex.com/add-a-package):

```text
https://github.com/cybergarage/usmb-swift.git
```

Check the listing and compatibility build results. Add the generated Swift and platform badges and consider DocC publication after the listing is confirmed. Do not advertise a listing before it exists. Apple and Swift Package Index have announced work toward a public Swift package registry; availability and publishing rules should be verified when that service is offered ([Swift.org announcement](https://www.swift.org/blog/swift-package-index-update/)).

The GitHub tag remains sufficient for Xcode/SwiftPM distribution; index approval is not required for users to install a tagged Git package.
