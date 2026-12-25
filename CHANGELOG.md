# Changelog

All notable releases will be recorded here.

## 1.3.0 — retained read-only file handles

- Add a public persistent read-only file handle API for sequential ranges and seeking without re-opening each range. Existing path-based file calls remain unchanged. No new dependencies, write access, protocol or trust fallback. Refresh the unavailable test-only Samba image to the official multi-architecture OCI index; no distributed dependency changes.

## 1.2.1 — explicit guest access

- Add explicit credential-free SMB 2.1 local IPv4 guest/anonymous read-only access, including visible share enumeration when permitted, directory listing, metadata and bounded reads.
- Preserve the default mandatory-signed authenticated route; no unsigned, anonymous or dialect fallback. Reject signing-required servers, unexpected session flags and non-local endpoints in guest mode.
- macOS CLI `--guest` uses no credentials and warns that the connection is unsigned and unencrypted. Existing tags and dependencies are unchanged.

## 1.2.0 — computer names and share discovery

- Optional Windows computer-name enrichment via bounded, same-sender WS-Transfer metadata; Bonjour names remain preferred and IP addresses remain available when metadata is absent.
- Authenticated, signed SMB 2.1 visible disk-share enumeration through `SMB21ReadOnlyClient.shares` and the macOS `usmb shares` command. Hidden, administrative, printer and IPC shares are excluded.
- Verified Windows 10 and Windows 11 computer names and signed share/directory listing, file metadata and exact synthetic-file reads on macOS. Isolated Samba share enumeration and pagination passed.
- No new runtime dependencies; existing read-only APIs and tags remain unchanged. The new features do not establish endpoint identity or SMB 3 encryption.

## 1.1.0 — server discovery

- Public opt-in `SMBDiscovery` API for Bonjour and IPv4 WS-Discovery Computer candidates on iOS/macOS.
- `usmbsearch` browses both concurrently, supports protocol selection and includes source/address evidence; existing JSON fields are retained.
- macOS and physical iPhone discovery verified against Windows 10, Windows 11, and QNAP; combined discovery deduplicates the dual-advertising QNAP.

- Windows SMB 2.1 interoperability: send the SPNEGO mechanism-list MIC with the final NTLM token and verify the reciprocal MIC; accept signed directory termination with empty error data. Windows 10 signed listing and exact file read verified; post-release Windows 11 verification using the published tag also passed ([#34](https://github.com/cybergarage/usmb-swift/issues/34)). No new runtime dependencies.

## 1.0.0 — initial read-only client

- Apple-native SwiftPM library for iOS and macOS, with no third-party runtime dependencies.
- Signed SMB 2.1/NTLMv2 read-only disk share access: directory pagination, file metadata and bounded file reads.
- macOS `usmb` and Bonjour `usmbsearch` commands.
- Ubuntu Samba and QNAP NAS real-server verification.
- Separate internal SMB 3.1.1 protection experiments; encrypted SMB 3 is not part of the public client.

See [compatibility](docs/compatibility.md), [security](docs/security.md), and [testing](docs/testing.md).

Source-level API compatibility is documented in [the public API policy](docs/api.md#versioning-and-compatibility).
