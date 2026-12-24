# Changelog

All notable releases will be recorded here.

## 1.1.0 — server discovery

- Public opt-in `SMBDiscovery` API for Bonjour and IPv4 WS-Discovery Computer candidates on iOS/macOS.
- `usmbsearch` browses both concurrently, supports protocol selection and includes source/address evidence; existing JSON fields are retained.
- macOS and physical iPhone discovery verified against Windows 10, Windows 11, and QNAP; combined discovery deduplicates the dual-advertising QNAP. No new dependency or SMB authentication behavior.

## 1.0.0 — initial read-only client

- Apple-native SwiftPM library for iOS and macOS, with no third-party runtime dependencies.
- Signed SMB 2.1/NTLMv2 read-only disk share access: directory pagination, file metadata and bounded file reads.
- macOS `usmb` and Bonjour `usmbsearch` commands.
- Ubuntu Samba and QNAP TS-231P3 real-server verification.
- Separate internal SMB 3.1.1 protection experiments; encrypted SMB 3 is not part of the public client.

See [compatibility](docs/compatibility.md), [security](docs/security.md), and [testing](docs/testing.md).

Source-level API compatibility is documented in [the public API policy](docs/api.md#versioning-and-compatibility).
