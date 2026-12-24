# Changelog

All notable releases will be recorded here.

## Unreleased — initial read-only client release candidate

- Apple-native SwiftPM library for iOS and macOS, with no third-party runtime dependencies.
- Signed SMB 2.1/NTLMv2 read-only disk share access: directory pagination, file metadata and bounded file reads.
- macOS `usmb` and Bonjour `usmbsearch` commands.
- Ubuntu Samba and QNAP TS-231P3 real-server verification.
- Separate internal SMB 3.1.1 protection experiments; encrypted SMB 3 is not part of the public client.

See [compatibility](docs/compatibility.md), [security](docs/security.md), and [testing](docs/testing.md).
