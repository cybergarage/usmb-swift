# Compatibility and verification

## Supported scope

| Capability | Public client |
| --- | --- |
| SMB 2.1, NTLMv2, mandatory signing | Yes, direct disk share on an explicitly trusted endpoint |
| Directory listing, pagination, metadata, bounded range reads | Yes |
| Bonjour + IPv4 WS-Discovery computer candidates | Shared `SMBDiscovery` API and `usmbsearch`; QNAP dual-discovery verified on macOS, Windows and iOS physical-device browsing not yet verified |
| SMB 1 / SMB 2.0.2 / NTLMv1 / guest / unsigned fallback | Not supported |
| SMB 3.0 / 3.0.2 / 3.1.1 authenticated public API | Not supported |
| SMB 3.1.1 encryption and protection | Internal experiments and isolated fixtures only |
| Write, delete, rename, or filesystem mount | Not supported |
| Kerberos, independent NTLM server identity | Not supported |

## Physical-server compatibility

Confirmed using the macOS `usmb` client on December 24, 2026, following standard SMB 2.1 negotiation and signed authentication. Synthetic text fixtures were used for read verification; no credentials, LAN addresses or personal data are included.

| Server | SMB 2.1 negotiate | Signing advertised | Authenticated listing | File contents |
| --- | --- | --- | --- | --- |
| Ubuntu 26.04.1 LTS / Samba 4.23.6 | Pass | Required | Pass | Expected synthetic text |
| QNAP TS-231P3 | Pass | Enabled | Pass | Expected synthetic text in a subdirectory |

These are reports of successful operations using the existing macOS CLI on these exact devices, not certification or a claim of compatibility with every configuration. QNAP firmware version was not recorded. The signed client requires signing even if the server advertises it as optional. This does not establish encrypted SMB 3, Windows Server interoperability, physical iPhone operation or sustained media streaming.

## Automated checks

- macOS Swift unit tests and opt-in live container suite.
- iOS simulator build; macOS CLI validation.
- Isolated Samba baseline matrix and authenticated Swift test experiments, as described in [testing](testing.md).
- Tests for bounded large-file reads, Unicode paths, cancellation, malformed replies and rejected access.

See [security](security.md) and [protocol scope](protocol.md).
