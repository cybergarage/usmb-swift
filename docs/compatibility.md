# Compatibility and verification

## Supported scope

| Capability | Public client |
| --- | --- |
| SMB 2.1, NTLMv2, mandatory signing | Yes, direct disk share on an explicitly trusted endpoint |
| Directory listing, pagination, metadata, bounded range reads | Yes |
| Bonjour + IPv4 WS-Discovery computer candidates | Shared `SMBDiscovery` API and `usmbsearch`; Verified on macOS and physical iPhone against Windows 10/11 and QNAP; see discovery matrix below |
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

These are reports of successful operations using the existing macOS CLI on these exact devices, not certification or a claim of compatibility with every configuration. QNAP firmware version was not recorded. The signed client requires signing even if the server advertises it as optional. This does not establish encrypted SMB 3, Windows Server interoperability, authenticated SMB file access from a physical iPhone or sustained media streaming.

## Physical-device discovery

On December 24, 2026, the same discovery implementation was verified on a Mac mini and a physical iPhone 13 mini with a signed development app using the multicast entitlement and local network access. Both clients used a five-second search on the same trusted LAN.

| Endpoint | macOS WS-Discovery | iPhone WS-Discovery | Combined Bonjour + WS-Discovery |
| --- | --- | --- | --- |
| Windows 10 Pro (22H2, build 19045) | Pass | Pass | One candidate via WS-Discovery |
| Windows 11 Pro (25H2, build 26200) | Pass | Pass | One candidate via WS-Discovery |
| QNAP TS-231P3 | Pass | Pass | One merged candidate with both sources |
| Samba (Ubuntu) and a Mac | Not advertised via WSD in this test | Not advertised via WSD in this test | Bonjour candidates on both clients |

Windows hosts were discoverable after the trusted LAN was configured as Private and the Function Discovery Provider Host and Function Discovery Resource Publication services were started. Neither host responded before those prerequisites were met. The two clients each returned five candidates in combined searches, including the QNAP once.

These tests verify discovery only, not authentication, SMB access, or identity of a discovered endpoint. No Windows or iPhone authenticated file operation was performed. The IPv4-only WS-Discovery scope and iOS permission requirements remain unchanged.

## Automated checks

- macOS Swift unit tests and opt-in live container suite.
- iOS simulator build; macOS CLI validation.
- Isolated Samba baseline matrix and authenticated Swift test experiments, as described in [testing](testing.md).
- Tests for bounded large-file reads, Unicode paths, cancellation, malformed replies and rejected access.

See [security](security.md) and [protocol scope](protocol.md).
