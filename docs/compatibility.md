# Compatibility and verification

## Supported scope

| Capability | Public client |
| --- | --- |
| SMB 2.1, NTLMv2, mandatory signing | Yes, direct disk share on an explicitly trusted endpoint |
| Directory listing, pagination, metadata, bounded range reads | Yes |
| Authenticated visible disk-share enumeration | Yes, signed SMB 2.1; see [share enumeration](share-enumeration.md) |
| Optional Windows computer-name metadata | Yes, bounded WS-Transfer; see [metadata constraints](ws-discovery-metadata.md) |
| Bonjour + IPv4 WS-Discovery computer candidates | Shared `SMBDiscovery` API and `usmbsearch`; verified on macOS and physical iPhone against Windows 10/11 and QNAP; see discovery matrix below |
| Explicit guest/anonymous SMB 2.1 (unsigned) | Opt-in local IPv4 only; servers must permit credential-free access and not require signing; see [guest access](guest-access.md) |
| SMB 1 / SMB 2.0.2 / NTLMv1 / unsigned fallback | Not supported |
| SMB 3.0 / 3.0.2 / 3.1.1 authenticated public API | Not supported |
| SMB 3.1.1 encryption and protection | Internal experiments and isolated fixtures only |
| Write, delete, rename, or filesystem mount | Not supported |
| Kerberos, independent NTLM server identity | Not supported |

## Physical-server compatibility

Physical tests used the macOS `usmb` client on December 24, 2026, following standard SMB 2.1 negotiation and signed authentication where successful. Synthetic text fixtures were used for read verification; no credentials, LAN addresses or personal data are included.

| Server | Client revision | SMB 2.1 negotiate | Authenticated listing | File contents |
| --- | --- | --- | --- | --- |
| Ubuntu 26.04.1 LTS / Samba 4.23.6 | v1.0.0 | Pass | Pass | Expected synthetic text |
| QNAP NAS | v1.0.0 | Pass | Pass | Expected synthetic text in a subdirectory |
| Windows 10 Pro (22H2, build 19045) | v1.1.0 interoperability fix | Pass | Pass | Exact 42-byte synthetic fixture |
| Windows 11 Pro (25H2, build 26200) | Released v1.1.0 | Pass | Pass | Exact 33-byte synthetic fixture (SHA-256 matched) |

These are device-specific observations, not certification or a claim of universal compatibility. Windows 10 used a diagnostic build with the same wire changes as the release fix. Initial Windows 11 attempts returned `STATUS_LOGON_FAILURE`, also with the native macOS SMB client, although Windows-to-Windows access succeeded. Post-release automated testing used a disposable local account and encrypted transfer of a freshly generated credential, eliminating manual password entry; signed listing and exact file read succeeded with the published tag. The initial failure cause remains unconfirmed; see [#34](https://github.com/cybergarage/usmb-swift/issues/34). An isolated Samba 4.25.3 test with the updated client passed signed authentication, directory paging and exact file reads, including wrong-password and denied-access rejection. QNAP firmware version was not recorded. The signed client requires signing even if the server advertises it as optional. This does not establish encrypted SMB 3, Windows Server interoperability, authenticated SMB file access from a physical iPhone or sustained media streaming.

## Physical-device discovery

On December 24, 2026, the same discovery implementation was verified on a Mac mini and a physical iPhone 13 mini with a signed development app using the multicast entitlement and local network access. Both clients used a five-second search on the same trusted LAN.

| Endpoint | macOS WS-Discovery | iPhone WS-Discovery | Combined Bonjour + WS-Discovery |
| --- | --- | --- | --- |
| Windows 10 Pro (22H2, build 19045) | Pass | Pass | One candidate via WS-Discovery |
| Windows 11 Pro (25H2, build 26200) | Pass | Pass | One candidate via WS-Discovery |
| QNAP NAS | Pass | Pass | One merged candidate with both sources |
| Samba (Ubuntu) and a Mac | Not advertised via WSD in this test | Not advertised via WSD in this test | Bonjour candidates on both clients |

Windows hosts were discoverable after the trusted LAN was configured as Private and the Function Discovery Provider Host and Function Discovery Resource Publication services were started. Neither host responded before those prerequisites were met. The two clients each returned five candidates in combined searches, including the QNAP once.

These tests verify discovery only, not authentication, SMB access, or identity of a discovered endpoint. Authenticated Windows results are reported separately above; physical iPhone file access has not been verified. The IPv4-only WS-Discovery scope and iOS permission requirements remain unchanged.

## 1.2.0 physical-server regression and share enumeration

On December 24, 2026, a macOS client built from the combined 1.2.0 changes verified Windows 10 and Windows 11 using disposable read-only test accounts. Both hosts returned their computer name with WS-Discovery metadata and each authenticated share list included the synthetic disk share while excluding hidden shares. Directory listing, file metadata (30 bytes), and exact file content all passed on each host. The tests exercised signed SMB 2.1; the new authenticated share enumeration API has not been verified from a physical iPhone or against a physical QNAP server. The independent Samba 4.25.3 fixture verified paginated enumeration of 81 visible disk shares, excluding hidden/IPC entries.

## 1.2.1 guest access (isolated testing)

The isolated Samba 4.25.3 SMB 2.1 fixture accepted a credential-free anonymous request without setting the guest/null session flags; uSMB reported this session as unsigned and unclassified, not authenticated. Visible disk-share enumeration, listing, metadata, exact file and range reads passed. The protected share refused anonymous access; a reference client attempting to write to the public read-only fixture was denied and the target remained absent. Authenticated signed access still succeeded and a credential-bearing request mapped to guest was rejected. A separate mandatory-signing fixture refused the guest path. This is container-only evidence: physical NAS, Windows guest access and iPhone guest access remain unverified.

## 1.3.0 retained file handles (isolated testing)

On December 25, 2026, Samba 4.25.3 on the digest-pinned multi-architecture Fedora image passed the isolated seven-case reference matrix. The public signed SMB 2.1 API read a synthetic 1,048,699-byte Unicode-path file using both one-shot and retained-handle ranges, matched its SHA-256, repeated a nonsequential range, and verified EOF. The explicitly opted-in guest route passed retained-handle random reads and EOF on a separate guest fixture; the mandatory-signing fixture still rejected guest access. Synthetic wire tests verify a single opening for repeated reads, 64-bit size and offsets including >4 GiB, serialization, close/disconnect, stale handles and fail-closed errors. These tests do not establish actual media-player throughput, file integrity against concurrent modification, or physical-client/server compatibility for the new API.

## Automated checks

- macOS Swift unit tests and opt-in live container suite.
- iOS simulator build; macOS CLI validation.
- Isolated Samba baseline matrix and authenticated Swift test experiments, as described in [testing](testing.md).
- Tests for bounded large-file reads, Unicode paths, cancellation, malformed replies and rejected access.

See [security](security.md) and [protocol scope](protocol.md).
