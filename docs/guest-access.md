# Explicit guest/anonymous read-only access

SMB servers can expose public shares without credentials, such as a Samba
share configured for guest access. The normal uSMB NTLMv2 client **still
requires signing** and rejects guest/null flags. Do not retry an
authentication failure as a guest, automatically enable this mode because of
discovery results, or adjust a server's signing/encryption policy.

The separate API needs explicit application/user consent:

```swift
import USMB

let trust = SMB21ReadOnlyClient.GuestTrust.callerAcceptsUnsignedUnauthenticatedLocalEndpoint
let listing = try await SMB21ReadOnlyClient.guestShares(
    host: "192.168.1.10", trust: trust)
// listing.access distinguishes unsignedGuest, unsignedAnonymous, unsignedUnclassified
for share in listing.shares { print(share.name) }

let endpoint = try SMB21ReadOnlyClient.GuestEndpoint(
    host: "192.168.1.10", share: "photos", trust: trust)
let client = try await SMB21ReadOnlyClient.connectGuest(to: endpoint)
do {
    let chunk = try await client.read(
        components: ["photo.jpg"], offset: 0, maximumBytes: 4096)
    print(chunk.data.count)
    try await client.disconnect()
} catch {
    await client.close()
    throw error
}
```

- Only canonical IPv4 literals in RFC 1918 or IPv4 link-local ranges (and
  127.0.0.1 for local fixtures) are accepted. No hostname or DNS resolution,
  IPv6 or public address. Trust the exact endpoint; numeric IP is not identity
  and a private IP does not guarantee a secure route.
- A fresh SMB 2.1 negotiation explicitly does not request mandatory signing.
  If the server advertises mandatory signing, the attempt stops before
  SESSION_SETUP. The route uses the NTLM anonymous response format with no
  domain, username, password-derived response, workstation, or key. The response must be unsigned. Flag 1 indicates guest, flag 2 anonymous/null.
  MS-SMB2 §3.3.5.5.3 permits servers to omit the null flag: zero is accepted
  only after the credential-free anonymous request with an unsigned success
  and reported as `unsignedUnclassified`, not authenticated or verified guest.
  Signed success, combined or unknown flags and encrypted sessions fail.
- Both guest and anonymous sessions are **unsigned, unauthenticated, and
  unencrypted**. An on-path attacker may observe or change both the request
  and returned content. The guest flag means the unauthenticated peer reports
  guest-account mapping; the null flag means it reports anonymous access.
  An omitted flag is reported separately as unclassified: the peer did not
  specify whether it mapped to guest or anonymous. These labels are not
  cryptographic evidence of identity or authorization.
- Visible share enumeration is the bounded IPC$/srvsvc NetrShareEnum operation,
  never arbitrary RPC or disk writes. The server may deny enumeration even
  if it permits a known direct share; listed shares are not verified readable.
  The client rejects malformed, miscorrelated or unexpected signed responses
  but cannot detect malicious modifications that retain valid structure.
- Existing relative-path validation, one active directory/file, bounded
  pages, bounded file-range reads, no write/create/delete/truncate and
  cancellation behavior also apply. Server policy and application limits
  remain necessary. Do not process untrusted returned bytes without appropriate
  application-level validation.

The macOS CLI requires both `--trust-endpoint` and `--guest`, never reads
credentials in that mode, and warns on stderr. This does not modify OS
settings, server configurations, share permissions or authenticated credentials.

## References

- [MS-NLMP 3.3.2: NTLMv2 anonymous response special case](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5e550938-91d4-459f-b67d-75d70009e3f3)
- [MS-SMB2 2.2.6: SESSION_SETUP response flags](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/0324190f-a31b-4666-9fa9-5c624273a694)
- [MS-SMB2 server GSS authentication and guest/null semantics](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5ed93f06-a1d2-4837-8954-fa8b833c2654)
- [Microsoft's guest-access limitations and security risks](https://learn.microsoft.com/en-us/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3)
- [Samba smb.conf: guest ok, map to guest](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html)
