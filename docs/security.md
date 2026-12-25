# Security model

## Scope and trust

- Select a host, port and share you control or independently trust. The client does not independently authenticate a server's identity using NTLM.
- The only public authenticated file API uses SMB 2.1 with NTLMv2 and mandatory signing. It rejects unsigned, invalid-signature, guest or null sessions; it does not fall back to another dialect or anonymous access.
- Guest access is a separate explicit opt-in API, limited to independently trusted local IPv4 literals. It never accepts or transmits credentials, does not sign or encrypt, and cannot detect a malicious on-path peer or altered data. Do not automatically retry authenticated failures as guest, or change server signing policy. See [guest access](guest-access.md).
- Signing provides integrity and possession of session keys, not confidentiality. Use on trusted networks. Servers requiring SMB 3 encryption are outside this public client's scope.
- Bonjour advertisements, WS-Discovery Computer responses and unauthenticated negotiation responses establish neither identity nor share access. Never send credentials solely on the basis of discovery. WS-Discovery matches only correlated Computer responses on the originating IPv4 subnet, rejects oversized or DTD-bearing XML, and only uses strictly validated same-sender XAddrs for optional computer-name metadata (see [constraints](ws-discovery-metadata.md)). These limits do not authenticate discovery responses.

## Credentials and file operations

- Credentials are supplied by the caller for one connection, not read from ambient credentials or stored by the package. Do not log user names, passwords, tokens, keys or file paths. Redacted descriptions do not guarantee erasure of all in-memory Swift copies.
- There are no write, create, delete, rename or truncate operations in the high-level API. Existing regular files only; traversal/alternate-stream components are rejected. Server-side permissions still matter.
- The authenticated route fails closed on invalid signatures. Both routes close on correlation failures, timeout, transport loss and canceled operations; the guest route validates only structure/correlation and zero signature fields, not cryptographic integrity. Reconnect only by explicit application action.
- File ranges are bounded; path-based range reads reopen a file. The persistent read-only API holds one server handle open for multiple ranges, with immutable size-at-open metadata rather than a snapshot. Neither protects against concurrent file changes. Check observed sizes, treat unexpected EOF as a possible change, and enforce application resource/time limits. Cancel or close the client on terminal failure.

## Cryptography and dependencies

Production targets use Apple APIs only: Foundation, Network, CryptoKit, CommonCrypto, and Darwin for the macOS command-line tools. CommonCrypto MD4 and CryptoKit HMAC-MD5 are used for legacy NTLMv2 compatibility, not for new application cryptographic designs. SHA-256 HMAC signs SMB 2.1. The internal SMB 3.1.1 research uses additional CryptoKit primitives; it is not a public encrypted SMB session API.

The library and executables are distributed under [Apache-2.0](../LICENSE); the SwiftPM manifest declares no third-party packages and no GPL/LGPL-licensed SMB implementation is linked into these products. The development-only isolated Samba fixture and OpenSSL helper are not linked into or distributed with the products. This does not change the licenses of those independent test tools or the obligations of an application that adds its own dependencies.

See [protocol details](protocol.md), [tested compatibility](compatibility.md) and [integration tests](testing.md).
