# USMB Swift

USMB (micro SMB) is an experimental Swift package for a small, read-only SMB client. It targets iOS 17+ and macOS 14+ using Swift 6, with no third-party dependencies.

## What works today

This milestone provides **an unauthenticated SMB 2.1 NEGOTIATE probe**, plus an injected-provider signed-session scaffold, not a share client. It encodes only SMB 2.1, requires the peer to advertise signing support, bounds Direct TCP frames, and checks the response against the request. The result contains the peer's *reported* capabilities, size limits, signing mode and mechanism data. These claims are not authenticated. It does not include guest/anonymous sessions, a concrete authentication provider or credential access, encryption, SMB 3.x, SMB 1, discovery, mounting, file access, or writes. Do not treat a passing probe as evidence that a server's identity or share access has been verified.

```swift
import USMB

// Use only an SMB endpoint you are authorized to contact.
let transport = try SMB2NetworkTransport(host: "smb.example.test")
let result = try await SMB2Negotiator.probe(over: transport)
print(result.securityMode)
```

The example opens one TCP connection (default port 445) and closes it after negotiation or failure. It does not scan the network. Apple apps must handle applicable local-network privacy requirements themselves. The default network timeout is 10 seconds. The default maximum payload is 1 MiB; no configured maximum may exceed Direct TCP's 24-bit length. Implement `SMB2Transport` to unit-test the probe using an in-memory response without connecting anywhere.

## Session wire groundwork

The package also encodes and parses SMB 2.1 SESSION_SETUP token envelopes. On Apple platforms the low-level signer uses CryptoKit HMAC-SHA256, and the success verifier rejects unsigned, invalid-signature, guest, and null sessions. The one-shot probe still closes after NEGOTIATE. Separately, `SMB21SignedSession.establish` drives up to eight SESSION_SETUP exchanges on a fresh, exclusively owned transport using a caller-supplied provider. It returns only after the provider has completed mutual authentication and the final SMB response signature verifies. No built-in mechanism, key retrieval, or real credential path is implemented. SMB signing verifies possession of the session key and message integrity; it is not mutual peer-identity proof. A future NTLM-only provider must not assert peer authentication on the strength of signing alone. It supports a signed LOGOFF with response-signature verification and closes the connection on failure, cancellation, or explicit close. No tree, directory, read, or file API is exposed. The state machine and cleanup are verified with synthetic tokens and keyed fixtures, and an opt-in isolated Samba fixture with a test-only provider.

See Microsoft [SESSION_SETUP request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5a3c2c28-d6b0-48ed-b917-a86b2ca4575f), [SESSION_SETUP response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/0324190f-a31b-4666-9fa9-5c624273a694), and [signature verification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5b570c0b-0854-4324-8fb5-d410692dde3e).

## Verify

```sh
swift test
xcodebuild -scheme USMB -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
```

References: Microsoft [MS-SMB2 §2.1 Direct TCP](https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2/1dfacde4-b5c7-4494-8a14-a09d3ab4cc83), [§2.2.1.2 Synchronous header](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fb188936-5050-48d3-b350-dc43059638a4), [§2.2.3 NEGOTIATE request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e14db7ff-763a-4263-8b10-0c3944f52fc5), and [§2.2.4 NEGOTIATE response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5). See [roadmap #1](https://github.com/cybergarage/usmb-swift/issues/1).

Apache License 2.0.

The internal NTLMv2 response primitive follows [MS-NLMP §3.3.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5e550938-91d4-459f-b67d-75d70009e3f3) and is checked against Microsoft's public fixtures for the [NT response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/fa2bc0f0-9efa-40d7-a165-adfccd7f6da7) and [session base key](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/54973495-20d2-49e8-9925-c399a403ed4a). It uses CommonCrypto MD4 and CryptoKit HMAC-MD5 only for this legacy protocol. This is not an authentication provider: it performs no network or credential-store operations and is not connected to session establishment. NTLMv1, NTLM key exchange, server identity verification and actual account interoperability are outside its scope. The internal implementation accepts ASCII usernames until Windows Unicode casing compatibility is verified; domains and passwords use their original UTF-16LE code units. Do not log credentials, response bytes or keys.

The internal NTLM Type 3 codec additionally validates the narrow signed, connection-oriented profile without key exchange, shares AV_PAIR validation with the challenge decoder, and computes the MIC over the retained Type 1 and Type 2 bytes plus Type 3 with its MIC field zeroed. See [MS-NLMP AUTHENTICATE_MESSAGE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/033d32cc-88f9-4483-9bf2-b273055038ce) and [challenge processing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/c0250a97-2940-40c7-82fb-20d208c71e96). The codec cannot satisfy nonzero channel bindings, constrained authentication or SingleHost. It does not negotiate SPNEGO, verify a peer's identity or connect to a server.

The signed session also has an internal, single-handle read-only file path for direct disk shares. The [SMB2 CREATE response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d166aa9e-0b53-410e-b35e-3933d8131927) is accepted only for an existing regular file, opened without write access, truncation, or create disposition. [SMB2 READ responses](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3e3d2f2c-0e2f-41ea-ad07-fbca6ffdfd90) are bounded to one credit per request (at most 64 KiB), verified against the requested range and signed before bytes are returned. Parent traversal and alternate data stream syntax are rejected; server-side filesystem path policy is still the server's responsibility. The opt-in Samba fixture verifies this internal path. The same internal handle lifecycle can list a share root or subdirectory via [SMB2 QUERY_DIRECTORY](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/10906442-294c-46d3-8515-c277efe1f752) and [MS-FSCC FileDirectoryInformation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/b38bf518-9057-4c88-9ddd-5e2d3976a64b). Each call fetches at most one signed, bounded page; the server's end status marks completion, and short repeated-page cycles fail closed. Entries with reparse points and dot names are not presented. There is no public file API or production authentication provider.

An independent internal SMB 3.1.1 NEGOTIATE probe validates a restricted suite: SHA-512 preauthentication integrity, AES-128-GCM cipher ID, and the AES-GMAC signing ID specified by [MS-SMB2 signing capabilities](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/cb9b5d66-b6be-4d18-aa66-8784a871cc10). It computes the [MS-SMB2 NEGOTIATE transcript](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3b29f3af-86f9-4962-8cf3-43471cb59363) over the exact two wire messages (no Direct TCP prefixes), then closes the transport. This does not implement SMB 3 authentication, signing, or encryption. Other dialects and missing/unsupported required algorithms are rejected. The existing SMB 2.1 implementation is separate and remains unchanged. Synthetic wire vectors validate a positive SMB 3.1.1 response. The pinned Samba 4.25.3 probe currently confirms negative interoperability for this exact suite rather than actual SMB 3.1.1 session support: it omits the encryption context when disabled and omits the selected signing context for the offered identifier when encryption is required.
