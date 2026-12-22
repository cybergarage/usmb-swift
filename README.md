# USMB Swift

USMB (micro SMB) is an experimental Swift package for a small, read-only SMB client. It targets iOS 17+ and macOS 14+ using Swift 6, with no third-party dependencies.

## What works today

This milestone provides **an unauthenticated SMB 2.1 NEGOTIATE probe**, not a share client. It encodes only SMB 2.1, requires the peer to advertise signing support, bounds Direct TCP frames, and checks the response against the request. The result contains the peer's *reported* capabilities, size limits, signing mode and mechanism data. These claims are not authenticated. It intentionally does not offer guest/anonymous sessions, credential input, signing or encryption, SMB 3.x, SMB 1, discovery, mounting, file access, or writes. Do not treat a passing probe as evidence that a server's identity or share access has been verified.

```swift
import USMB

// Use only an SMB endpoint you are authorized to contact.
let transport = try SMB2NetworkTransport(host: "smb.example.test")
let result = try await SMB2Negotiator.probe(over: transport)
print(result.securityMode)
```

The example opens one TCP connection (default port 445) and closes it after negotiation or failure. It does not scan the network. Apple apps must handle applicable local-network privacy requirements themselves. The default network timeout is 10 seconds. The default maximum payload is 1 MiB; no configured maximum may exceed Direct TCP's 24-bit length. Implement `SMB2Transport` to unit-test the probe using an in-memory response without connecting anywhere.

## Verify

```sh
swift test
xcodebuild -scheme USMB -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
```

References: Microsoft [MS-SMB2 §2.1 Direct TCP](https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2/1dfacde4-b5c7-4494-8a14-a09d3ab4cc83), [§2.2.1.2 Synchronous header](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fb188936-5050-48d3-b350-dc43059638a4), [§2.2.3 NEGOTIATE request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e14db7ff-763a-4263-8b10-0c3944f52fc5), and [§2.2.4 NEGOTIATE response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5). See [roadmap #1](https://github.com/cybergarage/usmb-swift/issues/1).

Apache License 2.0.
