# Getting started

## Requirements

- Swift 6.0 or later; Swift Package Manager or Xcode.
- iOS 17 or later, macOS 14 or later.
- An independently trusted LAN SMB endpoint supporting SMB 2.1, signing and NTLMv2, and credentials permitted to read the selected share.

## Add a package

In Xcode, choose File → Add Package Dependencies and enter:

```text
https://github.com/cybergarage/usmb-swift.git
```

For a Swift package, add a dependency on the Git repository. Select a published semantic-version tag once available. Before the first tagged release, an explicit revision or branch may be used for evaluation. Link the product `USMB` from package identity `usmb-swift`. See [SwiftPM publishing](https://docs.swift.org/main/documentation/packagemanagerdocs/releasingpublishingapackage/).

For computer-name enrichment and authenticated share enumeration introduced in 1.2.0, use the following minimum version:

```swift
.package(url: "https://github.com/cybergarage/usmb-swift.git", from: "1.2.0")
```

The corresponding target dependency is `.product(name: "USMB", package: "usmb-swift")`. [Swift Package Index](https://swiftpackageindex.com/) is a package discovery and compatibility index; availability there depends on submission and indexing, not merely Git tagging.

## Read-only use

See the [client API and complete examples](api.md). On macOS, [usmb and usmbsearch](commands.md) allow testing a trusted endpoint without writing an application.

## Integrating an iOS app

Link only the `USMB` SwiftPM library product, not the macOS executables. Access to a NAS on the LAN needs the app's own purpose string and physical-device permission testing; see Apple's [local network privacy guidance](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy). The SMB client uses direct TCP to one explicitly selected endpoint. The opt-in `SMBDiscovery.search` API and macOS `usmbsearch` browse Bonjour and WS-Discovery. For iOS, declare `NSBonjourServices` with `_smb._tcp` and `NSLocalNetworkUsageDescription`, and sign the host app with `com.apple.developer.networking.multicast` when enabling WS-Discovery; no multicast entitlement is needed on macOS. Host apps may explicitly select Bonjour only when multicast is unavailable. The app must decide when to prompt for access and credentials, handle a denied permission and canceled playback, and avoid collecting credentials in app diagnostics. iOS simulator builds and macOS interoperability trials do not establish iPhone LAN permission handling, App Store review or background playback. The public client does not offer encrypted SMB 3 or independent NTLM server identity. Devices requiring those features are outside its supported scope.
