# Architecture

The shipping SwiftPM library has no external package or third-party runtime dependency. All network, byte handling and cryptographic operations use platform APIs.

```mermaid
flowchart TD
    App["iOS / macOS app"] --> Client["SMB21ReadOnlyClient"]
    CLI["macOS usmb"] --> Client
    Client --> Session["Signed SMB 2.1 session + NTLMv2"]
    Session --> Codec["SMB direct disk / directory / file codecs"]
    Session --> Crypto["CryptoKit / CommonCrypto"]
    Codec --> Transport["Network.framework TCP"]
    Transport --> NAS["Trusted SMB endpoint"]
    Search["macOS usmbsearch / iOS app"] --> Discovery["SMBDiscovery"]
    Discovery --> Bonjour["Foundation Bonjour"]
    Discovery --> WSD["Darwin IPv4 UDP + Foundation XML"]
    Bonjour --> Ads["Untrusted service candidates"]
    WSD --> Ads
```

| Layer | Implementation |
| --- | --- |
| Application API | Swift actor, exact endpoint/share and caller credentials |
| Session | Explicit NTLMv2, correlated signed SMB exchanges |
| Wire codecs | SMB2 headers and read-only operations, bounded ranges/pages |
| Transport | Network.framework direct TCP; Foundation byte buffers |
| Crypto | CryptoKit and CommonCrypto |
| Discovery | Public bounded Bonjour + WS-Discovery API; no SMB authentication |

The experimental SMB 3.1.1 negotiation and protection implementation is separate from the production-facing SMB 2.1 facade. Tests may use Samba in Docker and a test-only OpenSSL helper; these do not ship with the library or CLI. See [protocol](protocol.md), [security](security.md), and [testing](testing.md).
