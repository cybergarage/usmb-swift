# Authenticated share enumeration

Use the new additive API on an independently trusted endpoint on a trusted local network:

```swift
let credentials = try SMB21ReadOnlyClient.Credentials(
    user: username, domain: domain, password: password)
let shares = try await SMB21ReadOnlyClient.shares(
    host: server, port: 445, trust: .callerTrustsThisEndpoint,
    credentials: credentials)
```

The macOS CLI also accepts `usmb --host HOST --port 445 --trust-endpoint shares`. It uses the existing no-echo credential prompts; the optional credentials-stdin mode is intended for a controlled local process. The command emits one JSON object per visible disk share on success, after enumeration and teardown complete. No share argument is accepted for enumeration. Share names and optional comments are reported metadata, not a guarantee that the caller can open them; authorize subsequent connections to the selected disk share separately. Hidden names ending in `$`, administrative shares, printer and IPC shares are not included.

This authenticated API uses SMB 2.1 with explicit NTLMv2 credentials and mandatory message signing. It uses the fixed IPC$ tree and srvsvc named pipe with DCE/RPC bind and NetrShareEnum (opnum 15) level 1 only, not arbitrary RPC or file writes. No anonymous, unsigned-session, SMB3-encrypted, or other fallback is attempted. The only unsigned interim permitted is a correlated STATUS_PENDING notification on the exact pipe transaction; no RPC data or credit is used until the corresponding signed final response verifies. The connection closes on malformed responses, timeouts, unsupported responses, limits, or cancellation. Credentials are neither persisted nor logged. SMB signing is not encryption or independent server identity verification.

The NDR/RPC decoder bounds each response to 1 MiB, fragments to the negotiated receive size, 256 fragments, and at most 4,096 entries/64 pages across an enumeration. Repeated names or resume handles, invalid fragments or an incomplete page fail rather than returning an apparently complete prefix. Changes on the server during enumeration can cause failure. The separate `guestShares` route uses the same narrow RPC and bounds, but only when explicitly opted into unauthenticated, unsigned SMB 2.1; it cannot validate authenticity. It is not a fallback and a server may deny anonymous IPC$ access even if a direct share is public. See [guest access](guest-access.md).

Protocol references:
- [MS-SRVS NetrShareEnum](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/c4a98e7b-d416-439c-97bd-4d9f52f8ba52)
- [MS-SRVS SHARE_ENUM_STRUCT](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/79ee052e-e16b-4ec5-b4b7-e99777c26eca)
- [MS-SMB2 named-pipe operation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/777d08d4-56cd-4072-9cef-33056d87b51d)
- [MS-SMB2 asynchronous responses](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a01c6101-b94b-45c1-b7ec-cbcc94d51138)
- [MS-RPCE presentation context negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/ca4d3552-4647-4f40-830b-fd2090adec8f)

Use the developer-only isolated Samba CLI fixture for interoperability checks:

```sh
python3 Tests/Integration/Samba/harness.py --dialect SMB2_10 --protection sign --swift-cli
```
