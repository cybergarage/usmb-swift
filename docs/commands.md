# macOS commands

## usmbsearch

Open `Package.swift` in Xcode or run the SwiftPM executable on macOS:

```sh
swift run usmbsearch
swift run usmbsearch --timeout 10
```

`usmbsearch` browses Bonjour (`_smb._tcp.local.`) and WS-Discovery concurrently using Apple Foundation and Darwin. Both share one monotonic time window (default 5 seconds, allowed 1–30). Select a single protocol for diagnosis:

```sh
swift run usmbsearch --protocol bonjour
swift run usmbsearch --protocol ws-discovery --timeout 10
```

Each JSON line retains `host`, `port` and `names`; adds `addresses` (resolved IPv4 addresses) and `sources` (`bonjour`, `ws-discovery`). A WSD-only candidate has a numeric sender address, port 445 (the assumed direct SMB port), and a `names` array containing an advertised computer name when safely available (otherwise empty). A correlated Computer response is not proof that SMB is enabled. If a WSD response matches a resolved Bonjour IP and port, it is integrated into that endpoint. No name-based device identity inference, SMB connection, credentials, share enumeration or IP sweep occurs. Windows computer-name enrichment is optional and uses a narrowly constrained HTTP metadata request; see [WS-Discovery metadata](ws-discovery-metadata.md). WSD sends typed Computer Probes (April 2005 and OASIS 1.1 namespaces), up to three transmissions per selected IPv4 interface, with one-hop multicast, and accepts only correlated responses from the same subnet. Up to 16 interfaces, 256 Bonjour services, 256 WSD candidates, 1024 received WSD packets and 32 KiB per parsed datagram are allowed. IPv6 WSD, passive announcements and managed discovery proxies are outside this initial implementation. Failure or resource caps can produce incomplete results (stderr); all requested protocols failing exits nonzero. Empty results never establish that SMB is absent. Verify the exact endpoint before authenticating.


## usmb

```sh
swift run usmb --host files.example.test --port 445 --trust-endpoint shares
swift run usmb --host files.example.test --port 445 --share photos --trust-endpoint list
swift run usmb --host files.example.test --port 445 --share photos --trust-endpoint stat -- album photo.jpg
swift run usmb --host files.example.test --port 445 --share photos --trust-endpoint \
  --offset 0 --length 65536 read -- album photo.jpg > first-chunk.bin
```

The commands ask for username, domain and password without echo. For noninteractive callers, `--credentials-stdin` reads exactly three newline-terminated UTF-8 input fields (username, domain, password; the domain may be empty). Deliver them from an approved secret source over a private pipe. There are no credential flags or environment variables, and the tool does not store credentials. `list` writes one JSON object per line, `stat` writes JSON, and `read` writes only binary file bytes to stdout. Redirected output can be partial on an error; keep it only if the process exits with status 0. SMB signing does not encrypt the file in transit. `--trust-endpoint` is not a certificate check.

The `shares` command emits one JSON object per visible disk share, excluding hidden, administrative, printer and IPC shares. See [share enumeration](share-enumeration.md) for limits and semantics.

### Explicit guest mode

```sh
swift run usmb --host 192.168.1.10 --port 445 --trust-endpoint --guest shares
swift run usmb --host 192.168.1.10 --port 445 --share photos --trust-endpoint --guest list
```

This is credential-free unsigned SMB 2.1, allowed only for an explicitly trusted local IPv4 literal. `--guest` cannot be combined with `--credentials-stdin`, does not prompt, and reports the guest, anonymous, or unclassified unsigned session on stderr; stdout retains the ordinary JSON/binary format. It rejects servers requiring signing instead of attempting to weaken their settings. There is no automatic guest fallback. A server may permit direct share access but deny share enumeration. See [guest access](guest-access.md).

See [compatibility](compatibility.md) and [security](security.md) before authenticating.

Discovery references: [Microsoft Probe](https://learn.microsoft.com/en-us/windows/win32/wsdapi/probe-message), [Microsoft publication service namespace](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pbsd/f02386d8-6c3b-4d4c-9f3b-bc38385fe26c), [OASIS WS-Discovery 1.1](https://docs.oasis-open.org/ws-dd/discovery/1.1/os/wsdd-discovery-1.1-spec-os.html).
