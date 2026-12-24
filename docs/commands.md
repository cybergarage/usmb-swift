# macOS commands

## usmbsearch

Open `Package.swift` in Xcode or run the SwiftPM executable on macOS:

```sh
swift run usmbsearch
swift run usmbsearch --timeout 10
```

`usmbsearch` browses Bonjour service advertisements (`_smb._tcp.local.`) using Apple's Foundation API. The browse and concurrent service resolutions share one bounded window (default 5 seconds, allowed 1–30), with at most 256 active services. Each output JSON line gives the advertised fully qualified hostname, port and sorted service names; repeat advertisements with the same DNS hostname and port are combined. It does not authenticate, connect to the SMB server, enumerate shares or sweep IP addresses. The hostname/port are **advertised data, not proof of TCP reachability, identity, dialect, or SMB signing/encryption compatibility**. Unadvertised servers will not appear; an empty result does not establish the absence of SMB. Unresolved advertisements or a reached cap can cause incomplete results (stderr warning), and a Bonjour browsing failure exits nonzero. Independently verify any endpoint before using `usmb`.

## usmb

```sh
swift run usmb --host files.example.test --port 445 --share photos --trust-endpoint list
swift run usmb --host files.example.test --port 445 --share photos --trust-endpoint stat -- album photo.jpg
swift run usmb --host files.example.test --port 445 --share photos --trust-endpoint \
  --offset 0 --length 65536 read -- album photo.jpg > first-chunk.bin
```

The commands ask for username, domain and password without echo. For noninteractive callers, `--credentials-stdin` reads exactly three newline-terminated UTF-8 input fields (username, domain, password; the domain may be empty). Deliver them from an approved secret source over a private pipe. There are no credential flags or environment variables, and the tool does not store credentials. `list` writes one JSON object per line, `stat` writes JSON, and `read` writes only binary file bytes to stdout. Redirected output can be partial on an error; keep it only if the process exits with status 0. SMB signing does not encrypt the file in transit. `--trust-endpoint` is not a certificate check.

See [compatibility](compatibility.md) and [security](security.md) before authenticating.
