# Testing

## Standard checks

```sh
swift test
xcodebuild -scheme USMB -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
```

## Isolated interoperability tests

The developer-only [Samba test harness](../Tests/Integration/Samba/README.md) documents the Docker reference matrix, synthetic and live Swift tests, signed SMB 2.1 client operations and internal SMB 3.1.1 experiments. It may use a disposable test-only OpenSSL helper. These tools are not runtime dependencies.

For the explicit guest route, persistent-file read API, and mandatory-signing rejection regression, use the isolated macOS CLI and Swift test:

```sh
python3 Tests/Integration/Samba/harness.py --dialect SMB2_10 --protection sign --swift-guest --port 11445
```

## Hardware and application testing

See [verified server compatibility](compatibility.md). Keep hardware testing restricted to an explicitly approved endpoint, read-only permissions, and synthetic fixtures. Do not log credentials or private data. iOS physical-device permission and application-level media playback tests remain separate.
