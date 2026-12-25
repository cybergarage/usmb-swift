# Isolated Samba interoperability fixture

This developer-only harness is part of [#2](https://github.com/cybergarage/usmb-swift/issues/2). Nothing is linked to or required by the shipped Swift package. It uses a digest-pinned [Samba-in-Kubernetes Fedora image](https://github.com/samba-in-kubernetes/samba-container/blob/master/images/server/Containerfile.fedora) containing Samba and its reference client. The OCI index in `image.lock` includes linux/amd64 and linux/arm64. Each successful run records the actual `smbd --version`, dialect, protection profile, and fixture hash. Review the pinned image and patch level before first use and pin a new digest deliberately when updating. The former digest was unavailable from the registry on December 25, 2026 (CI manifest unknown); the lock now selects the official default-fedora-any OCI index, not its architecture-specific child. Recheck image availability and both manifest platforms on fixture refresh; never fall back to a mutable tag.

## Run

Python 3.9+ and local Docker Engine 28+ with a Unix-socket context are required. Do not point this script at a remote daemon. A modern Engine is required because [older releases can expose loopback-published ports to nearby hosts](https://docs.docker.com/engine/network/port-publishing/). Run only on a trusted development machine; local Docker users can inspect containers.

```sh
cd Tests/Integration/Samba
python3 -B -m unittest -v
python3 harness.py --print-config --dialect SMB3_11 --protection encrypt
python3 harness.py --matrix --no-publish
python3 harness.py --dialect SMB2_10 --protection sign --swift-probe
python3 harness.py --dialect SMB3_11 --protection sign --swift-probe
python3 harness.py --dialect SMB3_11 --protection encrypt --hold
```

- Default: SMB 3.1.1 with encryption required; host port `127.0.0.1:10445`. Use `--port` to select a different high port. The host probe checks the mapping and TCP reachability; in-container probes run the reference SMB client.
- `--no-publish`: the container has no attached external network (`--network none`), and reference probes use container loopback. Recommended for CI. The image may need to be pulled before the first run; use the immutable reference in `image.lock`.
- `--matrix`: runs seven cases serially. Signing is mandatory throughout; the signing-only profile disables encryption to isolate the signing path. The encryption profile requires encryption globally. This does not require an encrypted request also to carry a standalone SMB signature. SMB1, guest access, NTLMv1, and SMB2.1 encryption are not included.
- `--swift-probe`: after the reference checks, runs the Swift package’s live SMB2.1 NEGOTIATE test against the same isolated server on loopback. SMB3-only fixtures must reject the unsupported SMB2.1 probe. It does not authenticate or receive credentials. Ordinary `swift test` skips this test when the fixture port is not provided.
- `--hold`: keeps one tested instance alive for a local Swift client or simulator, and prints how to retrieve the generated credential explicitly. The account is `WORKGROUP\fixture`, the share is `fixtures`, and the test file is `nested/sample.txt`. Use the disposable password only against this instance; do not copy it into logs or CI transcripts. An actual iPhone cannot reach a Mac’s loopback address. Any physical-device test needs a separately authorized, isolated-network design.

| Dialect | Signing-only | Encryption required |
| --- | --- | --- |
| SMB 2.1 (`SMB2_10`) | Yes | Unsupported |
| SMB 3.0 (`SMB3_00`) | Yes | Yes |
| SMB 3.0.2 (`SMB3_02`) | Yes | Yes |
| SMB 3.1.1 (`SMB3_11`) | Yes | Yes |

Startup runs `testparm` and waits for an authenticated directory listing. The reference test retrieves the synthetic file and compares every byte, verifies that a write is refused and no new file exists, and checks that a new wrong password is rejected. Passes are Samba baseline checks, not Swift client results. Recording a live client’s negotiated session metadata with `smbstatus --json` and adding GSS/platform gates remain follow-up work.

No host data is mounted. No external authentication service, published discovery port, permanent account, or real credential is needed. Container IDs and labels are unique; cleanup only removes the matching test container and its anonymous volume. A forcibly killed Python process or stopped daemon may interrupt cleanup. Inspect remaining resources with `docker ps -a --filter label=org.cybergarage.usmb.harness`, then verify the label and remove only the named fixture with `docker rm -f -v <name>`.

References: [Samba server configuration](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html), [smbclient](https://www.samba.org/samba/docs/current/man-html/smbclient.1.html), [smbpasswd](https://www.samba.org/samba/docs/current/man-html/smbpasswd.8.html).

### Opt-in signed SESSION_SETUP and LOGOFF from Swift

On macOS with a local Docker daemon, from this directory:

```sh
python3 harness.py --dialect SMB2_10 --protection sign --swift-auth
```

This runs only against the isolated, loopback-published Samba fixture. The harness generates a password per run and passes only the path to an owner-only temporary file to Swift. The file and labeled container are removed when the harness exits normally, on test failure, or on a handled interrupt. The fixture exercises the public SMB 2.1 read-only client for signed tree connection, root/nested/multi-page listing, file size metadata, bounded range read and EOF of `nested/sample.txt`, close, and graceful signed disconnect/logoff. It also retains the internal exact-share scope check. It then requires Samba to reject a wrong password. It supports reciprocal SPNEGO mechListMIC for the NTLM-only, no-key-exchange profile per [RFC 4178 §5](https://www.rfc-editor.org/rfc/rfc4178#section-5), [MS-NLMP SIGNKEY](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/524cdccb-563e-4793-92b0-7bc321fce096) and [extended-session-security MAC](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/a92716d5-d164-4960-9e15-300f4eef44a8).

The Swift SMB2.1 fixture also consumes a deterministic 1,048,699-byte file under a Japanese path in bounded chunks, verifies its SHA-256 across both one-shot and retained-handle reads, repeats a nonsequential seek range, verifies EOF, and checks that an unprivileged account cannot read the mode-000 sibling. Connection loss and timeout are injected deterministically in the Swift transport fixture; cancellation and cleanup are checked there as well.

The SMB 2.1 harness exercises the internal explicit-trust NTLMv2 provider and reciprocal SPNEGO MIC using the disposable endpoint only. No default provider, macOS credential-store access, production support or independent NTLM server identity proof is provided. The live test is opt-in; CI runs the synthetic MIC tests and the existing isolated Samba reference matrix independently.

### Restricted SMB 3.1.1 negotiation probe

Run both dispositions of the same isolated fixture:

```sh
python3 harness.py --dialect SMB3_11 --protection sign --swift-probe
python3 harness.py --dialect SMB3_11 --protection encrypt --swift-probe
```

Both cases verify that the SMB 2.1 probe rejects the SMB 3.1.1-only server. They also verify the separate SMB 3.1.1 probe fails closed when the pinned Samba does not select the exact required profile: the signing fixture omits encryption, and the encryption fixture omits a matching signing context. Synthetic XCTest fixtures validate the positive negotiation response and SHA-512 state. This does not test an authenticated or encrypted SMB 3.1.1 session.

The SMB3.1.1 encryption fixture also probes a **separately selected** AES-CMAC profile (AES-128-GCM encryption, SHA-512 preauthentication). This is a negotiation-only compatibility experiment: absence of a signing context defaults to CMAC under MS-SMB2 §3.1.4.1 only because the request explicitly offers CMAC, never after a GMAC failure. No CMAC cryptographic implementation or SMB3 authenticated session is provided.

### Opt-in authenticated and encrypted SMB 3.1.1

On macOS with local Docker, Clang, and an existing OpenSSL (3 or newer) via `pkg-config openssl`:

```sh
python3 harness.py --dialect SMB3_11 --protection encrypt --swift-auth311
```

This separate fixture explicitly negotiates AES-CMAC and AES-128-GCM, uses the throwaway loopback account to authenticate, and verifies the signed final SESSION_SETUP against the exact SHA-512 preauthentication transcript. It verifies that a changed CMAC is rejected, then authenticates encrypted tree connect, share-root/nested/multi-page directory reads, exact file bytes and EOF, close, disconnect, and logoff. A separate run corrupts an encrypted reply tag and requires rejection without exposing plaintext. It separately requires rejection of a wrong password. The helper is compiled into the disposable test directory and is not linked or shipped. Its synthetic signing key and message arrive only via stdin, it uses OpenSSL EVP_MAC and constant-time tag checking, and it writes no output. No production provider or independent NTLM server-identity claim is made.


### Opt-in macOS CLI verification

```sh
python3 harness.py --dialect SMB2_10 --protection sign --swift-cli
```

The signed loopback-only test covers help and missing trust, no-echo credential prompts in a controlling pseudo-terminal, credential stdin without secrets in argv/environment, Japanese NDJSON listing, file size and exact binary full/range output, and wrong-password failure. The disposable fixture password is never printed.

### Explicit guest CLI and persistent-file API regression (macOS)

```sh
python3 Tests/Integration/Samba/harness.py --dialect SMB2_10 --protection sign --swift-guest --port 11445
```

Uses two disposable, loopback-only Samba fixtures: optional signing with a
guest-only synthetic share (the authenticated-only fixture remains protected),
then a normal mandatory-signing server. Verifies guest visible-share
enumeration, hidden-share exclusion, list/stat/exact full and bounded range
reads, retained-handle seeking and EOF through the public Swift API, private-share rejection, signed route continuity, guest downgrade
rejection and early refusal when signing is required. No host Samba, NAS,
Windows machine, OS security setting, or production credentials are changed.
