#!/usr/bin/env python3
"""Ephemeral Samba interoperability fixture; no host mounts or production credentials."""
import argparse
import hashlib
import io
import json
import os
import errno
import pty
import select
import re
import secrets
import shlex
import signal
import socket
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

IMAGE = (Path(__file__).parent / "image.lock").read_text().strip()
DIALECTS = ("SMB2_10", "SMB3_00", "SMB3_02", "SMB3_11")
CASES = [(d, "sign") for d in DIALECTS] + [(d, "encrypt") for d in DIALECTS[1:]]
MEDIA_BYTES = 1_048_576 + 123
PAYLOAD = b"uSMB interoperability fixture\n"
LABEL = "org.cybergarage.usmb.harness"
ENTRY = """set -eu
mkdir -p /run/samba /var/log/samba /var/lib/samba/private
chmod 0700 /var/lib/samba/private
useradd --system --no-create-home --shell /sbin/nologin fixture
testparm -s /usmb/smb.conf >/dev/null
{ cat /usmb/password; cat /usmb/password; } | smbpasswd -s -c /usmb/smb.conf -a fixture >/dev/null
exec smbd --foreground --no-process-group --configfile=/usmb/smb.conf
"""


def docker(*args, data=None, check=True, timeout=20):
    return subprocess.run(
        ("docker", *args), input=data, capture_output=True, check=check, timeout=timeout,
    )


def config(dialect, protection, enumeration_fixture=False, guest_fixture=False):
    encryption = "required" if protection == "encrypt" else "off"
    base = f"""[global]
    server role = standalone server
    workgroup = WORKGROUP
    netbios name = USMBFIXTURE
    security = user
    map to guest = Never
    ntlm auth = ntlmv2-only
    smb ports = 445
    disable netbios = yes
    multicast dns register = no
    load printers = no
    disable spoolss = yes
    server min protocol = {dialect}
    server max protocol = {dialect}
    server signing = mandatory
    server smb encrypt = {encryption}
    log level = 0

[fixtures]
    path = /usmb/share
    read only = yes
    guest ok = no
    valid users = fixture
"""
    if guest_fixture:
        if (dialect, protection) != ("SMB2_10", "sign"):
            raise ValueError("Guest fixture requires SMB2_10")
        base = base.replace("server signing = mandatory", "server signing = auto")
        base = base.replace("map to guest = Never", "map to guest = Bad User")
        base += """
[public-photos]
    path = /usmb/share
    read only = yes
    guest ok = yes
    guest only = yes

[hidden-public$]
    path = /usmb/share
    read only = yes
    guest ok = yes
    guest only = yes
"""
    if enumeration_fixture:
        # Several kilobytes of NDR results force RPC response fragments and
        # enough entries to exercise the preferred response size.
        for name in ["media-%03d" % i for i in range(80)] + ["hidden$"]:
            base += f"\n[{name}]\n    path = /usmb/share\n    read only = yes\n    guest ok = no\n    valid users = fixture\n    comment = " + "Synthetic media share " * 20 + "\n"
    return base


def bundle(dialect, protection, password, paged_fixture=False, media_fixture=False, enumeration_fixture=False, guest_fixture=False):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        directories = ["usmb", "usmb/share", "usmb/share/nested"]
        if paged_fixture:
            directories.append("usmb/share/paged")
        if media_fixture:
            directories.extend(("usmb/share/media", "usmb/share/media/日本語"))
        for name in directories:
            mode = 0o755
            item = tarfile.TarInfo(name)
            item.type, item.mode = tarfile.DIRTYPE, mode
            tar.addfile(item)
        for name, mode, data in (
            ("usmb/smb.conf", 0o644, config(dialect, protection, enumeration_fixture, guest_fixture).encode()),
            ("usmb/password", 0o600, password),
            ("usmb/share/nested/sample.txt", 0o644, PAYLOAD),
        ):
            item = tarfile.TarInfo(name)
            item.mode, item.size = mode, len(data)
            tar.addfile(item, io.BytesIO(data))
        if paged_fixture:
            for index in range(20):
                item = tarfile.TarInfo(f"usmb/share/paged/entry-{index:02d}.txt")
                item.mode = 0o644
                tar.addfile(item, io.BytesIO())
        if media_fixture:
            block = bytes(range(256))
            content = (block * ((MEDIA_BYTES + 255) // 256))[:MEDIA_BYTES]
            for name, mode, data in (
                ("usmb/share/media/日本語/標本.bin", 0o644, content),
                ("usmb/share/media/denied.txt", 0o000, b"fixture bytes must not be read"),
            ):
                item = tarfile.TarInfo(name)
                item.mode, item.size = mode, len(data)
                tar.addfile(item, io.BytesIO(data))
    return out.getvalue()


def local_docker():
    # Reject ambient remote endpoints and alternate contexts before creating any resources.
    if os.environ.get("DOCKER_HOST") or os.environ.get("DOCKER_CONTEXT"):
        raise RuntimeError("Unset DOCKER_HOST and DOCKER_CONTEXT and select a local Docker context")
    info = json.loads(docker("context", "inspect").stdout)
    endpoint = info[0]["Endpoints"]["docker"]["Host"]
    if not endpoint.startswith("unix:///"):
        raise RuntimeError("A local Unix-socket Docker context is required")
    version = docker("version", "--format", "{{.Server.Version}}").stdout.decode().strip()
    major = re.match(r"\d+", version)
    if not major or int(major[0]) < 28:
        raise RuntimeError("Docker Engine 28+ is required")
    if not re.fullmatch(r"quay\.io/samba\.org/samba-server@sha256:[a-f0-9]{64}", IMAGE):
        raise RuntimeError("Expected a digest-pinned upstream Samba image")
    return version


def smb(container, dialect, protection, password, command):
    # Samba reads only the generated fixture password from stdin, not process arguments.
    return docker(
        "exec", "-i", "-e", "PASSWD_FD=0", container,
        "smbclient", "//127.0.0.1/fixtures", "-U", "fixture",
        "--use-kerberos=off", "--option", f"client min protocol={dialect}",
        "--option", f"client max protocol={dialect}",
        f"--client-protection={protection}", "-c", command,
        data=password, check=False, timeout=6,
    )


def verify(container, dialect, protection, password, port, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if docker("inspect", "--format", "{{.State.Running}}", container).stdout.strip() != b"true":
            raise RuntimeError("Samba container exited before the authenticated readiness check")
        try:
            ready = smb(container, dialect, protection, password, "ls")
        except subprocess.TimeoutExpired:
            continue
        if ready.returncode == 0 and b"nested" in ready.stdout:
            break
        time.sleep(0.5)
    else:
        raise RuntimeError("Authenticated Samba readiness check timed out")

    if port is not None:
        actual = docker("port", container, "445/tcp").stdout.decode().strip()
        if actual != f"127.0.0.1:{port}":
            raise RuntimeError("Unexpected container port mapping")
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass

    got = smb(container, dialect, protection, password, "cd nested; get sample.txt /tmp/usmb-result")
    if got.returncode != 0:
        raise RuntimeError("Protected file read failed")
    if docker("exec", container, "cat", "/tmp/usmb-result").stdout != PAYLOAD:
        raise RuntimeError("Read bytes differ from the synthetic fixture")
    put = smb(container, dialect, protection, password, "put /tmp/usmb-result rejected.txt")
    if b"NT_STATUS_ACCESS_DENIED" not in put.stdout + put.stderr:
        raise RuntimeError("Fixture share did not report the expected write denial")
    check = smb(container, dialect, protection, password, "allinfo rejected.txt")
    if not any(status in check.stdout + check.stderr for status in (
        b"NT_STATUS_NO_SUCH_FILE", b"NT_STATUS_OBJECT_NAME_NOT_FOUND",
    )):
        raise RuntimeError("Rejected write was not confirmed absent")
    bad = smb(container, dialect, protection, secrets.token_hex(24).encode() + b"\n", "ls")
    if b"NT_STATUS_LOGON_FAILURE" not in bad.stdout + bad.stderr:
        raise RuntimeError("Bad fixture password was not explicitly rejected")


def verify_cli_noecho(binary, common, password):
    # Use a controlling pseudo-terminal only for the disposable fixture.
    pid, terminal = pty.fork()
    if pid == 0:
        try:
            os.execv(binary, (binary, *common, "--trust-endpoint", "stat", "--", "nested", "sample.txt"))
        finally:
            os._exit(126)
    status = None
    transcript = bytearray()
    deadline = time.monotonic() + 15

    def receive():
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([terminal], [], [], remaining)[0]:
            raise RuntimeError("usmb CLI terminal prompt timed out")
        try:
            block = os.read(terminal, 4096)
        except OSError as error:
            if error.errno == errno.EIO:
                return False
            raise
        transcript.extend(block)
        if len(transcript) > 32_768:
            raise RuntimeError("Unexpected usmb CLI terminal output volume")
        return bool(block)

    try:
        for prompt, line in ((b"Username: ", b"fixture\n"), (b"Domain (empty if none): ", b"WORKGROUP\n"),
                             (b"Password: ", password)):
            while prompt not in transcript:
                if not receive():
                    raise RuntimeError("usmb CLI exited before the credential prompt")
            os.write(terminal, line)
        while receive():
            pass
        _, status = os.waitpid(pid, 0)
        if status != 0 or password.strip() in transcript or b'{"size":' not in transcript:
            raise RuntimeError("usmb CLI terminal authentication failed or echoed the synthetic password")
    finally:
        os.close(terminal)
        if status is None:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


def verify_cli(port, password):
    repo = Path(__file__).resolve().parents[3]
    subprocess.run(("swift", "build", "--product", "usmb"), cwd=repo, check=True, timeout=180)
    bin_dir = subprocess.check_output(("swift", "build", "--show-bin-path"), cwd=repo,
                                      text=True, timeout=30).strip()
    binary = str(Path(bin_dir) / "usmb")

    def call(*args, credentials=b""):
        return subprocess.run((binary, *args), input=credentials, capture_output=True, timeout=30)

    help_result = call("--help")
    if help_result.returncode != 0 or b"--trust-endpoint" not in help_result.stdout or help_result.stderr:
        raise RuntimeError("Unexpected usmb help output")
    common = ("--host", "127.0.0.1", "--port", str(port), "--share", "fixtures")
    untrusted = call(*common, "list")
    if untrusted.returncode != 2 or untrusted.stdout or b"--trust-endpoint" not in untrusted.stderr:
        raise RuntimeError("usmb did not reject absent endpoint trust")
    unknown = call(*common, "--trust-endpoint", "--password", "DO_NOT_REFLECT", "list")
    if unknown.returncode != 2 or unknown.stdout or b"DO_NOT_REFLECT" in unknown.stderr:
        raise RuntimeError("usmb command-line credential switch was accepted or reflected")

    credentials = b"fixture\nWORKGROUP\n" + password
    flags = (*common, "--trust-endpoint", "--credentials-stdin")
    share_flags = (*common[:4], "--trust-endpoint", "--credentials-stdin")
    shares = call(*share_flags, "shares", credentials=credentials)
    expected_shares = ["fixtures"] + ["media-%03d" % i for i in range(80)]
    if shares.returncode != 0 or shares.stderr or sorted(json.loads(line)["name"] for line in shares.stdout.splitlines()) != expected_shares:
        raise RuntimeError("usmb CLI signed share enumeration did not match fixture (exit " + str(shares.returncode) + ")")

    listed = call(*flags, "list", "--", "media", "日本語", credentials=credentials)
    if listed.returncode != 0 or listed.stderr or [json.loads(line) for line in listed.stdout.splitlines()] != [
        {"name": "標本.bin", "isDirectory": False, "size": MEDIA_BYTES},
    ]:
        raise RuntimeError("usmb CLI Unicode directory listing did not match the fixture")
    path = ("--", "media", "日本語", "標本.bin")
    stat = call(*flags, "stat", *path, credentials=credentials)
    if stat.returncode != 0 or stat.stderr or json.loads(stat.stdout) != {"size": MEDIA_BYTES}:
        raise RuntimeError("usmb CLI stat did not match the fixture")
    read = call(*flags, "read", *path, credentials=credentials)
    if read.returncode != 0 or read.stderr or len(read.stdout) != MEDIA_BYTES or hashlib.sha256(read.stdout).hexdigest() != (
        "d4e7800f05aa53526c4c2abe9ee5af6850873e2505482daf20c74e140f93d0e3"
    ):
        raise RuntimeError("usmb CLI full binary read did not match the fixture")
    offset, length = 61_441, 131_090
    sliced = call(*flags, "--offset", str(offset), "--length", str(length), "read", *path, credentials=credentials)
    if sliced.returncode != 0 or sliced.stderr or sliced.stdout != bytes(index % 256 for index in range(offset, offset + length)):
        raise RuntimeError("usmb CLI binary range did not match the fixture")
    wrong = b"0" * 48 + b"\n" if password[0] != 48 else b"1" * 48 + b"\n"
    denied = call(*flags, "list", credentials=b"fixture\nWORKGROUP\n" + wrong)
    if denied.returncode != 1 or denied.stdout or b"c000006d" not in denied.stderr:
        raise RuntimeError("usmb CLI did not reject the wrong password")
    denied_shares = call(*share_flags, "shares", credentials=b"fixture\nWORKGROUP\n" + wrong)
    if denied_shares.returncode != 1 or denied_shares.stdout or b"c000006d" not in denied_shares.stderr:
        raise RuntimeError("usmb CLI share enumeration did not reject the wrong password")
    if password.strip() in denied_shares.stderr or wrong.strip() in denied_shares.stderr:
        raise RuntimeError("usmb CLI reflected credentials during share enumeration")
    if password.strip() in denied.stderr or wrong.strip() in denied.stderr:
        raise RuntimeError("usmb CLI reflected credential input")
    verify_cli_noecho(binary, common, password)
    print("PASS usmb CLI help/trust, no-echo TTY and stdin auth, signed share enumeration, Unicode listing, stat, binary full/range reads, wrong password",
          flush=True)


def verify_guest_cli(container, port, password, signing_required=False):
    repo = Path(__file__).resolve().parents[3]
    subprocess.run(("swift", "build", "--product", "usmb"), cwd=repo, check=True, timeout=180)
    binary = str(Path(subprocess.check_output(("swift", "build", "--show-bin-path"), cwd=repo,
                                              text=True, timeout=30).strip()) / "usmb")

    def call(*args, credentials=b""):
        return subprocess.run((binary, *args), input=credentials, capture_output=True, timeout=30)

    root = ("--host", "127.0.0.1", "--port", str(port), "--trust-endpoint")
    guest = (*root, "--guest", "--share", "public-photos")
    if signing_required:
        rejected = call(*guest, "list")
        if rejected.returncode != 1 or rejected.stdout or b"server requires signing" not in rejected.stderr:
            raise RuntimeError("Guest client did not reject mandatory signing before share access")
        print("PASS guest explicitly rejects mandatory signing", flush=True)
        return
    conflict = call(*guest, "--credentials-stdin", "list")
    if conflict.returncode != 2 or conflict.stdout:
        raise RuntimeError("Guest CLI accepted credentials option")
    remote = call("--host", "8.8.8.8", "--port", "445", "--trust-endpoint", "--guest", "shares")
    if remote.returncode != 2 or remote.stdout:
        raise RuntimeError("Guest CLI accepted public endpoint")
    shares = call(*root, "--guest", "shares")
    if shares.returncode != 0:
        raise RuntimeError("Guest share enumeration failed: " + shares.stderr.decode(errors="replace"))
    if b"unclassified" not in shares.stderr or b"Username:" in shares.stderr:
        raise RuntimeError("Pinned Samba anonymous session classification or prompt mismatch")
    names = [json.loads(line)["name"] for line in shares.stdout.splitlines()]
    if "public-photos" not in names or "hidden-public$" in names or "IPC$" in names:
        raise RuntimeError("Guest share enumeration did not match visibility rules")
    listed = call(*guest, "list", "--", "nested")
    if listed.returncode != 0 or [json.loads(line) for line in listed.stdout.splitlines()] != [
            {"name": "sample.txt", "isDirectory": False, "size": len(PAYLOAD)}]:
        raise RuntimeError("Guest list failed: " + listed.stderr.decode(errors="replace"))
    stat = call(*guest, "stat", "--", "nested", "sample.txt")
    if stat.returncode != 0 or json.loads(stat.stdout) != {"size": len(PAYLOAD)}:
        raise RuntimeError("Guest stat failed")
    read = call(*guest, "read", "--", "nested", "sample.txt")
    if read.returncode != 0 or read.stdout != PAYLOAD:
        raise RuntimeError("Guest read failed")
    sliced = call(*guest, "--offset", "2", "--length", "7", "read", "--", "nested", "sample.txt")
    if sliced.returncode != 0 or sliced.stdout != PAYLOAD[2:9]:
        raise RuntimeError("Guest byte-range read failed")
    denied = call(*root, "--guest", "--share", "fixtures", "list")
    if denied.returncode != 1 or denied.stdout:
        raise RuntimeError("Guest client entered an authenticated-only share")
    # Reference client confirms even the disposable server enforces read-only access.
    reference = ("exec", container, "smbclient", "//127.0.0.1/public-photos", "-U", "%", "-N",
                 "--use-kerberos=off", "--option", "client min protocol=SMB2_10",
                 "--option", "client max protocol=SMB2_10")
    docker(*reference, "-c", "cd nested; get sample.txt /tmp/usmb-guest-result")
    if docker("exec", container, "cat", "/tmp/usmb-guest-result").stdout != PAYLOAD:
        raise RuntimeError("Anonymous reference client's bytes differ")
    rejected_write = docker(*reference, "-c", "put /tmp/usmb-guest-result denied-guest-write.txt", check=False)
    if not any(status in rejected_write.stdout + rejected_write.stderr for status in (
            b"NT_STATUS_ACCESS_DENIED", b"NT_STATUS_MEDIA_WRITE_PROTECTED")):
        raise RuntimeError("Anonymous reference client's write was not denied")
    docker("exec", container, "test", "!", "-e", "/usmb/share/denied-guest-write.txt")
    print("PASS anonymous reference fixture write denied and target absent", flush=True)
    # On same guest-enabled server, legitimate signed access remains signed,
    # and a nonexistent user mapped to guest must not be accepted by signed API.
    authenticated = call(*root, "--share", "fixtures", "--credentials-stdin", "stat",
                         "--", "nested", "sample.txt", credentials=b"fixture\nWORKGROUP\n" + password)
    if authenticated.returncode != 0 or authenticated.stderr or json.loads(authenticated.stdout) != {"size": len(PAYLOAD)}:
        raise RuntimeError("Signed route did not work unchanged on optional-signing guest-enabled server")
    mapped = call(*root, "--share", "public-photos", "--credentials-stdin", "list",
                  credentials=b"nonexistent-test-user\nWORKGROUP\nwrong-test-secret\n")
    if mapped.returncode != 1 or mapped.stdout:
        raise RuntimeError("Signed route accepted a guest downgrade")
    print("PASS guest CLI explicit opt-in/private endpoint, share filtering, list/stat/full/range read, denied private share; signed regression and downgrade rejection", flush=True)


def run(dialect, protection, port, timeout, hold, swift_probe=False, swift_auth=False, swift_auth311=False, swift_cli=False, swift_guest=False, guest_required=False):
    token = secrets.token_hex(8)
    name = f"usmb-samba-{token}"
    password = secrets.token_hex(24).encode() + b"\n"
    options = ["--publish", f"127.0.0.1:{port}:445/tcp"] if port else ["--network", "none"]
    try:
        created = docker(
            "create", "--name", name, "--label", f"{LABEL}={token}", "--restart=no",
            *options, "--entrypoint", "/bin/bash", IMAGE, "-c", ENTRY, timeout=300,
        )
        container = created.stdout.decode().strip()
        if not re.fullmatch(r"[a-f0-9]{64}", container):
            raise RuntimeError("Docker did not return a valid container ID")
        docker("cp", "-", f"{container}:/", data=bundle(dialect, protection, password, paged_fixture=swift_auth or swift_auth311, media_fixture=swift_auth or swift_cli, enumeration_fixture=swift_cli, guest_fixture=swift_guest and not guest_required))
        docker("start", container)
        verify(container, dialect, protection, password, port, timeout)
        version = docker("exec", container, "smbd", "--version").stdout.decode().strip()
        print(f"PASS {version} {dialect}/{protection} SHA256={hashlib.sha256(PAYLOAD).hexdigest()}", flush=True)
        if swift_probe:
            env = os.environ.copy()
            env["USMB_TEST_LOOPBACK_PORT"] = str(port)
            env["USMB_TEST_PROTECTION"] = protection
            env["USMB_TEST_EXPECT_DIALECT_MISMATCH"] = "0" if dialect == "SMB2_10" else "1"
            subprocess.run(("swift", "test", "--filter", "SMB2LiveProbeTests"),
                           cwd=Path(__file__).resolve().parents[3], env=env, check=True, timeout=180)
        if swift_auth or swift_auth311:
            with tempfile.TemporaryDirectory(prefix="usmb-fixture-") as directory:
                path = Path(directory) / "password"
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "wb") as file:
                    file.write(password)
                env = os.environ.copy()
                env["USMB_TEST_LOOPBACK_PORT"] = str(port)
                env["USMB_TEST_AUTH_FILE"] = str(path)
                if swift_auth311:
                    flags = subprocess.check_output(("pkg-config", "--cflags", "--libs", "openssl"),
                                                    text=True, timeout=15)
                    source = Path(__file__).resolve().parent / "test_only_cmac.c"
                    helper = Path(directory) / "cmac"
                    subprocess.run(("clang", "-std=c11", "-Wall", "-Wextra", "-Werror", str(source),
                                    "-o", str(helper), *shlex.split(flags)), check=True, timeout=30)
                    env["USMB_TEST_CMAC_HELPER"] = str(helper)
                target = "SMB311LiveAuthTests" if swift_auth311 else "SMB2LiveAuthTests"
                subprocess.run(("swift", "test", "--filter", target),
                               cwd=Path(__file__).resolve().parents[3], env=env, check=True, timeout=180)
        if swift_cli:
            verify_cli(port, password)
        if swift_guest:
            verify_guest_cli(container, port, password, signing_required=guest_required)
            if not guest_required:
                env = os.environ.copy()
                env["USMB_TEST_GUEST_LOOPBACK_PORT"] = str(port)
                subprocess.run(("swift", "test", "--filter", "SMB2LiveGuestFileTests"),
                               cwd=Path(__file__).resolve().parents[3], env=env, check=True, timeout=180)
        if hold:
            print(f"Endpoint 127.0.0.1:{port}; share fixtures; user WORKGROUP\\\\fixture.")
            print(f"Retrieve the disposable password locally: docker exec {name} cat /usmb/password")
            input("Press Enter to remove the fixture (Ctrl-C also cleans up). ")
    finally:
        # The nonce label is checked even if creation was interrupted after reaching the daemon.
        try:
            label = docker("inspect", "--format", '{{index .Config.Labels "' + LABEL + '"}}', name, check=False)
            if label.returncode == 0 and label.stdout.strip() == token.encode():
                docker("rm", "-f", "-v", name)
        except (OSError, subprocess.SubprocessError) as err:
            raise RuntimeError(f"Cleanup incomplete; inspect labeled test container {name}") from err


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dialect", choices=DIALECTS, default="SMB3_11")
    parser.add_argument("--protection", choices=("sign", "encrypt"), default="encrypt")
    parser.add_argument("--port", type=int, default=10445)
    parser.add_argument("--timeout", type=int, choices=range(5, 121), default=30, metavar="5..120")
    parser.add_argument("--no-publish", action="store_true")
    parser.add_argument("--matrix", action="store_true")
    parser.add_argument("--hold", action="store_true")
    parser.add_argument("--print-config", action="store_true")
    parser.add_argument("--swift-probe", action="store_true", help="Run the real Swift NEGOTIATE probe against a signing fixture")
    parser.add_argument("--swift-auth", action="store_true", help="Run the Swift signed-session interoperability test")
    parser.add_argument("--swift-auth311", action="store_true", help="Run the opt-in encrypted SMB3.1.1 session fixture")
    parser.add_argument("--swift-cli", action="store_true", help="Run the macOS usmb read-only CLI fixture")
    parser.add_argument("--swift-guest", action="store_true", help="Run guest CLI and retained-file API against isolated SMB2_10 fixtures")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be a high port (1024–65535)")
    if args.swift_probe and (args.matrix or args.no_publish or args.hold or args.print_config
                             or (args.protection != "sign" and args.dialect != "SMB3_11")):
        parser.error("--swift-probe requires a single loopback-published signing case or SMB3_11 encryption case")
    if args.swift_auth and (args.swift_probe or args.matrix or args.no_publish or args.hold
                            or args.print_config or (args.dialect, args.protection) != ("SMB2_10", "sign")):
        parser.error("--swift-auth requires a single loopback-published SMB2_10 signing case")
    if args.swift_auth311 and (args.swift_probe or args.swift_auth or args.matrix or args.no_publish or args.hold
                               or args.print_config or (args.dialect, args.protection) != ("SMB3_11", "encrypt")):
        parser.error("--swift-auth311 requires a single loopback-published SMB3_11 encryption case")
    if args.swift_cli and (args.swift_probe or args.swift_auth or args.swift_auth311 or args.matrix
                           or args.no_publish or args.hold or args.print_config
                           or (args.dialect, args.protection) != ("SMB2_10", "sign")):
        parser.error("--swift-cli requires a single loopback-published SMB2_10 signing case")
    if args.swift_guest and (args.swift_probe or args.swift_auth or args.swift_auth311 or args.swift_cli or args.matrix or args.no_publish or args.hold or args.print_config or (args.dialect, args.protection) != ("SMB2_10", "sign")):
        parser.error("--swift-guest requires one loopback-published SMB2_10 case")
    if args.hold and (args.no_publish or args.matrix or args.print_config):
        parser.error("--hold requires one published case")
    if args.matrix and args.print_config:
        parser.error("--print-config requires a single case")
    if not args.matrix and (args.dialect, args.protection) not in CASES:
        parser.error("SMB2.1 supports the signing case only")
    if args.print_config:
        print(config(args.dialect, args.protection), end="")
        return 0
    try:
        print(f"Docker Engine {local_docker()}; image {IMAGE}", flush=True)
        for dialect, protection in CASES if args.matrix else [(args.dialect, args.protection)]:
            run(dialect, protection, None if args.no_publish else args.port, args.timeout, args.hold, args.swift_probe, args.swift_auth, args.swift_auth311, args.swift_cli, args.swift_guest)
            if args.swift_guest:
                run(dialect, protection, args.port, args.timeout, False, swift_guest=True, guest_required=True)
    except (OSError, RuntimeError, subprocess.SubprocessError, EOFError) as err:
        if isinstance(err, subprocess.SubprocessError):
            print("A Docker/Samba operation failed (credential-bearing command diagnostics suppressed).", flush=True)
        else:
            print(f"Harness failed: {err}", flush=True)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


def interrupt(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    raise SystemExit(main())
