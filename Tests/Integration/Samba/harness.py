#!/usr/bin/env python3
"""Ephemeral Samba interoperability fixture; no host mounts or production credentials."""
import argparse
import hashlib
import io
import json
import os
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


def config(dialect, protection):
    encryption = "required" if protection == "encrypt" else "off"
    return f"""[global]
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


def bundle(dialect, protection, password, paged_fixture=False, media_fixture=False):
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
            ("usmb/smb.conf", 0o644, config(dialect, protection).encode()),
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


def run(dialect, protection, port, timeout, hold, swift_probe=False, swift_auth=False, swift_auth311=False):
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
        docker("cp", "-", f"{container}:/", data=bundle(dialect, protection, password, paged_fixture=swift_auth or swift_auth311, media_fixture=swift_auth))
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
            run(dialect, protection, None if args.no_publish else args.port, args.timeout, args.hold, args.swift_probe, args.swift_auth, args.swift_auth311)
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
