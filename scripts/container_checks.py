#!/usr/bin/env python3
"""Container hardening verification for fastmcp-secure-server (plan Task 11, ADR 0007).

Usage:
    uv run scripts/container_checks.py [--image fastmcp-secure-server:local]
                                       [--keep-containers] [--only 1,3,8] [--tmp-dir DIR]

Runs eleven independent checks against a built image, prints one PASS/FAIL/SKIP line per check
with a one-line reason and exits non-zero if any check FAILs (2 if docker or the image is
unavailable).

Two modes:
* default (CI): containers are started with ``docker run --rm``; long-running ones are also
  stopped explicitly (best effort) when their check finishes.
* ``--keep-containers`` (unattended local use): ``--rm`` is omitted, nothing is stopped or
  removed by this script, every container has a unique name that is printed at the end, and every
  long-running container self-terminates through ``timeout``. Clean up later with ``docker rm``.

A throw-away keypair is generated in a temp dir (removed on exit). Only the PUBLIC key is ever
mounted into a container; tokens are never printed. Standard library only, apart from
``cryptography`` and ``PyJWT`` which are project dependencies.
"""

# ruff: noqa: S108  (every "/tmp" in this file is a path INSIDE the container under test)
from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import queue
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_IMAGE = "fastmcp-secure-server:local"
UID = 10001
GID = 10001
CONTAINER_PORT = 8000
KEY_MOUNT = "/run/keys/public.pem"
ISSUER = "http://127.0.0.1/issuer"
AUDIENCE = "fastmcp-secure-server"
SCOPES = "server:read notes:read notes:write"

# Same flags as scripts/run-docker.sh / compose.yaml (minus --rm and --user, added by the builder).
HARDENING_FLAGS: tuple[str, ...] = (
    "--read-only",
    "--tmpfs",
    "/tmp:noexec,nosuid,size=16m",  # noqa: S108 - container path, not a host temp file
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--pids-limit",
    "128",
    "--memory",
    "256m",
    "--cpus",
    "1.0",
)
EXPECTED_PIDS_LIMIT = 128
EXPECTED_MEMORY_BYTES = 256 * 1024 * 1024
EXPECTED_NANO_CPUS = 1_000_000_000

# Image env names that look secret-ish but are known to be harmless (explicit allow-list).
ENV_ALLOWLIST: dict[str, str] = {
    "GPG_KEY": "base-image PUBLIC GPG fingerprint used to verify the CPython tarball",
    "FSS_JWT_PUBLIC_KEY_FILE": "path of the read-only PUBLIC key mount, not key material",
}
SECRETISH_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSW(OR)?D|CREDENTIAL", re.IGNORECASE)
SECRETISH_VALUE = re.compile(r"-----BEGIN|eyJ[A-Za-z0-9_-]{10,}")

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "container-checks", "version": "0"},
    },
}


# --------------------------------------------------------------------------------------------
# Pure helpers (unit-tested in tests/test_container_checks_unit.py; no docker needed)
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Result:
    number: int
    title: str
    status: str
    reason: str

    def line(self) -> str:
        return f"[{self.status}] {self.number:02d} {self.title}: {self.reason}"


def aggregate(results: Sequence[Result]) -> tuple[int, str]:
    """Return (exit_code, summary). Any FAIL -> 1; SKIPs never fail the run."""
    counts = {s: sum(1 for r in results if r.status == s) for s in (PASS, FAIL, SKIP)}
    summary = f"{counts[PASS]} passed, {counts[FAIL]} failed, {counts[SKIP]} skipped"
    return (1 if counts[FAIL] else 0), summary


def parse_proc_status(text: str) -> dict[str, str]:
    """Parse ``/proc/<pid>/status`` (``Key:\\tvalue`` lines) into a dict."""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key.strip()] = value.strip()
    return fields


def caps_are_zero(hex_value: str) -> bool:
    """True if a ``CapEff``-style hex bitmask is all zeros."""
    try:
        return int(hex_value, 16) == 0
    except ValueError:
        return False


def parse_kv_lines(text: str) -> dict[str, str]:
    """Parse ``key=value`` lines (first ``=`` splits); later lines win."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            out[key.strip()] = value.strip()
    return out


def parse_id_output(text: str) -> tuple[int, int] | None:
    """Parse ``id`` output (``uid=10001(x) gid=10001(x) groups=...``) into (uid, gid)."""
    m = re.search(r"uid=(\d+)", text)
    g = re.search(r"gid=(\d+)", text)
    if not (m and g):
        return None
    return int(m.group(1)), int(g.group(1))


def parse_mounts(text: str) -> dict[str, set[str]]:
    """Parse ``/proc/mounts`` into {mountpoint: option-set} (last mount on a path wins)."""
    mounts: dict[str, set[str]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            mounts[parts[1]] = set(parts[3].split(","))
    return mounts


def suspicious_env(
    env: Iterable[str], allowlist: dict[str, str] | None = None
) -> tuple[list[str], list[str]]:
    """Scan ``Config.Env`` entries (``NAME=value``).

    Returns (offenders, allowed): names that look secret (KEY/TOKEN/SECRET/PASSWORD/...) or whose
    VALUE looks like key/JWT material, minus the explicit allow-list (name-based only).
    """
    allow = ENV_ALLOWLIST if allowlist is None else allowlist
    offenders: list[str] = []
    allowed: list[str] = []
    for entry in env:
        name, _, value = entry.partition("=")
        if SECRETISH_VALUE.search(value):
            offenders.append(f"{name} (value looks like key/token material)")
        elif SECRETISH_NAME.search(name):
            (allowed if name in allow else offenders).append(name)
    return offenders, allowed


def hardening_args(keep_containers: bool, *, user: str | None = f"{UID}:{GID}") -> list[str]:
    """Hardening flags for ``docker run``; ``--rm`` is present iff not ``keep_containers``."""
    args: list[str] = [] if keep_containers else ["--rm"]
    args += list(HARDENING_FLAGS)
    if user is not None:
        args += ["--user", user]
    return args


def docker_run_cmd(
    image: str,
    name: str,
    *,
    keep_containers: bool,
    entrypoint: str | None = None,
    command: Sequence[str] = (),
    detach: bool = False,
    interactive: bool = False,
    user: str | None = f"{UID}:{GID}",
    hardened: bool = True,
    extra: Sequence[str] = (),
) -> list[str]:
    """Build a complete ``docker run`` argv (no shell involved anywhere)."""
    cmd = ["docker", "run", "--name", name]
    if detach:
        cmd.append("-d")
    if interactive:
        cmd.append("-i")
    if hardened:
        cmd += hardening_args(keep_containers, user=user)
    elif not keep_containers:
        cmd.append("--rm")
    cmd += list(extra)
    if entrypoint is not None:
        cmd += ["--entrypoint", entrypoint]
    cmd.append(image)
    cmd += list(command)
    return cmd


def container_name(prefix: str, purpose: str, run_id: str) -> str:
    """Unique, docker-legal container name."""
    return f"{prefix}-{purpose}-{run_id}"


def port_bindings_loopback_only(ports: dict[str, Any] | None, container_port: str) -> str | None:
    """Validate ``NetworkSettings.Ports``. Returns an error string, or None when OK.

    OK means: at least one binding for ``container_port`` and every binding is 127.0.0.1.
    """
    bindings = (ports or {}).get(container_port)
    if not bindings:
        return f"no host binding for {container_port}"
    bad = [b.get("HostIp") for b in bindings if b.get("HostIp") != "127.0.0.1"]
    if bad:
        return f"non-loopback HostIp(s): {bad}"
    return None


def check_resource_limits(host_config: dict[str, Any]) -> list[str]:
    """Return problems with the HostConfig resource limits (empty list = OK)."""
    problems: list[str] = []
    if host_config.get("PidsLimit") != EXPECTED_PIDS_LIMIT:
        problems.append(f"PidsLimit={host_config.get('PidsLimit')} (want {EXPECTED_PIDS_LIMIT})")
    if host_config.get("Memory") != EXPECTED_MEMORY_BYTES:
        problems.append(f"Memory={host_config.get('Memory')} (want {EXPECTED_MEMORY_BYTES})")
    if host_config.get("NanoCpus") != EXPECTED_NANO_CPUS:
        problems.append(f"NanoCpus={host_config.get('NanoCpus')} (want {EXPECTED_NANO_CPUS})")
    return problems


def jsonrpc_stdout_problems(lines: Iterable[str]) -> list[str]:
    """Every non-empty stdout line must be a JSON-RPC 2.0 object; return offending lines."""
    bad: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            bad.append(line[:80])
            continue
        if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0":
            bad.append(line[:80])
    return bad


def truncate_token(token: str) -> str:
    return token[:12] + "..."


def parse_only(value: str | None) -> set[int] | None:
    if not value:
        return None
    return {int(part) for part in value.split(",") if part.strip()}


# --------------------------------------------------------------------------------------------
# Docker / HTTP plumbing
# --------------------------------------------------------------------------------------------


@dataclass
class Proc:
    code: int
    out: str
    err: str

    @property
    def text(self) -> str:
        return self.out + self.err


def run(cmd: Sequence[str], timeout: float = 60.0, stdin_text: str | None = None) -> Proc:
    """Run an argv (never a shell) with a bounded wait."""
    try:
        cp = subprocess.run(  # noqa: S603 - argv list, fixed docker binary
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
            input=stdin_text,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return Proc(124, "", f"timed out after {timeout}s: {' '.join(cmd[:4])}")
    return Proc(cp.returncode, cp.stdout, cp.stderr)


def generate_keys_and_token(workdir: Path) -> tuple[Path, str]:
    """Throw-away RSA keypair; writes ONLY the public key. Returns (public_key_path, token)."""
    import jwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    public_path = workdir / "public.pem"
    public_path.write_bytes(public_pem)
    public_path.chmod(0o644)  # public material; the container user (10001) must be able to read it
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "container-checks",
        "scope": SCOPES,
        "iat": now,
        "exp": now + 900,
        "jti": uuid.uuid4().hex,
    }
    token = jwt.encode(claims, private_pem, algorithm="RS256")
    return public_path, token


def http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    timeout: float = 5.0,
) -> tuple[int, str]:
    """One HTTP request to 127.0.0.1:port; a ``Host`` header in ``headers`` is sent verbatim."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        payload = json.dumps(body) if body is not None else None
        conn.request(method, path, body=payload, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read(65536).decode("utf-8", "replace")
    finally:
        conn.close()


def find_lan_ip() -> str | None:
    """Best-effort non-loopback IPv4 of this machine (UDP connect sends no packet)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        ip = str(s.getsockname()[0])
    except OSError:
        return None
    finally:
        s.close()
    return None if ip.startswith("127.") or ip == "0.0.0.0" else ip  # noqa: S104


@dataclass
class Ctx:
    image: str
    keep: bool
    prefix: str
    run_id: str
    public_key: Path
    token: str
    names: list[str] = field(default_factory=list)

    def name(self, purpose: str) -> str:
        n = container_name(self.prefix, purpose, self.run_id)
        self.names.append(n)
        return n

    def probe(
        self,
        purpose: str,
        entrypoint: str,
        command: Sequence[str],
        *,
        user: str | None = f"{UID}:{GID}",
        timeout: float = 60.0,
    ) -> Proc:
        """Short-lived foreground container running one fixed command."""
        cmd = docker_run_cmd(
            self.image,
            self.name(purpose),
            keep_containers=self.keep,
            entrypoint=entrypoint,
            command=command,
            user=user,
        )
        return run(cmd, timeout=timeout)

    def start_http(
        self, purpose: str, *, lifetime: int = 45, mount_key: bool = True
    ) -> tuple[str, int | None, Proc]:
        """Detached HTTP container published on an ephemeral 127.0.0.1 port.

        Self-terminates after ``lifetime`` seconds via ``timeout``. Returns (name, port, proc).
        """
        name = self.name(purpose)
        extra = ["-p", f"127.0.0.1::{CONTAINER_PORT}"]
        extra += ["-e", f"FSS_JWT_ISSUER={ISSUER}", "-e", f"FSS_JWT_AUDIENCE={AUDIENCE}"]
        if mount_key:
            extra += ["-v", f"{self.public_key}:{KEY_MOUNT}:ro"]
        cmd = docker_run_cmd(
            self.image,
            name,
            keep_containers=self.keep,
            entrypoint="timeout",
            command=[str(lifetime), "fastmcp-secure-server", "--allow-nonloopback"],
            detach=True,
            extra=extra,
        )
        proc = run(cmd, timeout=60)
        port = published_port(name) if proc.code == 0 else None
        return name, port, proc

    def stop(self, name: str) -> None:
        """CI mode only: best-effort early stop (container is auto-removed by --rm)."""
        if not self.keep:
            run(["docker", "stop", "--time", "2", name], timeout=30)


def inspect(name: str) -> dict[str, Any] | None:
    p = run(["docker", "inspect", name], timeout=30)
    if p.code != 0:
        return None
    data = json.loads(p.out)
    return data[0] if data else None


def published_port(name: str) -> int | None:
    info = inspect(name)
    if not info:
        return None
    bindings = (info["NetworkSettings"].get("Ports") or {}).get(f"{CONTAINER_PORT}/tcp")
    if not bindings:
        return None
    return int(bindings[0]["HostPort"])


def wait_ready(name: str, port: int, timeout: float = 30.0) -> str | None:
    """Poll /health until 200. Returns None when ready, else a reason string."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        info = inspect(name)
        if info and not info["State"]["Running"]:
            logs = run(["docker", "logs", "--tail", "5", name], timeout=15)
            return f"container exited early (code {info['State']['ExitCode']}): {logs.text[-200:]}"
        try:
            status, _ = http_request(port, "GET", "/health", timeout=2.0)
            if status == 200:
                return None
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.5)
    return f"/health not 200 within {timeout:.0f}s"


# --------------------------------------------------------------------------------------------
# Checks. Each returns (status, reason); exceptions are converted to FAIL by the runner.
# --------------------------------------------------------------------------------------------

Outcome = tuple[str, str]


def check_non_root(ctx: Ctx) -> Outcome:
    # No --user override: proves the IMAGE default user, not just the flag.
    p = ctx.probe("id", "id", [], user=None)
    ids = parse_id_output(p.out)
    if p.code != 0 or ids is None:
        return FAIL, f"`id` failed (exit {p.code}): {p.text.strip()[:150]}"
    if ids != (UID, GID):
        return FAIL, f"runs as uid/gid {ids[0]}/{ids[1]}, want {UID}/{GID}"
    return PASS, f"default image user is uid={ids[0]} gid={ids[1]} (not root): {p.out.strip()}"


RW_PROBE = (
    "touch /app/x 2>/dev/null; echo app_write=$?; "
    "touch /etc/x 2>/dev/null; echo etc_write=$?; "
    "echo hi > /tmp/w 2>/dev/null; echo tmp_write=$?; "
    "cp /bin/true /tmp/t 2>/dev/null; echo tmp_cp=$?; "
    "err=$(/tmp/t 2>&1); echo tmp_exec=$?; echo tmp_exec_msg=$err; "
    "cat /proc/mounts"
)
ROOT_PROBE = "err=$(touch /etc/x 2>&1); echo root_etc_write=$?; echo root_etc_msg=$err"


def check_readonly_rootfs(ctx: Ctx) -> Outcome:
    p = ctx.probe("rofs", "sh", ["-c", RW_PROBE])
    kv = parse_kv_lines(p.out)
    problems: list[str] = []
    for key, label in (("app_write", "/app/x"), ("etc_write", "/etc/x")):
        if kv.get(key) in (None, "0"):
            problems.append(f"write to {label} succeeded or probe failed ({key}={kv.get(key)})")
    if kv.get("tmp_write") != "0":
        problems.append(f"/tmp not writable (tmp_write={kv.get('tmp_write')})")
    if kv.get("tmp_cp") != "0":
        problems.append(f"cannot copy /bin/true into /tmp (tmp_cp={kv.get('tmp_cp')})")
    exec_msg = kv.get("tmp_exec_msg", "")
    if kv.get("tmp_exec") in (None, "0") or "denied" not in exec_msg.lower():
        problems.append(f"exec from /tmp not denied (rc={kv.get('tmp_exec')}, msg={exec_msg!r})")
    mounts = parse_mounts(p.out)
    if "ro" not in mounts.get("/", set()):
        problems.append("/proc/mounts does not show / as ro")
    tmp_opts = mounts.get("/tmp", set())
    if not {"noexec", "nosuid"} <= tmp_opts:
        problems.append(f"/tmp mount options lack noexec,nosuid: {sorted(tmp_opts)}")

    # As root (same flags): the only thing stopping a write to root-owned /etc is the read-only
    # rootfs itself, not file permissions.
    r = ctx.probe("rofs-root", "sh", ["-c", ROOT_PROBE], user="0:0")
    rkv = parse_kv_lines(r.out)
    rmsg = rkv.get("root_etc_msg", "")
    if rkv.get("root_etc_write") in (None, "0") or "read-only" not in rmsg.lower():
        problems.append(f"root write to /etc not refused as read-only fs (msg={rmsg!r})")
    if problems:
        return FAIL, "; ".join(problems)
    return PASS, (
        f"/ is ro; as uid {UID}: /app,/etc writes fail; as root /etc write -> '{rmsg}'; "
        f"/tmp writable but exec -> '{exec_msg}' (tmpfs {','.join(sorted(tmp_opts))})"
    )


def check_caps_dropped(ctx: Ctx) -> Outcome:
    fields_ = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
    seen: dict[str, dict[str, str]] = {}
    for label, user in (("default-user", f"{UID}:{GID}"), ("root", "0:0")):
        p = ctx.probe(f"caps-{label.split('-')[0]}", "cat", ["/proc/self/status"], user=user)
        status = parse_proc_status(p.out)
        missing = [f for f in fields_ if f not in status]
        if p.code != 0 or missing:
            return FAIL, f"cannot read {missing or 'status'} as {label} (exit {p.code})"
        seen[label] = {f: status[f] for f in fields_}
    bad = [
        f"{label}:{f}={v}"
        for label, caps in seen.items()
        for f, v in caps.items()
        if not caps_are_zero(v)
    ]
    if bad:
        return FAIL, f"non-zero capability sets: {', '.join(bad)}"
    return PASS, (
        "CapInh/CapPrm/CapEff/CapBnd/CapAmb all 0000000000000000 for both the default user and "
        "root under --cap-drop ALL"
    )


def check_no_new_privs(ctx: Ctx) -> Outcome:
    p = ctx.probe("nnp", "cat", ["/proc/self/status"])
    status = parse_proc_status(p.out)
    value = status.get("NoNewPrivs")
    if value != "1":
        return FAIL, f"NoNewPrivs={value!r} (want '1')"
    return PASS, "NoNewPrivs: 1"


def check_resource_limits_set(ctx: Ctx) -> Outcome:
    name, port, proc = ctx.start_http("limits")
    if port is None:
        return FAIL, f"could not start HTTP container: {proc.text.strip()[:150]}"
    try:
        info = inspect(name)
        if not info:
            return FAIL, "docker inspect failed"
        hc = info["HostConfig"]
        problems = check_resource_limits(hc)
        if hc.get("Privileged"):
            problems.append("container is privileged")
        if not hc.get("ReadonlyRootfs"):
            problems.append("ReadonlyRootfs is false")
        if "no-new-privileges:true" not in (hc.get("SecurityOpt") or []):
            problems.append(f"SecurityOpt={hc.get('SecurityOpt')}")
        if [c.upper() for c in (hc.get("CapDrop") or [])] != ["ALL"]:
            problems.append(f"CapDrop={hc.get('CapDrop')}")
        for m in info.get("Mounts") or []:
            if "docker.sock" in m.get("Source", ""):
                problems.append("docker socket mounted")
        if problems:
            return FAIL, "; ".join(problems)
        return PASS, (
            f"PidsLimit={hc['PidsLimit']}, Memory={hc['Memory'] // (1024 * 1024)}MiB, "
            f"NanoCpus={hc['NanoCpus']} (1.0 CPU), not privileged, no docker.sock"
        )
    finally:
        ctx.stop(name)


def check_loopback_publish(ctx: Ctx) -> Outcome:
    name, port, proc = ctx.start_http("publish")
    if port is None:
        return FAIL, f"could not start HTTP container: {proc.text.strip()[:150]}"
    try:
        info = inspect(name)
        if not info:
            return FAIL, "docker inspect failed"
        err = port_bindings_loopback_only(
            info["NetworkSettings"].get("Ports"), f"{CONTAINER_PORT}/tcp"
        )
        if err:
            return FAIL, err
        dp = run(["docker", "port", name, f"{CONTAINER_PORT}/tcp"], timeout=30)
        if not dp.out.strip() or any(
            not ln.startswith("127.0.0.1:") for ln in dp.out.strip().splitlines()
        ):
            return FAIL, f"`docker port` shows non-loopback binding: {dp.out.strip()!r}"
        not_ready = wait_ready(name, port)
        if not_ready:
            return FAIL, not_ready
        lan = find_lan_ip()
        if lan is None:
            return SKIP, (
                f"published only on 127.0.0.1:{port} (inspect + `docker port`); LAN-reachability "
                "probe skipped: no non-loopback IPv4 address found on this machine"
            )
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        try:
            rc = s.connect_ex((lan, port))
        finally:
            s.close()
        if rc == 0:
            return FAIL, f"server REACHABLE on non-loopback address {lan}:{port}"
        reason = "connection refused" if rc in (61, 111, 10061) else f"not reachable (errno {rc})"
        return PASS, f"bound 127.0.0.1:{port} only; {lan}:{port} -> {reason}"
    finally:
        ctx.stop(name)


FIND_NAME_PATTERNS = (
    ".env*",
    "*.pem",
    "*.key",
    "id_rsa*",
    ".git",
    ".keys",
    "tests",
    "test",
    "docs",
    "*.md",
)


def _find_expr() -> list[str]:
    """Shell-free ``find`` expression matching FIND_NAME_PATTERNS (one argv item per token)."""
    expr: list[str] = ["("]
    for i, pattern in enumerate(FIND_NAME_PATTERNS):
        if i:
            expr.append("-o")
        expr += ["-name", pattern]
    expr += [")", "-print"]
    return expr


# Scan roots that may legitimately be absent from the image (find/grep say "No such file").
# /app and /app/.venv/lib are required: if they are missing, the scan did not happen.
OPTIONAL_SCAN_DIRS = frozenset({"/run", "/home", "/root", "/srv", "/opt", "/mnt", "/nonexistent"})
INSTALLED_PKG_DIR = "/app/.venv/lib/python3.12/site-packages/fastmcp_secure_server"
_QUOTES = "\u2018\u2019'\"`"  # GNU find/grep quote paths as U+2018/2019, ', " or `x' by locale
_Q = f"[{_QUOTES}]?"
_MISSING_PATH = re.compile(
    rf"^(?:find|grep):\s+{_Q}(?P<path>/[^{_QUOTES}:]*){_Q}:\s+No such file or directory$"
)


def scan_problems(
    label: str, proc: Proc, optional: Iterable[str], *, ok_codes: Sequence[int]
) -> list[str]:
    """Reasons a find/grep probe did NOT fully scan its locations (empty list = complete).

    Tolerated: "No such file or directory" for a path in ``optional`` (a genuinely absent
    optional dir). Everything else is an incomplete scan: timeouts, permission errors, missing
    required paths, other stderr, or a nonzero exit without any diagnostics.
    """
    optional = set(optional)
    lines = [ln.strip() for ln in proc.err.splitlines() if ln.strip()]
    if proc.code == 124:
        return [f"{label}: incomplete scan, {proc.err.strip()[:100]}"]
    bad = []
    for ln in lines:
        m = _MISSING_PATH.match(ln)
        if not (m and m.group("path") in optional):
            bad.append(ln)
    if bad:
        return [f"{label}: incomplete scan (exit {proc.code}): {bad[:3]}"]
    if not lines and proc.code not in ok_codes:
        return [f"{label}: incomplete scan, exit {proc.code} with no diagnostics"]
    return []


def check_image_contents(ctx: Ctx) -> Outcome:
    problems: list[str] = []
    # Scans run as root (same read-only rootfs, cap-drop ALL, no-new-privileges) so no location
    # is skipped for lack of read permission; any permission error is still an incomplete scan
    # (see scan_problems), never "clean".
    scan_user = "0:0"
    # 1) project-owned locations: /app minus third-party site-packages, plus misc dirs.
    roots = ["/app", "/run", "/home", "/root", "/srv", "/opt", "/mnt", "/nonexistent"]
    p1 = ctx.probe(
        "find-app",
        "find",
        [*roots, "-xdev", "-path", "*/site-packages", "-prune", "-o", *_find_expr()],
        user=scan_user,
    )
    problems += scan_problems("find-app", p1, OPTIONAL_SCAN_DIRS, ok_codes=(0,))
    hits1 = [ln for ln in p1.out.splitlines() if ln.strip()]
    if hits1:
        problems.append(f"unexpected files: {hits1[:8]}")
    # 2) the installed project package itself must not ship tests/docs/keys.
    p2 = ctx.probe(
        "find-pkg",
        "find",
        ["/app/.venv/lib", "-path", "*/site-packages/fastmcp_secure_server*", *_find_expr()],
        user=scan_user,
    )
    problems += scan_problems("find-pkg", p2, (), ok_codes=(0,))
    hits2 = [ln for ln in p2.out.splitlines() if ln.strip()]
    if hits2:
        problems.append(f"files inside installed package: {hits2[:8]}")
    # 3) no private-key PEM text anywhere in project-owned locations (third-party excluded).
    p3 = ctx.probe(
        "grep-key",
        "grep",
        [
            "-rIl",
            "-e",
            "PRIVATE KEY-----",
            "--exclude-dir=site-packages",
            "/app",
            "/run",
            "/home",
            "/root",
            "/srv",
            "/opt",
            "/mnt",
        ],
        user=scan_user,
    )
    # grep exits 1 for "no match" (good); exit 2 is accepted only when every diagnostic is a
    # missing optional dir (scan_problems), so errors/timeouts can no longer pass as clean.
    problems += scan_problems("grep-key", p3, OPTIONAL_SCAN_DIRS, ok_codes=(0, 1))
    if p3.out.strip():
        problems.append(f"private-key text in: {p3.out.split()[:5]}")
    # 3b) ... and inside the installed project package, which 3 excludes together with the
    # third-party packages. Only the project's own package dir is scanned here.
    p3b = ctx.probe(
        "grep-pkg",
        "grep",
        ["-rIl", "-e", "PRIVATE KEY-----", INSTALLED_PKG_DIR],
        user=scan_user,
    )
    problems += scan_problems("grep-pkg", p3b, (), ok_codes=(0, 1))
    if p3b.out.strip():
        problems.append(f"private-key text in installed package: {p3b.out.split()[:5]}")
    # Positive controls: the same probes must find something where we KNOW matches exist
    # (third-party site-packages), otherwise "no hits" above would be a blind spot.
    c1 = ctx.probe("ctl-find", "find", ["/app/.venv/lib", "-xdev", *_find_expr()], user=scan_user)
    problems += scan_problems("ctl-find", c1, (), ok_codes=(0,))
    if not c1.out.strip():
        problems.append("control find over site-packages matched nothing (probe is blind)")
    c2 = ctx.probe(
        "ctl-grep",
        "grep",
        ["-rIl", "-e", "import", "-m", "1", "/app/.venv/lib/python3.12"],
        user=scan_user,
    )
    problems += scan_problems("ctl-grep", c2, (), ok_codes=(0,))
    if not c2.out.strip():
        problems.append("control grep over site-packages matched nothing (probe is blind)")
    # 4) image Config.Env.
    img = run(["docker", "image", "inspect", ctx.image, "--format", "{{json .Config.Env}}"], 30)
    if img.code != 0:
        return FAIL, f"docker image inspect failed: {img.text.strip()[:100]}"
    env = json.loads(img.out)
    offenders, allowed = suspicious_env(env)
    if offenders:
        problems.append(f"secret-looking env: {offenders}")
    gpg = next((e.split("=", 1)[1] for e in env if e.startswith("GPG_KEY=")), "")
    if gpg and not re.fullmatch(r"[0-9A-F]{40}", gpg):
        problems.append("GPG_KEY is not a 40-hex fingerprint")
    if problems:
        return FAIL, "; ".join(problems)
    return PASS, (
        "no .env/*.pem/*.key/id_rsa*/.git/tests/docs/*.md and no private-key text in /app (outside "
        "third-party site-packages) or in the installed package; every scan location read "
        "completely (as root, read-only); env names clean "
        f"(allow-listed: {', '.join(allowed) or 'none'})"
    )


def check_http_behaviour(ctx: Ctx) -> Outcome:
    name, port, proc = ctx.start_http("http")
    if port is None:
        return FAIL, f"could not start HTTP container: {proc.text.strip()[:150]}"
    try:
        not_ready = wait_ready(name, port)
        if not_ready:
            return FAIL, not_ready
        auth = {"Authorization": f"Bearer {ctx.token}"}
        cases: list[tuple[str, int, int]] = []

        def post(headers: dict[str, str]) -> int:
            return http_request(
                port, "POST", "/mcp", headers={**MCP_HEADERS, **headers}, body=INITIALIZE
            )[0]

        cases.append(("GET /health", 200, http_request(port, "GET", "/health")[0]))
        cases.append(("POST /mcp no token", 401, post({})))
        cases.append(("POST /mcp valid token", 200, post(auth)))
        cases.append(("POST /mcp bad Origin", 403, post({**auth, "Origin": "http://evil.example"})))
        cases.append(("POST /mcp bad Host", 421, post({**auth, "Host": "evil.example"})))
        bad = [f"{label}: got {got}, want {want}" for label, want, got in cases if got != want]
        if bad:
            return FAIL, "; ".join(bad)
        return PASS, "; ".join(f"{label} -> {got}" for label, _, got in cases)
    finally:
        ctx.stop(name)


class _LineReader:
    """Read a text stream line by line in a thread so reads can time out."""

    def __init__(self, stream: Any) -> None:
        self.q: queue.Queue[str | None] = queue.Queue()
        self.lines: list[str] = []
        self._t = threading.Thread(target=self._pump, args=(stream,), daemon=True)
        self._t.start()

    def _pump(self, stream: Any) -> None:
        for line in stream:
            self.q.put(line)
        self.q.put(None)

    def read_response(self, want_id: int, timeout: float) -> dict[str, Any] | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                line = self.q.get(timeout=max(0.05, deadline - time.monotonic()))
            except queue.Empty:
                return None
            if line is None:
                return None
            self.lines.append(line)
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and obj.get("id") == want_id:
                return obj
        return None

    def drain(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                line = self.q.get(timeout=max(0.05, deadline - time.monotonic()))
            except queue.Empty:
                return
            if line is None:
                return
            self.lines.append(line)


def check_stdio(ctx: Ctx) -> Outcome:
    cmd = docker_run_cmd(
        ctx.image,
        ctx.name("stdio"),
        keep_containers=ctx.keep,
        entrypoint="timeout",
        command=["40", "fastmcp-secure-server", "--transport", "stdio"],
        interactive=True,
        extra=["--network", "none"],
    )
    proc = subprocess.Popen(  # noqa: S603 - argv list, fixed docker binary
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stdin, stdout, stderr = proc.stdin, proc.stdout, proc.stderr
    if stdin is None or stdout is None or stderr is None:
        return FAIL, "could not open pipes to docker"
    out = _LineReader(stdout)
    _LineReader(stderr)  # drained so the container never blocks on a full stderr pipe

    def send(msg: dict[str, Any]) -> None:
        stdin.write(json.dumps(msg) + "\n")
        stdin.flush()

    try:
        send(INITIALIZE)
        init = out.read_response(1, 30.0)
        if init is None or "result" not in init:
            return FAIL, f"no initialize result within 30s: {str(init)[:100]}"
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = out.read_response(2, 20.0)
        if tools is None or "result" not in tools:
            return FAIL, f"no tools/list result within 20s: {str(tools)[:100]}"
        names = sorted(t["name"] for t in tools["result"].get("tools", []))
        if not names:
            return FAIL, "tools/list returned no tools"
    finally:
        with contextlib.suppress(OSError):
            stdin.close()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=10)
        out.drain(2.0)
    stray = jsonrpc_stdout_problems(out.lines)
    if stray:
        return FAIL, f"non-JSON-RPC bytes on stdout: {stray[:3]}"
    return PASS, (
        f"initialize + tools/list OK ({', '.join(names)}); all "
        f"{len([ln for ln in out.lines if ln.strip()])} stdout lines are JSON-RPC 2.0"
    )


def check_fail_closed_without_key(ctx: Ctx) -> Outcome:
    extra = ["-e", f"FSS_JWT_ISSUER={ISSUER}", "-e", f"FSS_JWT_AUDIENCE={AUDIENCE}"]
    cmd = docker_run_cmd(
        ctx.image,
        ctx.name("nokey"),
        keep_containers=ctx.keep,
        entrypoint="timeout",
        command=["20", "fastmcp-secure-server", "--allow-nonloopback"],
        extra=extra,
    )
    p = run(cmd, timeout=60)
    text = p.text
    problems: list[str] = []
    if p.code in (0, 124):
        problems.append(f"exit code {p.code} (expected a non-zero config error, not a timeout)")
    if "FSS_JWT_PUBLIC_KEY_FILE" not in text:
        problems.append("output does not name FSS_JWT_PUBLIC_KEY_FILE")
    if SECRETISH_VALUE.search(text):
        problems.append("output contains key/token-looking material")
    if problems:
        return FAIL, f"{'; '.join(problems)}; output: {text.strip()[:200]!r}"
    first = next((ln for ln in text.splitlines() if "FSS_JWT_PUBLIC_KEY_FILE" in ln), "").strip()
    return PASS, f"exit {p.code}, fail-closed; message: {first[:140]!r}"


def check_healthcheck(ctx: Ctx) -> Outcome:
    name, port, proc = ctx.start_http("health", lifetime=60)
    if port is None:
        return FAIL, f"could not start HTTP container: {proc.text.strip()[:150]}"
    try:
        start = time.monotonic()
        last = "?"
        while time.monotonic() - start < 40:
            info = inspect(name)
            if not info:
                return FAIL, "docker inspect failed"
            health = info["State"].get("Health")
            if health is None:
                return FAIL, "image defines no HEALTHCHECK"
            last = health["Status"]
            if last == "healthy":
                return PASS, f"State.Health.Status=healthy after {time.monotonic() - start:.0f}s"
            if last == "unhealthy" or not info["State"]["Running"]:
                return FAIL, f"State.Health.Status={last}, running={info['State']['Running']}"
            time.sleep(2)
        return FAIL, f"not healthy within 40s (last status: {last})"
    finally:
        ctx.stop(name)


CHECKS: list[tuple[int, str, Callable[[Ctx], Outcome]]] = [
    (1, "runs as uid/gid 10001, not root", check_non_root),
    (2, "read-only rootfs, /tmp writable but noexec", check_readonly_rootfs),
    (3, "all capabilities dropped", check_caps_dropped),
    (4, "no-new-privileges set", check_no_new_privs),
    (5, "pids/memory/cpu limits applied", check_resource_limits_set),
    (6, "published on host loopback only", check_loopback_publish),
    (7, "no keys/.env/tests/docs/secret env in image", check_image_contents),
    (8, "HTTP behaviour in hardened container", check_http_behaviour),
    (9, "stdio with --network none", check_stdio),
    (10, "fail-closed without key mount", check_fail_closed_without_key),
    (11, "HEALTHCHECK becomes healthy", check_healthcheck),
]


# --------------------------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------------------------


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("--image", default=DEFAULT_IMAGE)
    p.add_argument(
        "--keep-containers",
        action="store_true",
        help="omit --rm; unique container names are printed for later `docker rm`",
    )
    p.add_argument("--only", help="comma-separated check numbers to run (default: all)")
    p.add_argument("--name-prefix", default="task11", help="container name prefix")
    p.add_argument("--tmp-dir", type=Path, help="parent dir for the throw-away key material")
    return p.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    only = parse_only(args.only)

    if run(["docker", "version", "--format", "{{.Server.Version}}"], 30).code != 0:
        print("error: docker is not available", file=sys.stderr)
        return 2
    if run(["docker", "image", "inspect", args.image], 30).code != 0:
        print(
            f"error: image {args.image} not found (build it: scripts/run-docker.sh build)",
            file=sys.stderr,
        )
        return 2

    mode = "keep-containers (no --rm)" if args.keep_containers else "CI (--rm)"
    print(f"image: {args.image}  mode: {mode}")
    results: list[Result] = []
    if args.tmp_dir:
        args.tmp_dir.mkdir(parents=True, exist_ok=True)
    ctx: Ctx | None = None
    with tempfile.TemporaryDirectory(prefix="fss-checks-", dir=args.tmp_dir) as tmp:
        public_key, token = generate_keys_and_token(Path(tmp))
        ctx = Ctx(
            image=args.image,
            keep=args.keep_containers,
            prefix=args.name_prefix,
            run_id=secrets.token_hex(3),
            public_key=public_key,
            token=token,
        )
        print(f"throw-away public key mounted from temp dir; sample token {truncate_token(token)}")
        for number, title, fn in CHECKS:
            if only is not None and number not in only:
                continue
            try:
                status, reason = fn(ctx)
            except Exception as exc:  # noqa: BLE001 - one broken check must not hide the others
                status, reason = FAIL, f"unexpected {type(exc).__name__}: {str(exc)[:150]}"
            result = Result(number, title, status, reason)
            results.append(result)
            print(result.line(), flush=True)

    code, summary = aggregate(results)
    print(f"\nSUMMARY: {summary}")
    if ctx and ctx.names:
        if args.keep_containers:
            print("containers left behind (remove with `docker rm`):")
            for n in ctx.names:
                print(f"  {n}")
        else:
            print("containers were started with --rm and are removed on exit")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
