"""Shared test helpers: throw-away RSA keys, token minting, FSS_* environment hygiene.

Keys are generated per test run and only ever written under pytest's ``tmp_path``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import socket
import subprocess
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2 as httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from fastmcp_secure_server.config import Settings, load_settings

ISSUER = "http://127.0.0.1/test-issuer"
AUDIENCE = "fastmcp-secure-server-tests"
ALL_SCOPES = "server:read notes:read notes:write"

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


@dataclass(frozen=True)
class KeyPair:
    private_pem: str
    public_pem: str


def make_keypair() -> KeyPair:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = (
        key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    return KeyPair(private_pem, public_pem)


def write_public_key(tmp_path: Path, keys: KeyPair) -> Path:
    path = tmp_path / "public.pem"
    path.write_text(keys.public_pem)
    path.chmod(0o600)
    return path


def mint_token(
    keys: KeyPair,
    *,
    subject: str = "alice",
    scope: str = ALL_SCOPES,
    ttl: int = 300,
) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": subject,
        "scope": scope,
        "iat": now,
        "exp": now + ttl,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, keys.private_pem, algorithm="RS256")


def clean_fss_env() -> dict[str, str]:
    """Return a copy of ``os.environ`` without any ``FSS_*`` variables."""
    return {k: v for k, v in os.environ.items() if not k.startswith("FSS_")}


# --- custom / malicious tokens (plan Task 9) ---------------------------------------------------


def valid_claims(
    *, subject: str | None = "alice", scope: str = ALL_SCOPES, ttl: int = 300
) -> dict[str, Any]:
    """Claims of a token the server accepts; tests then break exactly one thing."""
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "scope": scope,
        "iat": now,
        "exp": now + ttl,
        "jti": uuid.uuid4().hex,
    }
    if subject is not None:
        claims["sub"] = subject
    return claims


def sign_claims(keys: KeyPair, claims: dict[str, Any]) -> str:
    """RS256-sign arbitrary ``claims`` with the test private key."""
    return jwt.encode(claims, keys.private_pem, algorithm="RS256")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unsigned_parts(header: dict[str, Any], claims: dict[str, Any]) -> str:
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    return f"{h}.{p}"


def unsigned_token(claims: dict[str, Any]) -> str:
    """Hand-crafted ``alg=none`` token (empty signature segment)."""
    return _unsigned_parts({"alg": "none", "typ": "JWT"}, claims) + "."


def hs256_confusion_token(keys: KeyPair, claims: dict[str, Any]) -> str:
    """HS256 token HMAC-signed with the *public* key PEM as the secret (algorithm confusion).

    Built by hand because PyJWT itself refuses to HMAC with a PEM key.
    """
    signing_input = _unsigned_parts({"alg": "HS256", "typ": "JWT"}, claims)
    sig = hmac.new(keys.public_pem.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url(sig)}"


# --- JSON-RPC / HTTP helpers -------------------------------------------------------------------


def rpc(method: str, params: dict[str, Any] | None = None, *, id_: int = 1) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": id_, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


INIT = rpc(
    "initialize",
    {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "pytest", "version": "0"},
    },
)


def parse_body(response: httpx.Response) -> dict[str, Any]:
    """Parse a JSON or SSE (``data:`` lines) MCP response body."""
    if "text/event-stream" in response.headers.get("content-type", ""):
        for line in response.text.splitlines():
            if line.startswith("data:"):
                return json.loads(line[len("data:") :].strip())
        raise AssertionError("no data line in SSE body")
    return response.json()


def http_settings(tmp_path: Path, keys: KeyPair, **overrides: Any) -> Settings:
    key_file = write_public_key(tmp_path, keys)
    params: dict[str, Any] = {
        "transport": "http",
        "jwt_public_key_file": key_file,
        "jwt_issuer": ISSUER,
        "jwt_audience": AUDIENCE,
        "rate_limit_per_second": 1000,
        "rate_limit_burst": 1000,
    }
    params.update(overrides)
    return load_settings(**params)


@asynccontextmanager
async def serve_asgi(app: Any) -> AsyncIterator[httpx.AsyncClient]:
    """Run ``app``'s lifespan and yield an httpx client wired to it in-process.

    The lifespan is entered and exited inside ONE background task (anyio cancel scopes require
    it), so this is safe to use from pytest-asyncio fixtures as well as test bodies.
    """
    ready = asyncio.Event()
    stop = asyncio.Event()

    async def run_lifespan() -> None:
        async with app.router.lifespan_context(app):
            ready.set()
            await stop.wait()

    task = asyncio.create_task(run_lifespan())
    ready_waiter = asyncio.create_task(ready.wait())
    await asyncio.wait({task, ready_waiter}, return_when=asyncio.FIRST_COMPLETED)
    if not ready.is_set():
        await task  # surfaces the startup error
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            yield client
    finally:
        stop.set()
        await task
        ready_waiter.cancel()


# --- real subprocess servers -------------------------------------------------------------------


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def http_server_env(
    key_file: Path, port: int, *, host: str = "127.0.0.1", **extra: str
) -> dict[str, str]:
    """``FSS_*`` environment for ``python -m fastmcp_secure_server`` over HTTP."""
    env = clean_fss_env()
    env.update(
        {
            "FSS_TRANSPORT": "http",
            "FSS_HOST": host,
            "FSS_PORT": str(port),
            "FSS_JWT_PUBLIC_KEY_FILE": str(key_file),
            "FSS_JWT_ISSUER": ISSUER,
            "FSS_JWT_AUDIENCE": AUDIENCE,
            "PYTHONUNBUFFERED": "1",
        }
    )
    env.update(extra)
    return env


def wait_for_health(proc: subprocess.Popen[Any], port: int, timeout: float = 20.0) -> None:
    """Block until ``/health`` answers; fail fast if the process exits first."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f"server exited early with code {proc.returncode}")
        try:
            httpx.get(f"http://127.0.0.1:{port}/health", timeout=1.0)
            return
        except httpx.TransportError:
            time.sleep(0.2)
    raise AssertionError("server did not come up")


def stop_process(proc: subprocess.Popen[Any]) -> None:
    """Terminate and reap a subprocess (SIGTERM only; never a shell kill)."""
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:  # pragma: no cover - last resort
        proc.terminate()
        proc.wait(timeout=10)
